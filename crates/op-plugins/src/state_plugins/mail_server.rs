//! Mail server state plugin - manages Incus mail container and D-Bus registration.
//!
//! Tracks Postfix/Dovecot runtime state, Unix socket endpoints for Xray routing,
//! and exposes mail configuration as a D-Bus object via zbus.

#[path = "mail_server/methods.rs"]
pub mod methods;
#[path = "mail_server/native_owner.rs"]
pub mod native_owner;

use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{FieldSchema, PluginSchema};
use serde::{Deserialize, Serialize};
use simd_json::prelude::*;
use simd_json::{OwnedValue as Value, json};
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Top-level state for the mail server plugin.
/// See: https://doc.dovecot.org/configuration_manual/references/
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, Default)]
pub struct MailServerState {
    /// Incus container name running the mail stack
    pub container_name: String,
    /// Container status: "Running", "Stopped", "Frozen"
    pub container_status: String,
    /// Primary mail domain
    pub domain: String,
    /// Unix socket path for Xray naive routing integration
    pub xray_socket_path: String,
    /// D-Bus service name registered for this mail instance
    pub dbus_service_name: String,
    /// Active mail service endpoints
    pub endpoints: MailEndpoints,
    /// Container IPv4 address
    pub container_ip: Option<String>,
    /// Whether the mail stack is healthy
    pub healthy: bool,
    /// Last error message if unhealthy
    pub last_error: Option<String>,
    /// Additional container devices (unix socket mounts, etc.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<HashMap<String, HashMap<String, String>>>,
    /// Administration state observed from the native Postfix/Dovecot owner.
    #[serde(default)]
    pub administration: MailAdministrationState,
}

/// Mail protocol endpoints.
/// See: https://doc.dovecot.org/configuration_manual/references/
#[derive(Debug, Clone, Serialize, Deserialize, Default, schemars::JsonSchema)]
pub struct MailEndpoints {
    /// SMTP submission port (587)
    pub smtp_submission: Option<String>,
    /// SMTP TLS port (465)
    pub smtp_tls: Option<String>,
    /// IMAP port (143)
    pub imap: Option<String>,
    /// IMAPS port (993)
    pub imaps: Option<String>,
    /// Dovecot LDA/LMTP unix socket inside container
    pub dovecot_lmtp: Option<String>,
    /// Postfix pickup unix socket inside container
    pub postfix_pickup: Option<String>,
}

pub struct MailServerPlugin;

impl MailServerPlugin {
    pub fn new() -> Self {
        Self
    }

    /// Default state for 3tched.com mail stack
    pub fn declared_state() -> MailServerState {
        MailServerState {
            container_name: "mail-3tched".to_string(),
            container_status: "Unknown".to_string(),
            domain: "3tched.com".to_string(),
            xray_socket_path: "/run/xray/mail-naive.sock".to_string(),
            dbus_service_name: "org.opdbus.MailServer.3tched".to_string(),
            endpoints: MailEndpoints {
                smtp_submission: Some("0.0.0.0:587".to_string()),
                smtp_tls: Some("0.0.0.0:465".to_string()),
                imap: Some("0.0.0.0:143".to_string()),
                imaps: Some("0.0.0.0:993".to_string()),
                dovecot_lmtp: Some("/var/spool/postfix/private/dovecot-lmtp".to_string()),
                postfix_pickup: Some("/var/spool/postfix/private/pickup".to_string()),
            },
            container_ip: None,
            healthy: false,
            last_error: None,
            devices: None,
            administration: MailAdministrationState::default(),
        }
    }

    /// Minimal HTTP-over-UnixSocket helper for Incus REST API
    async fn incus_api_get(path: &str) -> Result<simd_json::OwnedValue> {
        let socket_path = "/var/lib/incus/unix.socket";
        if !std::path::Path::new(socket_path).exists() {
            return Err(anyhow::anyhow!(
                "Incus Unix socket not found at {}",
                socket_path
            ));
        }

        let mut stream = tokio::net::UnixStream::connect(socket_path)
            .await
            .context("Failed to connect to Incus Unix socket")?;

        let request = format!(
            "GET {} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\r\n",
            path
        );
        stream.write_all(request.as_bytes()).await?;

        let mut response = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => response.extend_from_slice(&buf[..n]),
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => break,
            }
        }

        let body_start = if let Some(idx) = response.windows(4).position(|w| w == b"\r\n\r\n") {
            idx + 4
        } else if let Some(idx) = response.windows(2).position(|w| w == b"\n\n") {
            idx + 2
        } else {
            return Ok(simd_json::json!({}));
        };

        let mut body = response[body_start..].to_vec();
        let headers = std::str::from_utf8(&response[..body_start]).unwrap_or("");
        if headers
            .to_lowercase()
            .contains("transfer-encoding: chunked")
        {
            let mut decoded = Vec::new();
            let mut pos = 0;
            while pos < body.len() {
                let mut line_end = pos;
                while line_end < body.len() && body[line_end] != b'\n' {
                    line_end += 1;
                }
                if line_end >= body.len() {
                    break;
                }
                let line = std::str::from_utf8(&body[pos..line_end])
                    .unwrap_or("")
                    .trim();
                let size = usize::from_str_radix(line.split(';').next().unwrap_or("0").trim(), 16)
                    .unwrap_or(0);
                if size == 0 {
                    break;
                }
                pos = line_end + 1;
                if pos < body.len() && body[pos] == b'\r' {
                    pos += 1;
                }
                decoded.extend_from_slice(&body[pos..pos + size]);
                pos += size;
                if pos < body.len() && body[pos] == b'\r' {
                    pos += 1;
                }
                if pos < body.len() && body[pos] == b'\n' {
                    pos += 1;
                }
            }
            body = decoded;
        }

        let mut raw = body;
        let val: simd_json::OwnedValue =
            simd_json::from_slice(&mut raw).context("Failed to parse Incus API response")?;
        let metadata = val.get("metadata").cloned().unwrap_or(simd_json::json!({}));
        Ok(metadata)
    }

    /// Query incus for container status via REST API (AGENTS.md §4: no subprocess bypasses)
    async fn query_container_status(&self, name: &str) -> Result<(String, Option<String>)> {
        let inst = Self::incus_api_get(&format!("/1.0/instances/{}?recursion=1", name)).await?;

        let status = inst
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown")
            .to_string();

        let ip = inst
            .get("state")
            .and_then(|s| s.get("network"))
            .and_then(|n| n.get("eth0"))
            .and_then(|e| e.get("addresses"))
            .and_then(|a| a.as_array())
            .and_then(|addrs| {
                addrs.iter().find_map(|addr| {
                    if addr.get("family")?.as_str()? == "inet" {
                        addr.get("address")?.as_str().map(String::from)
                    } else {
                        None
                    }
                })
            });

        Ok((status, ip))
    }

    /// Check if container is Running as a proxy for mail health
    /// (AGENTS.md §4: incus exec is a subprocess bypass; we use container state instead)
    async fn check_mail_health(&self, container: &str) -> (bool, Option<String>) {
        match Self::incus_api_get(&format!("/1.0/instances/{}?recursion=1", container)).await {
            Ok(inst) => {
                let status = inst
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown");
                if status == "Running" {
                    (true, None)
                } else {
                    let err = format!("container_status={}", status);
                    (false, Some(err))
                }
            }
            Err(e) => {
                let err = format!("failed to query container: {}", e);
                (false, Some(err))
            }
        }
    }
}

impl Default for MailServerPlugin {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl StatePlugin for MailServerPlugin {
    fn metadata(&self) -> op_state::PluginMetadata {
        op_state::PluginMetadata {
            name: self.name().to_string(),
            version: self.version().to_string(),
            description: "Postfix/Dovecot state and native D-Bus administration for mail-3tched"
                .to_string(),
            author: None,
            license: None,
            dependencies: vec![
                "incus".to_string(),
                "postfix".to_string(),
                "dovecot".to_string(),
                "unix_socket".to_string(),
            ],
            dbus_services: vec!["org.opdbus.MailServer.3tched".to_string()],
            feature_schemas: vec![],
            object_schemas: std::collections::HashMap::new(),
        }
    }

    fn name(&self) -> &str {
        "mail_server"
    }

    fn version(&self) -> &str {
        "2.0.0"
    }

    fn schema(&self) -> Option<op_state_store::PluginSchema> {
        Some(mail_server_schema().subsidiary(|capability| matches!(capability, "mail.read")))
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().to_string(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: "unknown".to_string(),
                desired_hash: "unknown".to_string(),
            },
        })
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        Ok(ApplyResult {
            success: true,
            changes_applied: vec![],
            errors: vec![],
            checkpoint: None,
        })
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        Ok(true)
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        Ok(Checkpoint {
            id: uuid::Uuid::new_v4().to_string(),
            plugin: self.name().to_string(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: Value::null(),
            backend_checkpoint: None,
        })
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        Ok(())
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: true,
            supports_verification: true,
            atomic_operations: false,
        }
    }
}

pub(crate) fn mail_server_schema() -> PluginSchema {
    use op_state_store::FieldType;

    let endpoint_fields = {
        let mut fields = HashMap::new();
        fields.insert(
            "smtp_submission".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "SMTP submission endpoint (port 587)".to_string(),
                default: Some(json!("0.0.0.0:587")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "smtp_tls".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "SMTP TLS endpoint (port 465)".to_string(),
                default: Some(json!("0.0.0.0:465")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "imap".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "IMAP endpoint (port 143)".to_string(),
                default: Some(json!("0.0.0.0:143")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "imaps".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "IMAPS endpoint (port 993)".to_string(),
                default: Some(json!("0.0.0.0:993")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "dovecot_lmtp".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "Dovecot LMTP unix socket path inside container".to_string(),
                default: Some(json!("/var/spool/postfix/private/dovecot-lmtp")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields.insert(
            "postfix_pickup".to_string(),
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "Postfix pickup unix socket path inside container".to_string(),
                default: Some(json!("/var/spool/postfix/private/pickup")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        );
        fields
    };

    let mut schema = PluginSchema::builder("mail_server")
        .category("service")
        .version("2.0.0")
        .description(
            "Postfix/Dovecot mail administration through the mail-3tched native D-Bus owner",
        )
        .dependency("incus")
        .dependency("unix_socket")
        .field(
            "container_name",
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Incus container name running the mail stack".to_string(),
                default: Some(json!("mail-3tched")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        )
        .field(
            "container_status",
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Container runtime status".to_string(),
                default: Some(json!("Unknown")),
                example: None,
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        )
        .field(
            "domain",
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Primary mail domain".to_string(),
                default: Some(json!("3tched.com")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        )
        .field(
            "xray_socket_path",
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "Unix socket path for Xray naive routing integration".to_string(),
                default: Some(json!("/run/xray/mail-naive.sock")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        )
        .field(
            "dbus_service_name",
            FieldSchema {
                field_type: FieldType::String,
                required: true,
                description: "D-Bus service name registered for this mail instance".to_string(),
                default: Some(json!("org.opdbus.MailServer.3tched")),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        )
        .field(
            "endpoints",
            FieldSchema {
                field_type: FieldType::Object(endpoint_fields),
                required: true,
                description: "Active mail service endpoints".to_string(),
                default: Some(json!({})),
                example: None,
                constraints: Vec::new(),
                read_only: false,
                read_only_when: None,
            },
        )
        .field(
            "container_ip",
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "Container IPv4 address".to_string(),
                default: None,
                example: None,
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        )
        .field(
            "healthy",
            FieldSchema {
                field_type: FieldType::Boolean,
                required: true,
                description: "Whether the mail stack is healthy".to_string(),
                default: Some(json!(false)),
                example: None,
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        )
        .field(
            "last_error",
            FieldSchema {
                field_type: FieldType::String,
                required: false,
                description: "Last error message if unhealthy".to_string(),
                default: None,
                example: None,
                constraints: Vec::new(),
                read_only: true,
                read_only_when: None,
            },
        )
        .example(json!({
            "container_name": "mail-3tched",
            "container_status": "Running",
            "domain": "3tched.com",
            "xray_socket_path": "/run/xray/mail-naive.sock",
            "dbus_service_name": "org.opdbus.MailServer.3tched",
            "endpoints": {
                "smtp_submission": "0.0.0.0:587",
                "smtp_tls": "0.0.0.0:465",
                "imap": "0.0.0.0:143",
                "imaps": "0.0.0.0:993",
                "dovecot_lmtp": "/var/spool/postfix/private/dovecot-lmtp",
                "postfix_pickup": "/var/spool/postfix/private/pickup"
            },
            "healthy": true,
            "last_error": null,
            "administration": {
                "revision": 0,
                "domains": [],
                "mailboxes": [],
                "aliases": [],
                "queue": {"messages": 0, "bytes": 0, "observed_at_unix": 0}
            }
        }))
        .build();

    let derived_state = super::schemars_adapter::plugin_schema_from_json(
        "mail_server",
        "2.0.0",
        "Postfix/Dovecot mail administration",
        &serde_json::to_value(schemars::schema_for!(MailServerState))
            .expect("mail state schema serializes"),
    );
    let mut administration = derived_state
        .fields
        .get("administration")
        .cloned()
        .expect("mail administration field is derived");
    administration.read_only = true;
    administration.description =
        "Native Postfix/Dovecot domains, mailboxes, aliases, quotas and queue summary".into();
    schema
        .fields
        .insert("administration".to_string(), administration);

    schema.methods.insert(
        "add_domain".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DomainInput,
            DomainMutationOutput,
        >(
            "AddDomain",
            op_state_store::SideEffect::Mutation,
            false,
            "mail.write",
            "mut.service.mail.domain.add@v1",
        ),
    );
    schema.methods.insert(
        "remove_domain".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            DomainInput,
            DomainMutationOutput,
        >(
            "RemoveDomain",
            op_state_store::SideEffect::Mutation,
            false,
            "mail.write",
            "mut.service.mail.domain.remove@v1",
        ),
    );
    schema.methods.insert(
        "add_mailbox".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AddMailboxInput,
            MailboxMutationOutput,
        >(
            "AddMailbox",
            op_state_store::SideEffect::Mutation,
            false,
            "mail.write",
            "mut.service.mail.mailbox.add@v1",
        ),
    );
    schema.methods.insert(
        "remove_mailbox".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RemoveMailboxInput,
            MailboxMutationOutput,
        >(
            "RemoveMailbox",
            op_state_store::SideEffect::Mutation,
            false,
            "mail.write",
            "mut.service.mail.mailbox.remove@v1",
        ),
    );
    schema.methods.insert(
        "add_alias".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            AliasInput,
            AliasMutationOutput,
        >(
            "AddAlias",
            op_state_store::SideEffect::Mutation,
            false,
            "mail.write",
            "mut.service.mail.alias.add@v1",
        ),
    );
    schema.methods.insert(
        "remove_alias".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            RemoveAliasInput,
            AliasMutationOutput,
        >(
            "RemoveAlias",
            op_state_store::SideEffect::Mutation,
            false,
            "mail.write",
            "mut.service.mail.alias.remove@v1",
        ),
    );
    schema.methods.insert(
        "set_quota".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            QuotaInput,
            QuotaMutationOutput,
        >(
            "SetQuota",
            op_state_store::SideEffect::Mutation,
            false,
            "mail.write",
            "mut.service.mail.quota.set@v1",
        ),
    );
    schema.methods.insert(
        "get_queue".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            super::plugin_scaffold_helpers::EmptyInput,
            GetQueueOutput,
        >(
            "GetQueue",
            op_state_store::SideEffect::Read,
            true,
            "mail.read",
            "obs.service.mail.queue.get@v1",
        ),
    );
    schema.methods.insert(
        "flush_queue".to_string(),
        super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
            super::plugin_scaffold_helpers::EmptyInput,
            FlushQueueOutput,
        >(
            "FlushQueue",
            op_state_store::SideEffect::Mutation,
            false,
            "mail.write",
            "mut.service.mail.queue.flush@v1",
        ),
    );
    schema.capabilities.insert(
        "mail.write".to_string(),
        op_state_store::CapabilityDecl {
            id: "mail.write".to_string(),
            description: "Grants: add_domain, remove_domain, add_mailbox, remove_mailbox, add_alias, remove_alias, set_quota, flush_queue.".to_string(),
        },
    );
    schema.capabilities.insert(
        "mail.read".to_string(),
        op_state_store::CapabilityDecl {
            id: "mail.read".to_string(),
            description: "Grants: get_queue, connect.".to_string(),
        },
    );

    schema
}

// Self-registration: the plugin registry discovers this via inventory
// (single source of the catalog; no central dispatch list).
inventory::submit! {
    crate::default_registry::PluginReg::new("mail_server", |_ctx| std::sync::Arc::new(MailServerPlugin::new()))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct DomainInput {
    pub domain: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AddMailboxInput {
    pub domain: String,
    pub user: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b8a9794d56499118e1a738d8_structured-v3_2","chunk_sha256":"f04d21e88a02a9d741c89ffee3e3bd9a9051db68946f9ac5b71a2f5711f519a9","source_sha256":"f9b27fe912bd240403368cef72243426e72aa4e2f93234cf5c4d73b87d9a037b","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-5.1.md","version_id":"ver_b8a9794d56499118e1a738d8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"42caacb21fd3181613c54bfeaef6f9afa3f00de80a95efec16c50629941baa32","st":[44,680,3],"unstructured":"yes","semantic_type_hint":"password"} */ /// Dovecot passwd-file value, including its password scheme prefix.
    /// The native owner never returns this credential.
    #[schemars(extend("x-secret" = true))]
    pub password_hash: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AliasInput {
    pub domain: String,
    pub alias: String,
    pub destination: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RemoveMailboxInput {
    pub domain: String,
    pub user: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct RemoveAliasInput {
    pub domain: String,
    pub alias: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct QuotaInput {
    pub domain: String,
    pub user: String,
    pub quota_mb: u32,
}

#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct MailAdministrationState {
    pub revision: u64,
    pub domains: Vec<String>,
    pub mailboxes: Vec<MailMailbox>,
    pub aliases: Vec<MailAlias>,
    pub queue: MailQueueSummary,
}

#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct MailMailbox {
    pub address: String,
    pub maildir: String,
    pub quota_bytes: Option<u64>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct MailAlias {
    pub address: String,
    pub destination: String,
}

#[derive(
    Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
pub struct MailQueueSummary {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"71fabe6b527fe89ef6861bc04821c7078a50f243bace0e79049fe4a4034f2292","st":[8,910,3],"unstructured":"no","semantic_type_hint":"count"} */ pub messages: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4da40ed4f15326cf2c380675015c22ff3bb4e3478311bc816fd729ff5bf59c45","st":[62,920,3],"unstructured":"no","semantic_type_hint":"size"} */ pub bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1534","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"839f00c99bc6e3f02a023c5288445f8a9a1e5471b2c39202956c75520dc15c7c","st":[68,950,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub observed_at_unix: i64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct DomainMutationOutput {
    pub domain: String,
    pub changed: bool,
    pub domains: Vec<String>,
    pub revision: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct MailboxMutationOutput {
    pub address: String,
    pub maildir: String,
    pub quota_bytes: Option<u64>,
    pub changed: bool,
    pub maildir_preserved: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AliasMutationOutput {
    pub address: String,
    pub destination: Option<String>,
    pub changed: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct QuotaMutationOutput {
    pub address: String,
    pub quota_bytes: u64,
    pub revision: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct MailQueueRecipient {
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"b05563e945bededb77f217b5d34820968d2829c044906163dbfd078f6cfb2cfa","st":[18,940,3],"unstructured":"yes","semantic_type_hint":"email_address"} */ pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[20,980],"pii":[1620,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9b999b5be520c1f9f425d2771d2f8c2b546d2059fd9e24b2dccded5ab16f3fd","st":[18,900,3],"unstructured":"yes","semantic_type_hint":"email_address"} */ pub original_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"61af789bc6b1e1594272e922d30610186dfbfa623f9f5d5ff79337c7123dff64","st":[19,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Postfix's reason class, such as `defer` or `bounce`.
    pub reason_kind: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33f939432e7aefc02a2b3a73477b7a93b6704feb539ddfa2238c9bd450340222","st":[14,360,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub delay_reason: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct MailQueueEntry {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49cf9e686da004e7313cd6e1aece81a379a056db8f1fafdbb24821ac106fc8b5","st":[57,760,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub queue_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1ae730df1ed482faa8932e65729318f55e80f95b200b4af0a77bc2ba158c65b4","st":[57,840,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub queue_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_806","chunk_sha256":"ef6b5dd9ecbf77f952c502b59b7e71d7990d40e7df92f1ebadc36439d879bdde","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","pii":[770,590]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f920e3fad0ce2c5a80145ae6999706713991bf67a2d81c972edb0b15e35c3eeb","st":[68,930,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub arrival_time: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"096fc8b4ce7a9a23d4908ed2407801f16b7953b53a33ca92f9e752e7e3134f25","st":[62,960,3],"unstructured":"no","semantic_type_hint":"size"} */ pub message_size: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df937cb8a7aab7a4b6a4ade28b9d145836c3de05c48df53c2af0771229a43a3a","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub forced_expire: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,1000],"pii":[1780,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"31d5c9e8820a8529d672b2a0c461b07f6d0c03fd575c2eadb4ebe79ec6e6c8e9","st":[18,800,3],"unstructured":"yes","semantic_type_hint":"email_address"} */ pub sender: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[1940,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb42f7c3f36b423b229a830575acd72954b3172d5494d337457b8789fed4b649","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub recipients: Vec<MailQueueRecipient>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct GetQueueOutput {
    pub entries: Vec<MailQueueEntry>,
    pub summary: MailQueueSummary,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct FlushQueueOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1531","chunk_sha256":"7b20464d20230e9a866de1179ef0cc58b38b0d0be926e4bae2dc5f0eef20603b","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"99d27ab3b37a9816f2375a5fc11a32c97fa46c36d5e420014283f4e824f043e6","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True once Postfix accepted the at-least-once flush trigger. A lost
    /// transport reply can require readback and a repeat trigger.
    pub accepted: bool,
    pub before: MailQueueSummary,
    pub after: MailQueueSummary,
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "mail_server",
        contract_sha256: "e94e868a3a473d1098aae4c4f1e8de9e99c79ecf757f76735cc79667fae65c01",
        annotations_json: r####"{
"group#cf29f705a37addb57ac22f7f979a875075ab4a9792a049f2dd5afcfa869626f6":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cf29f705a37addb57ac22f7f979a875075ab4a9792a049f2dd5afcfa869626f6","st":[50,340,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/smtp_submission"]},
"group#fd61fdf817c985a3b7e8e77b1e45cae2c83de2f8383d9aca34fb87a2328e222b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fd61fdf817c985a3b7e8e77b1e45cae2c83de2f8383d9aca34fb87a2328e222b","st":[71,320,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/smtp_tls"]},
"group#f7cf32b458b6880c2646857e7e2f9934a298ec7b1159a4143cf896bc96c129b0":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f7cf32b458b6880c2646857e7e2f9934a298ec7b1159a4143cf896bc96c129b0","st":[50,290,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/imap"]},
"group#c68f6ad14f7af7007165f90e225cae0fbd9b11c1f9b415b651127445460eae87":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c68f6ad14f7af7007165f90e225cae0fbd9b11c1f9b415b651127445460eae87","st":[71,300,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/imaps"]},
"group#5a22a7e107cf67c499b00617c1f2272c44093adaca3e19e5bd939242a2883929":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5a22a7e107cf67c499b00617c1f2272c44093adaca3e19e5bd939242a2883929","st":[22,1000,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/dovecot_lmtp"]},
"group#0ca66e331e5b8fc965a5486d34a995c326611fb35395baaefe0037700329967b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0ca66e331e5b8fc965a5486d34a995c326611fb35395baaefe0037700329967b","st":[22,1000,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/postfix_pickup"]},
"group#1ea42c8876465a2d25f1851c7aaf284c47af6b5a1577e55117132099b9105d03":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"1ea42c8876465a2d25f1851c7aaf284c47af6b5a1577e55117132099b9105d03","st":[64,1000,3],"unstructured":"yes","targets":["state#/fields/container_status"]},
"group#42caacb21fd3181613c54bfeaef6f9afa3f00de80a95efec16c50629941baa32":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b8a9794d56499118e1a738d8_structured-v3_2","chunk_sha256":"f04d21e88a02a9d741c89ffee3e3bd9a9051db68946f9ac5b71a2f5711f519a9","source_sha256":"f9b27fe912bd240403368cef72243426e72aa4e2f93234cf5c4d73b87d9a037b","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-5.1.md","version_id":"ver_b8a9794d56499118e1a738d8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"42caacb21fd3181613c54bfeaef6f9afa3f00de80a95efec16c50629941baa32","st":[44,680,3],"unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/password_hash"]},
"group#71fabe6b527fe89ef6861bc04821c7078a50f243bace0e79049fe4a4034f2292":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"71fabe6b527fe89ef6861bc04821c7078a50f243bace0e79049fe4a4034f2292","st":[8,910,3],"unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/messages","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/messages"]},
"group#4da40ed4f15326cf2c380675015c22ff3bb4e3478311bc816fd729ff5bf59c45":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"4da40ed4f15326cf2c380675015c22ff3bb4e3478311bc816fd729ff5bf59c45","st":[62,920,3],"unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/bytes","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/bytes"]},
"group#839f00c99bc6e3f02a023c5288445f8a9a1e5471b2c39202956c75520dc15c7c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1534","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"839f00c99bc6e3f02a023c5288445f8a9a1e5471b2c39202956c75520dc15c7c","st":[68,950,3],"unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/observed_at_unix","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/observed_at_unix"]},
"group#b05563e945bededb77f217b5d34820968d2829c044906163dbfd078f6cfb2cfa":{"direct_pii":"yes","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"b05563e945bededb77f217b5d34820968d2829c044906163dbfd078f6cfb2cfa","st":[18,940,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/address"]},
"group#c9b999b5be520c1f9f425d2771d2f8c2b546d2059fd9e24b2dccded5ab16f3fd":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[20,980],"pii":[1620,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9b999b5be520c1f9f425d2771d2f8c2b546d2059fd9e24b2dccded5ab16f3fd","st":[18,900,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/original_address"]},
"group#61af789bc6b1e1594272e922d30610186dfbfa623f9f5d5ff79337c7123dff64":{"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"61af789bc6b1e1594272e922d30610186dfbfa623f9f5d5ff79337c7123dff64","st":[19,490,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/reason_kind"]},
"group#33f939432e7aefc02a2b3a73477b7a93b6704feb539ddfa2238c9bd450340222":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"33f939432e7aefc02a2b3a73477b7a93b6704feb539ddfa2238c9bd450340222","st":[14,360,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/delay_reason"]},
"group#49cf9e686da004e7313cd6e1aece81a379a056db8f1fafdbb24821ac106fc8b5":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49cf9e686da004e7313cd6e1aece81a379a056db8f1fafdbb24821ac106fc8b5","st":[57,760,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/queue_name"]},
"group#1ae730df1ed482faa8932e65729318f55e80f95b200b4af0a77bc2ba158c65b4":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1ae730df1ed482faa8932e65729318f55e80f95b200b4af0a77bc2ba158c65b4","st":[57,840,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/queue_id"]},
"group#f920e3fad0ce2c5a80145ae6999706713991bf67a2d81c972edb0b15e35c3eeb":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_806","chunk_sha256":"ef6b5dd9ecbf77f952c502b59b7e71d7990d40e7df92f1ebadc36439d879bdde","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","pii":[770,590]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f920e3fad0ce2c5a80145ae6999706713991bf67a2d81c972edb0b15e35c3eeb","st":[68,930,3],"unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/arrival_time"]},
"group#096fc8b4ce7a9a23d4908ed2407801f16b7953b53a33ca92f9e752e7e3134f25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"096fc8b4ce7a9a23d4908ed2407801f16b7953b53a33ca92f9e752e7e3134f25","st":[62,960,3],"unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/message_size"]},
"group#df937cb8a7aab7a4b6a4ade28b9d145836c3de05c48df53c2af0771229a43a3a":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df937cb8a7aab7a4b6a4ade28b9d145836c3de05c48df53c2af0771229a43a3a","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/forced_expire"]},
"group#31d5c9e8820a8529d672b2a0c461b07f6d0c03fd575c2eadb4ebe79ec6e6c8e9":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,1000],"pii":[1780,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"31d5c9e8820a8529d672b2a0c461b07f6d0c03fd575c2eadb4ebe79ec6e6c8e9","st":[18,800,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/sender"]},
"group#eb42f7c3f36b423b229a830575acd72954b3172d5494d337457b8789fed4b649":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[1940,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb42f7c3f36b423b229a830575acd72954b3172d5494d337457b8789fed4b649","st":[3,960,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/recipients"]},
"group#99d27ab3b37a9816f2375a5fc11a32c97fa46c36d5e420014283f4e824f043e6":{"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1531","chunk_sha256":"7b20464d20230e9a866de1179ef0cc58b38b0d0be926e4bae2dc5f0eef20603b","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"99d27ab3b37a9816f2375a5fc11a32c97fa46c36d5e420014283f4e824f043e6","st":[1,1000,3],"unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/accepted"]},
"group#cd8109c2cee0c87479378a21e092e93b2695c63ec495ab0dfaa88597847c9fcc":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[20,990],"pii":[1050,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd8109c2cee0c87479378a21e092e93b2695c63ec495ab0dfaa88597847c9fcc","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/administration"]},
"group#250505886810000957f8c84725b4df0d91c75cfe689eccfb80b79895151da6ca":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[10,990],"pii":[1230,360]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"250505886810000957f8c84725b4df0d91c75cfe689eccfb80b79895151da6ca","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases"]},
"group#65b83666b833d583f7afb81fd85d6f953192aa093f42c5020767ae11f6fff950":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"structural_metadata","ip":[10,990],"pii":[1020,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"65b83666b833d583f7afb81fd85d6f953192aa093f42c5020767ae11f6fff950","st":[65,880,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array"]},
"group#512865902017973b60553054a829923739c4856bab4fb81bfa1507ffd981f963":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[1670,160]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"512865902017973b60553054a829923739c4856bab4fb81bfa1507ffd981f963","st":[18,880,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array/object/address"]},
"group#384e1759a63dc5e3c50aaa95ad23c8fbd98add5420c7f8df70646363ea56a2db":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[10,1000],"pii":[1280,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"384e1759a63dc5e3c50aaa95ad23c8fbd98add5420c7f8df70646363ea56a2db","st":[66,410,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array/object/destination"]},
"group#1cabc0b510bb7bacc6cf62806786788f548b0f51e7fffa5b721b2fa0fabaf610":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1cabc0b510bb7bacc6cf62806786788f548b0f51e7fffa5b721b2fa0fabaf610","st":[3,860,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/domains"]},
"group#e5dfd44b971ac17551eac086cbb61fa238249df2c83a95af3b89b6f297d72433":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5dfd44b971ac17551eac086cbb61fa238249df2c83a95af3b89b6f297d72433","st":[16,830,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/domains/field_type/array"]},
"group#a3a04099d69d0467a38203bb3ee523191624d61499f7b69044e468ff4ce20208":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[10,990],"pii":[780,240]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a3a04099d69d0467a38203bb3ee523191624d61499f7b69044e468ff4ce20208","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes"]},
"group#bee1b1b1bf329e59e14f657151e48ea8a8560606fea890c7967cb556bfd18832":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[10,990],"pii":[970,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bee1b1b1bf329e59e14f657151e48ea8a8560606fea890c7967cb556bfd18832","st":[3,790,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array"]},
"group#08426c0b17815e46291daecb2e0874a842238d89c2989b589047e7ee4f423c2e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[1430,280]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08426c0b17815e46291daecb2e0874a842238d89c2989b589047e7ee4f423c2e","st":[18,940,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/address"]},
"group#0d14b9ba20cd2482e2df8f0d9257bc15d16a17d0c4b7053d70fe33ad008a8447":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[0,1000],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d14b9ba20cd2482e2df8f0d9257bc15d16a17d0c4b7053d70fe33ad008a8447","st":[22,980,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/maildir"]},
"group#dde7fcd9416b238d19273f2592bced5fe8811953f65b823b46f8fb47139bfa07":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"application_component","ip":[0,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dde7fcd9416b238d19273f2592bced5fe8811953f65b823b46f8fb47139bfa07","st":[62,900,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/quota_bytes"]},
"group#dbe762254b3022307cbcf3e1f764691ec8bd0741f50dff9c87b9485cbe6d174e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dbe762254b3022307cbcf3e1f764691ec8bd0741f50dff9c87b9485cbe6d174e","st":[65,980,3],"unstructured":"unresolved","targets":["state#/fields/administration/field_type/object/queue"]},
"group#329fcc770417fe9030051923618555dab5f41a9b517b4be5f369dc667819740a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"329fcc770417fe9030051923618555dab5f41a9b517b4be5f369dc667819740a","st":[62,800,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/bytes"]},
"group#344f5f39b85f0f4f011c77046d0e39899606747f2c69ce56ebc926301ac605a0":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"344f5f39b85f0f4f011c77046d0e39899606747f2c69ce56ebc926301ac605a0","st":[8,900,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/messages"]},
"group#f5d5e09350be4c6520c602e60d6c34b9141aa753490cf61897ebb87d909e7824":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"f5d5e09350be4c6520c602e60d6c34b9141aa753490cf61897ebb87d909e7824","st":[68,970,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/observed_at_unix"]},
"group#716b6d23374b1360b163663786b0a959a3af3c1398b2684285cf534f97c083f8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"716b6d23374b1360b163663786b0a959a3af3c1398b2684285cf534f97c083f8","st":[76,820,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/revision"]},
"group#8f9684da9968f7a3133b169a5d0cfc446eaf0289ecc0ef70baba8e74701d34c3":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f9684da9968f7a3133b169a5d0cfc446eaf0289ecc0ef70baba8e74701d34c3","st":[31,1000,3],"unstructured":"yes","targets":["state#/fields/container_ip"]},
"group#f4586fa5a44179be91dd1d0d56c832b4d88962361b6a111daca56900788c7930":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4586fa5a44179be91dd1d0d56c832b4d88962361b6a111daca56900788c7930","st":[57,790,3],"unstructured":"yes","targets":["state#/fields/container_name"]},
"group#9277e13369c975ca673346f2c196577b988fc6c5eff04462f35a1b39b6fdf12c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9277e13369c975ca673346f2c196577b988fc6c5eff04462f35a1b39b6fdf12c","st":[57,740,3],"unstructured":"yes","targets":["state#/fields/dbus_service_name"]},
"group#71dca4710f4f4315f2acaaf60291cd213e2f54f6777a29dcb693360c468bef0c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71dca4710f4f4315f2acaaf60291cd213e2f54f6777a29dcb693360c468bef0c","st":[16,1000,3],"unstructured":"yes","targets":["state#/fields/domain"]},
"group#7acf63dc3800a1cf2511ba4383e49f16839a997637bf0bdfe268e084b4fa2d64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7acf63dc3800a1cf2511ba4383e49f16839a997637bf0bdfe268e084b4fa2d64","st":[65,740,3],"unstructured":"yes","targets":["state#/fields/endpoints"]},
"group#3afa6f2059093b54f8d7b6a0c89fd3a1500a238a06007ed19e550e6a33bdc401":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3afa6f2059093b54f8d7b6a0c89fd3a1500a238a06007ed19e550e6a33bdc401","st":[1,990,3],"unstructured":"no","targets":["state#/fields/healthy"]},
"group#0cb6aa3c9a3556db6f29c7cfc642ffe711aa010f3156d84a2fce0f1b7ccb82b6":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[520,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0cb6aa3c9a3556db6f29c7cfc642ffe711aa010f3156d84a2fce0f1b7ccb82b6","st":[20,1000,3],"unstructured":"yes","targets":["state#/fields/last_error"]},
"group#d449952960f700b81b1b83b0424713931662093b50940bb8f7ef65a66ba1553c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d449952960f700b81b1b83b0424713931662093b50940bb8f7ef65a66ba1553c","st":[22,1000,3],"unstructured":"yes","targets":["state#/fields/xray_socket_path"]},
"group#ae3205bd4e1dabee77f9965027bd140cd78b9c6e37db487264fe5c76bc81291c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[1040,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ae3205bd4e1dabee77f9965027bd140cd78b9c6e37db487264fe5c76bc81291c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args"]},
"group#441690865ab1f9f399a485bcf20d9f022f6b10fd6287d666bd57c3aa036ef125":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[1090,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"441690865ab1f9f399a485bcf20d9f022f6b10fd6287d666bd57c3aa036ef125","st":[73,590,3],"unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/alias"]},
"group#567f4f11177c718be2fe5e0210922477f819acac29096a994351e77f0686f42f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[10,990],"pii":[1110,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"567f4f11177c718be2fe5e0210922477f819acac29096a994351e77f0686f42f","st":[18,840,3],"unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/destination"]},
"group#d28f6c27394581ffbc225e2c8a4e3a91a2545d9cbbaa36ca561d4f4307a7e77f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[230,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d28f6c27394581ffbc225e2c8a4e3a91a2545d9cbbaa36ca561d4f4307a7e77f","st":[16,990,3],"unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/domain"]},
"group#87ea4488d01dcf6153b996a903a48ca2050fdf65d336bd1849788e05f0851576":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[1010,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"87ea4488d01dcf6153b996a903a48ca2050fdf65d336bd1849788e05f0851576","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns"]},
"group#06e19ffe1a7f093836a1d8f11d03ca21f17295926158c6cfc07ed899137a2dbe":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,990],"pii":[1690,150]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06e19ffe1a7f093836a1d8f11d03ca21f17295926158c6cfc07ed899137a2dbe","st":[18,980,3],"unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns/properties/address"]},
"group#58baf4b521ae2032288aee62276ced542a46024ab4a3618a71d5fa37148546af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"58baf4b521ae2032288aee62276ced542a46024ab4a3618a71d5fa37148546af","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_alias#/methods/add_alias/returns/properties/changed"]},
"group#133a67e1e33f3d873ee903ce621a617e2fce65f45ee08a8d78ec3982c0cbb220":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,990],"pii":[1330,360]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"133a67e1e33f3d873ee903ce621a617e2fce65f45ee08a8d78ec3982c0cbb220","st":[18,800,3],"unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns/properties/destination"]},
"group#1b10540538e8cc3580ee80e948024e6e07a12f3c393e39edc0e9da60abda64d7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b10540538e8cc3580ee80e948024e6e07a12f3c393e39edc0e9da60abda64d7","st":[30,660,3],"unstructured":"no","targets":["method_result:add_alias#/methods/add_alias/returns/properties/revision"]},
"group#a02b982263b592a78b8c41f67894b7e57843ad876ce519e698282628cd8b22f1":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[10,990],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a02b982263b592a78b8c41f67894b7e57843ad876ce519e698282628cd8b22f1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_domain#/methods/add_domain/args"]},
"group#a05508ea606d095308ff76dba75ea03c63f704d7b348b221c1e3b88ea0ba0aa3":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a05508ea606d095308ff76dba75ea03c63f704d7b348b221c1e3b88ea0ba0aa3","st":[16,1000,3],"unstructured":"yes","targets":["method_input:add_domain#/methods/add_domain/args/properties/domain"]},
"group#12bdf5dd257ae87435255709d0f6afe18aa768fd2ae113b5bef9fd181e70efe7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"12bdf5dd257ae87435255709d0f6afe18aa768fd2ae113b5bef9fd181e70efe7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns"]},
"group#ccc79d95f3a4d84174ab91d138fc35d3f4cf3ddda2ed1634d86c9dc3d65dc870":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ccc79d95f3a4d84174ab91d138fc35d3f4cf3ddda2ed1634d86c9dc3d65dc870","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_domain#/methods/add_domain/returns/properties/changed"]},
"group#568817f8e88f5d3ef78655cb8ab9e89d0e88e620f09e3bc9244ad4053ace0f61":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"568817f8e88f5d3ef78655cb8ab9e89d0e88e620f09e3bc9244ad4053ace0f61","st":[16,1000,3],"unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domain"]},
"group#8935da1c5f127e7ac8b6d73183942dc3d3f2705499f0e169834e693e9a66301e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8935da1c5f127e7ac8b6d73183942dc3d3f2705499f0e169834e693e9a66301e","st":[3,980,3],"unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domains"]},
"group#2afae5114b8cd795ba9550b1f675ddd3745d66d3d90be9a63c7ff5376d5e88a9":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"application_component","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2afae5114b8cd795ba9550b1f675ddd3745d66d3d90be9a63c7ff5376d5e88a9","st":[16,940,3],"unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domains/items"]},
"group#3a6ebb85dfc6529d8af450af6364986e315474725e11139eadf8a495a861a46b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a6ebb85dfc6529d8af450af6364986e315474725e11139eadf8a495a861a46b","st":[76,570,3],"unstructured":"no","targets":["method_result:add_domain#/methods/add_domain/returns/properties/revision"]},
"group#a1e3d44ab2f597d5e9bd06d1726a4c625dedbfb2bea67dc31674709ad55075d5":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[10,990],"pii":[1340,470]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a1e3d44ab2f597d5e9bd06d1726a4c625dedbfb2bea67dc31674709ad55075d5","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args"]},
"group#f830dffb47db67508363f8e29e86c2f8e3909ed75227af7416d04e3091570f8d":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[10,990],"pii":[440,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f830dffb47db67508363f8e29e86c2f8e3909ed75227af7416d04e3091570f8d","st":[16,990,3],"unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/domain"]},
"group#90de90c844a03e50811905b1ef3dda58bb669e22d5ba7a9479f67888376d1770":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[1040,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"90de90c844a03e50811905b1ef3dda58bb669e22d5ba7a9479f67888376d1770","st":[73,810,3],"unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/user"]},
"group#cff23d1b82366ee831a9617dba821463479b3bc73f2d518cc078245330676256":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[760,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cff23d1b82366ee831a9617dba821463479b3bc73f2d518cc078245330676256","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns"]},
"group#9882713e2b7743f9ddd96b9185aa9879be2001e74fad2b5bd89d22b9f7e819aa":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[10,1000],"pii":[1810,280]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9882713e2b7743f9ddd96b9185aa9879be2001e74fad2b5bd89d22b9f7e819aa","st":[18,990,3],"unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/address"]},
"group#65a81d9556b65b7e60b0862b1438ad2fd6ca1ceec7c126d75350a85a8609f1c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"65a81d9556b65b7e60b0862b1438ad2fd6ca1ceec7c126d75350a85a8609f1c8","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/changed"]},
"group#05b952d327e562bb7e5acb8baf8ed8b228e60eee17eae8de2350ee3720a5eb7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05b952d327e562bb7e5acb8baf8ed8b228e60eee17eae8de2350ee3720a5eb7b","st":[22,960,3],"unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/maildir"]},
"group#8e1cf395f21a1b6d897c33c8e271c8e6cb8d40b128d9d9ca718b5f12ea4fc1da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8e1cf395f21a1b6d897c33c8e271c8e6cb8d40b128d9d9ca718b5f12ea4fc1da","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/maildir_preserved"]},
"group#b5ca18e2aa3dfa30305d9a4e0ad1779effe8ab64bbbe0a0aaaf1f43d3ca09a48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b5ca18e2aa3dfa30305d9a4e0ad1779effe8ab64bbbe0a0aaaf1f43d3ca09a48","st":[62,720,3],"unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/quota_bytes"]},
"group#27f0002d2c7fbf6908a60ed5868b73fb9108d187858b9d4dbb8e9c4445dbb0db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27f0002d2c7fbf6908a60ed5868b73fb9108d187858b9d4dbb8e9c4445dbb0db","st":[76,710,3],"unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/revision"]},
"group#9ad22b09db8bf32b49183788860715dcf20f8b2d328638f65d20631a1adbfa47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9ad22b09db8bf32b49183788860715dcf20f8b2d328638f65d20631a1adbfa47","st":[65,1000,2],"unstructured":"yes","targets":["method_input:flush_queue#/methods/flush_queue/args"]},
"group#f85edd3f002a6c97de834264dcaae91613ba7c908869769d63abc35a6d2246d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f85edd3f002a6c97de834264dcaae91613ba7c908869769d63abc35a6d2246d3","st":[65,1000,2],"unstructured":"yes","targets":["method_result:flush_queue#/methods/flush_queue/returns"]},
"group#91865448aa78a6643d9639817e9913033053b01d74b38e1c4429e21746416990":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"91865448aa78a6643d9639817e9913033053b01d74b38e1c4429e21746416990","st":[65,930,3],"unstructured":"yes","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary"]},
"group#5be37d3f4680a497e6b28e7dfb3d9d7b5f2eba69d5ba76a0b1ee0c5f8c92c8cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5be37d3f4680a497e6b28e7dfb3d9d7b5f2eba69d5ba76a0b1ee0c5f8c92c8cc","st":[65,660,3],"unstructured":"unresolved","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/after"]},
"group#5535394e1966127b947f1a6592bba52c242acbd5bab3b5d573544a7ffe714d29":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[210,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5535394e1966127b947f1a6592bba52c242acbd5bab3b5d573544a7ffe714d29","st":[65,590,3],"unstructured":"unresolved","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/before"]},
"group#769857af32073ec472e7da56391d88d060d642178484c9d35c13841474168c03":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"769857af32073ec472e7da56391d88d060d642178484c9d35c13841474168c03","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_queue#/methods/get_queue/args"]},
"group#de412ecacda8c4619c92c2736abb5c1b85145fcb33a0df3b6c8cea1445643bed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[620,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"de412ecacda8c4619c92c2736abb5c1b85145fcb33a0df3b6c8cea1445643bed","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns"]},
"group#f8e771a92033cd6565b9106eddeb033eed373e0dc49819b1d7a27db4352db649":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[10,990],"pii":[760,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f8e771a92033cd6565b9106eddeb033eed373e0dc49819b1d7a27db4352db649","st":[65,930,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry"]},
"group#f3b13399c72562de4cd0048802924f3c3a940763c7af3e7c382575f3e2e13c3d":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[1740,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f3b13399c72562de4cd0048802924f3c3a940763c7af3e7c382575f3e2e13c3d","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/recipients/items"]},
"group#ad64547935258c2aff2784d6720986f4826a8d96d0d69430bc5c4b438a2b99a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[1390,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"ad64547935258c2aff2784d6720986f4826a8d96d0d69430bc5c4b438a2b99a1","st":[65,960,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient"]},
"group#1d70e78fa961139d43299bd696c76301c2a919a3015a951f171eff8a27fd43b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[1000,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d70e78fa961139d43299bd696c76301c2a919a3015a951f171eff8a27fd43b7","st":[3,980,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/entries"]},
"group#6a89407e2487f703d0bf6877b2358dc03ca567db1c31881b012584b225a1c419":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[1000,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6a89407e2487f703d0bf6877b2358dc03ca567db1c31881b012584b225a1c419","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/entries/items"]},
"group#9c5e954c6b2c019b00a54b633c9ab570800bf2f9939c44e16f4364a0be93a76b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c5e954c6b2c019b00a54b633c9ab570800bf2f9939c44e16f4364a0be93a76b","st":[59,540,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/summary"]},
"group#b49dc1361e425d55f7fe7abd953239b122e07020a657f9f3082ae3b3e633cccf":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[670,470]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b49dc1361e425d55f7fe7abd953239b122e07020a657f9f3082ae3b3e633cccf","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args"]},
"group#91e1986842f7c6f0de4f6117f17cc959d420bb117fa045e3680e75745905fe11":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[10,990],"pii":[930,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91e1986842f7c6f0de4f6117f17cc959d420bb117fa045e3680e75745905fe11","st":[24,370,3],"unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args/properties/alias"]},
"group#7fdec9fdf26d314d085adf1e2a5ec7f265ce973975ddd3f6a9929174d4fe5394":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[10,990],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fdec9fdf26d314d085adf1e2a5ec7f265ce973975ddd3f6a9929174d4fe5394","st":[16,1000,3],"unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args/properties/domain"]},
"group#56b8c72a0fcf29a08a1a6914d98db34874d28714ea8a4849330865461a6eac7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[810,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"56b8c72a0fcf29a08a1a6914d98db34874d28714ea8a4849330865461a6eac7e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns"]},
"group#641da5a05db4062e6f5ede071ae521f397f789180b92d4af1ce93734ad25fbfe":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[10,990],"pii":[1490,270]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"641da5a05db4062e6f5ede071ae521f397f789180b92d4af1ce93734ad25fbfe","st":[18,950,3],"unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/address"]},
"group#049fe66f44562c5894dd9db8d3620bfc7117fddf737dcba96510cb76769aac67":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"049fe66f44562c5894dd9db8d3620bfc7117fddf737dcba96510cb76769aac67","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/changed"]},
"group#95b9dc57ba933f43dda8755c6abb47ef22a83df839ef2c0b237be3ba2c018ade":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[20,990],"pii":[1220,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"95b9dc57ba933f43dda8755c6abb47ef22a83df839ef2c0b237be3ba2c018ade","st":[18,720,3],"unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/destination"]},
"group#8936fee4eb3d5a7e8a632b68fac1e175c8c596670ce6520b3061f3747363f390":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8936fee4eb3d5a7e8a632b68fac1e175c8c596670ce6520b3061f3747363f390","st":[76,760,3],"unstructured":"no","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/revision"]},
"group#7eca52c47182503bcdb8e28a94dcc6714e472578c6eb4e1bfa8c44d494917f82":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7eca52c47182503bcdb8e28a94dcc6714e472578c6eb4e1bfa8c44d494917f82","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_domain#/methods/remove_domain/args"]},
"group#b5be992fb3e59e722c0122029718da0524a1aceade5a35e39db6081c347bbb3d":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5be992fb3e59e722c0122029718da0524a1aceade5a35e39db6081c347bbb3d","st":[16,990,3],"unstructured":"yes","targets":["method_input:remove_domain#/methods/remove_domain/args/properties/domain"]},
"group#b02a0e223c09c99e7a5dfe2e30bdf5b96481918da65983cf4b7b6aa723814c6f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b02a0e223c09c99e7a5dfe2e30bdf5b96481918da65983cf4b7b6aa723814c6f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns"]},
"group#2d0ba7074b024742596ac45c0c402e036a43a6e9fbffa9eb05e380cc0f226ea9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2d0ba7074b024742596ac45c0c402e036a43a6e9fbffa9eb05e380cc0f226ea9","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/changed"]},
"group#fb49d9f8a7489d90eab884c796861bfec3e4aaaf53fcbaeb9aef01857adab2a2":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb49d9f8a7489d90eab884c796861bfec3e4aaaf53fcbaeb9aef01857adab2a2","st":[16,990,3],"unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domain"]},
"group#f0c8f23c1f3c42071bde67fbfd9d64d3e397ac86137924eddbae785380420969":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f0c8f23c1f3c42071bde67fbfd9d64d3e397ac86137924eddbae785380420969","st":[3,970,3],"unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domains"]},
"group#d79e403f5c62f95f572f529616570a83732d5ce8be7537ab2db0a0e1717202b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d79e403f5c62f95f572f529616570a83732d5ce8be7537ab2db0a0e1717202b8","st":[66,420,3],"unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domains/items"]},
"group#675eccd456b013092192ffe04259a510fb08de48961cbc088fc30d600741d85a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"675eccd456b013092192ffe04259a510fb08de48961cbc088fc30d600741d85a","st":[76,810,3],"unstructured":"no","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/revision"]},
"group#3a4b072139149669d26ddb9db539efb3fe177088a8fe0c67e645b52f632d3315":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[1320,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3a4b072139149669d26ddb9db539efb3fe177088a8fe0c67e645b52f632d3315","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args"]},
"group#fdaff9cda930431ec0938abaf9ac0fb180ffaaa867c97011c027553f8a8eee36":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[10,990],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdaff9cda930431ec0938abaf9ac0fb180ffaaa867c97011c027553f8a8eee36","st":[16,990,3],"unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args/properties/domain"]},
"group#451c07571dfbc84ae1a329b7fb9aad3cfcc58579e95f261dd8e1640f8150f8d9":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"451c07571dfbc84ae1a329b7fb9aad3cfcc58579e95f261dd8e1640f8150f8d9","st":[73,570,3],"unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args/properties/user"]},
"group#3ecc3aa9abd15804797ea367b704848311efe5b4f4b376d402d2ad19ec52aca9":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[970,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ecc3aa9abd15804797ea367b704848311efe5b4f4b376d402d2ad19ec52aca9","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns"]},
"group#a2e139d37f6cdb4a39d16fea634717f0addf5e2c7d509c5b99618153ce28daeb":{"direct_pii":"yes","domain":"communication","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_10","chunk_sha256":"ec08a98f129b36f6e184ef21da71d8c3365797fe538f009c25ae7ef5afafc9ef","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a2e139d37f6cdb4a39d16fea634717f0addf5e2c7d509c5b99618153ce28daeb","st":[18,940,3],"unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/address"]},
"group#ac2b6f25862fdfcb346e7ee0d52aafbc943ccbe6ae68e2476a411801c77b0c62":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ac2b6f25862fdfcb346e7ee0d52aafbc943ccbe6ae68e2476a411801c77b0c62","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/changed"]},
"group#a73b05fb9e6a270b1c5d33f6d033c01e71fe1e66e77d868f14ca0fdbf0b7d306":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[10,990],"pii":[480,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a73b05fb9e6a270b1c5d33f6d033c01e71fe1e66e77d868f14ca0fdbf0b7d306","st":[22,930,3],"unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/maildir"]},
"group#f1990e70526337955766a2c4bd46eaf908b4c7f5df19d32fc1d15e55c06df42d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f1990e70526337955766a2c4bd46eaf908b4c7f5df19d32fc1d15e55c06df42d","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/maildir_preserved"]},
"group#b7d6ce2ad4c661d075dfadf2f0310740716d4f4c6fc915ac3ae94d70126767b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b7d6ce2ad4c661d075dfadf2f0310740716d4f4c6fc915ac3ae94d70126767b7","st":[62,830,3],"unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/quota_bytes"]},
"group#63e8b0c32818a83f7f203a31da4b2a7d08aa8c9fa648c4447c59010a0c12e95d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63e8b0c32818a83f7f203a31da4b2a7d08aa8c9fa648c4447c59010a0c12e95d","st":[76,840,3],"unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/revision"]},
"group#52de247bcdc54e33f0bf99ebffc067e63213e3c3514c88047400ced882649718":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[520,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52de247bcdc54e33f0bf99ebffc067e63213e3c3514c88047400ced882649718","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args"]},
"group#9da402797620aa0ccb7ad5128c7d82b180f2281cd913f3e809e30c5ef4eb9b89":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9da402797620aa0ccb7ad5128c7d82b180f2281cd913f3e809e30c5ef4eb9b89","st":[16,960,3],"unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args/properties/domain"]},
"group#8ad15fd91d9104d4250eecd0da033f37a39c468c4081c01a3cbe1deac1ec249f":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ad15fd91d9104d4250eecd0da033f37a39c468c4081c01a3cbe1deac1ec249f","st":[62,820,3],"unstructured":"no","targets":["method_input:set_quota#/methods/set_quota/args/properties/quota_mb"]},
"group#505d28241ad505288d938f38c550109d5bfd77fa2202f07eb0f82e76171849e9":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"505d28241ad505288d938f38c550109d5bfd77fa2202f07eb0f82e76171849e9","st":[73,510,3],"unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args/properties/user"]},
"group#09a54ca8dcb985ecf948adafaec2b30549e11fc3f5f53a65dd61363015ec4b25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[660,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"09a54ca8dcb985ecf948adafaec2b30549e11fc3f5f53a65dd61363015ec4b25","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_quota#/methods/set_quota/returns"]},
"group#8c949a6e7645510a56236aa17339378503466dd5a9e95bd400e77051e80856e0":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,1000],"pii":[1510,210]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c949a6e7645510a56236aa17339378503466dd5a9e95bd400e77051e80856e0","st":[18,960,3],"unstructured":"yes","targets":["method_result:set_quota#/methods/set_quota/returns/properties/address"]},
"group#18af88e4b761cc765049f35dc7043c39b2b1424324d141418d36633b971cb924":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2058","chunk_sha256":"b40f645f223321284d38f69d49d9d183436817682ea00f1ea67b9eeccb42713d","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"18af88e4b761cc765049f35dc7043c39b2b1424324d141418d36633b971cb924","st":[62,890,3],"unstructured":"no","targets":["method_result:set_quota#/methods/set_quota/returns/properties/quota_bytes"]},
"group#52871d9a69cefe7bec1e53d55cfa5771fbefa13b5c434549b9781d54ef9fb79c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52871d9a69cefe7bec1e53d55cfa5771fbefa13b5c434549b9781d54ef9fb79c","st":[76,890,3],"unstructured":"no","targets":["method_result:set_quota#/methods/set_quota/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.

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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b8a9794d56499118e1a738d8_structured-v3_2","chunk_sha256":"f04d21e88a02a9d741c89ffee3e3bd9a9051db68946f9ac5b71a2f5711f519a9","source_sha256":"f9b27fe912bd240403368cef72243426e72aa4e2f93234cf5c4d73b87d9a037b","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-5.1.md","version_id":"ver_b8a9794d56499118e1a738d8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"a3838b81ed606ebd0c31d290f43602f508a36d313b6a789860fccab90be25a03","st":[44,680,3],"unstructured":"yes","semantic_type_hint":"password"} */ /// Dovecot passwd-file value, including its password scheme prefix.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"67230ada1aa6c33e436ef2b0ca91c9a507226ea49d84e303e942946b4d49b89c","st":[8,910,3],"unstructured":"no","semantic_type_hint":"count"} */ pub messages: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2754c3d2274090009d82880e43be63e2e5096f9e5094034ffd51082be3dca8dd","st":[62,920,3],"unstructured":"no","semantic_type_hint":"size"} */ pub bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1534","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"011818b21425af5970ff6cc7ae9f0b9327b5c52d877733ed80b30ef29f677b1b","st":[68,950,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub observed_at_unix: i64,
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
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1d44836d9ff28254479ceef85e767b9905693fc47c89e1e0a85d450de8327052","st":[18,940,3],"unstructured":"yes","semantic_type_hint":"email_address"} */ pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[20,980],"pii":[1620,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4d439e13ab9f20c93eea79e55fdf14ac258d4f9bc66fd7f0d1b8d0cefbff658","st":[18,900,3],"unstructured":"yes","semantic_type_hint":"email_address"} */ pub original_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"16c1788b76be8a047a9adc44a5123dedb3505eb81a9acc909ebab45eb88783bc","st":[19,490,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Postfix's reason class, such as `defer` or `bounce`.
    pub reason_kind: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4036152e1143969b897791163ba1047bad7f3a44146c0cac6ed0d765edaa39e0","st":[14,360,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub delay_reason: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct MailQueueEntry {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eabbe8c04774cee84a07209d2be6bf42b7c4b3471c9c289a087805635a8610f","st":[57,760,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub queue_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0d2ec4dbd0c225d79ad29438c44ad705722a75ce6fee728802b49eb3507db979","st":[57,840,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub queue_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_806","chunk_sha256":"ef6b5dd9ecbf77f952c502b59b7e71d7990d40e7df92f1ebadc36439d879bdde","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","pii":[770,590]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"764fd786de876eb8b305e291e7414f2fed83ba7d49657a154e2b28e4b16cc1fa","st":[68,930,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub arrival_time: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fb2cd121510ba74dc9bdccb5035d47177bc06b08bea72be4e88d2e2128df19dd","st":[62,960,3],"unstructured":"no","semantic_type_hint":"size"} */ pub message_size: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cb40bfbed2529ed1d9bf556e4678922aa2cc717b6a5e2c2b9780985b544051e","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub forced_expire: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,1000],"pii":[1780,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"66b406f4d76bb8ec1975342158a37c8f090461e98fc35d23a8a0e0ab5efb627f","st":[18,800,3],"unstructured":"yes","semantic_type_hint":"email_address"} */ pub sender: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[1940,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e2922001ab11da4935c186a3429577bafb1cf163fc4f053b0ecf3740a448934","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub recipients: Vec<MailQueueRecipient>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct GetQueueOutput {
    pub entries: Vec<MailQueueEntry>,
    pub summary: MailQueueSummary,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct FlushQueueOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1531","chunk_sha256":"7b20464d20230e9a866de1179ef0cc58b38b0d0be926e4bae2dc5f0eef20603b","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"02b80e7af05af2acab1d3f9ce19555ec3b989135a277d577cee4372ee58d2190","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ /// True once Postfix accepted the at-least-once flush trigger. A lost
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
"group#96c0651c83f20a10b6df8c9f945cbc041e6f5342546cc659f76950b3940d92ed":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"96c0651c83f20a10b6df8c9f945cbc041e6f5342546cc659f76950b3940d92ed","st":[50,340,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/smtp_submission"]},
"group#0561a90bbd4d19c418d67517fae72fc4cec220f1c02bf41fe26328377f1dd16c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0561a90bbd4d19c418d67517fae72fc4cec220f1c02bf41fe26328377f1dd16c","st":[71,320,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/smtp_tls"]},
"group#b066874f32bcef98ae5a8f6a0071df22982c50d97a647e2e78aef4c176e01945":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b066874f32bcef98ae5a8f6a0071df22982c50d97a647e2e78aef4c176e01945","st":[50,290,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/imap"]},
"group#d8aec8aa3b5b9f623eca6809e9b34d076d5648b2b6310f1ef28cd2b166e684c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d8aec8aa3b5b9f623eca6809e9b34d076d5648b2b6310f1ef28cd2b166e684c8","st":[71,300,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/imaps"]},
"group#4a8bfd4b8973eaff1eb70826083f2576daf3df7d7d94b9094921b70dd95eadeb":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4a8bfd4b8973eaff1eb70826083f2576daf3df7d7d94b9094921b70dd95eadeb","st":[22,1000,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/dovecot_lmtp"]},
"group#0aff57f09230bedc053cd3142493e8863a39ffd955a3a1436e4064769da86e94":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0aff57f09230bedc053cd3142493e8863a39ffd955a3a1436e4064769da86e94","st":[22,1000,3],"unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/postfix_pickup"]},
"group#035a7652ccb5ec5fb987dfc18ccb2b3d066be7c92545e74bc1e0a44a57df63ba":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"035a7652ccb5ec5fb987dfc18ccb2b3d066be7c92545e74bc1e0a44a57df63ba","st":[64,1000,3],"unstructured":"yes","targets":["state#/fields/container_status"]},
"group#a3838b81ed606ebd0c31d290f43602f508a36d313b6a789860fccab90be25a03":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b8a9794d56499118e1a738d8_structured-v3_2","chunk_sha256":"f04d21e88a02a9d741c89ffee3e3bd9a9051db68946f9ac5b71a2f5711f519a9","source_sha256":"f9b27fe912bd240403368cef72243426e72aa4e2f93234cf5c4d73b87d9a037b","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-5.1.md","version_id":"ver_b8a9794d56499118e1a738d8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"a3838b81ed606ebd0c31d290f43602f508a36d313b6a789860fccab90be25a03","st":[44,680,3],"unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/password_hash"]},
"group#67230ada1aa6c33e436ef2b0ca91c9a507226ea49d84e303e942946b4d49b89c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"67230ada1aa6c33e436ef2b0ca91c9a507226ea49d84e303e942946b4d49b89c","st":[8,910,3],"unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/messages","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/messages"]},
"group#2754c3d2274090009d82880e43be63e2e5096f9e5094034ffd51082be3dca8dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"2754c3d2274090009d82880e43be63e2e5096f9e5094034ffd51082be3dca8dd","st":[62,920,3],"unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/bytes","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/bytes"]},
"group#011818b21425af5970ff6cc7ae9f0b9327b5c52d877733ed80b30ef29f677b1b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1534","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"011818b21425af5970ff6cc7ae9f0b9327b5c52d877733ed80b30ef29f677b1b","st":[68,950,3],"unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/observed_at_unix","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/observed_at_unix"]},
"group#1d44836d9ff28254479ceef85e767b9905693fc47c89e1e0a85d450de8327052":{"direct_pii":"yes","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1d44836d9ff28254479ceef85e767b9905693fc47c89e1e0a85d450de8327052","st":[18,940,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/address"]},
"group#e4d439e13ab9f20c93eea79e55fdf14ac258d4f9bc66fd7f0d1b8d0cefbff658":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[20,980],"pii":[1620,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4d439e13ab9f20c93eea79e55fdf14ac258d4f9bc66fd7f0d1b8d0cefbff658","st":[18,900,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/original_address"]},
"group#16c1788b76be8a047a9adc44a5123dedb3505eb81a9acc909ebab45eb88783bc":{"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"16c1788b76be8a047a9adc44a5123dedb3505eb81a9acc909ebab45eb88783bc","st":[19,490,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/reason_kind"]},
"group#4036152e1143969b897791163ba1047bad7f3a44146c0cac6ed0d765edaa39e0":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4036152e1143969b897791163ba1047bad7f3a44146c0cac6ed0d765edaa39e0","st":[14,360,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/delay_reason"]},
"group#8eabbe8c04774cee84a07209d2be6bf42b7c4b3471c9c289a087805635a8610f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8eabbe8c04774cee84a07209d2be6bf42b7c4b3471c9c289a087805635a8610f","st":[57,760,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/queue_name"]},
"group#0d2ec4dbd0c225d79ad29438c44ad705722a75ce6fee728802b49eb3507db979":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0d2ec4dbd0c225d79ad29438c44ad705722a75ce6fee728802b49eb3507db979","st":[57,840,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/queue_id"]},
"group#764fd786de876eb8b305e291e7414f2fed83ba7d49657a154e2b28e4b16cc1fa":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_806","chunk_sha256":"ef6b5dd9ecbf77f952c502b59b7e71d7990d40e7df92f1ebadc36439d879bdde","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","pii":[770,590]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"764fd786de876eb8b305e291e7414f2fed83ba7d49657a154e2b28e4b16cc1fa","st":[68,930,3],"unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/arrival_time"]},
"group#fb2cd121510ba74dc9bdccb5035d47177bc06b08bea72be4e88d2e2128df19dd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"fb2cd121510ba74dc9bdccb5035d47177bc06b08bea72be4e88d2e2128df19dd","st":[62,960,3],"unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/message_size"]},
"group#6cb40bfbed2529ed1d9bf556e4678922aa2cc717b6a5e2c2b9780985b544051e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cb40bfbed2529ed1d9bf556e4678922aa2cc717b6a5e2c2b9780985b544051e","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/forced_expire"]},
"group#66b406f4d76bb8ec1975342158a37c8f090461e98fc35d23a8a0e0ab5efb627f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,1000],"pii":[1780,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"66b406f4d76bb8ec1975342158a37c8f090461e98fc35d23a8a0e0ab5efb627f","st":[18,800,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/sender"]},
"group#9e2922001ab11da4935c186a3429577bafb1cf163fc4f053b0ecf3740a448934":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[1940,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9e2922001ab11da4935c186a3429577bafb1cf163fc4f053b0ecf3740a448934","st":[3,960,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/recipients"]},
"group#02b80e7af05af2acab1d3f9ce19555ec3b989135a277d577cee4372ee58d2190":{"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1531","chunk_sha256":"7b20464d20230e9a866de1179ef0cc58b38b0d0be926e4bae2dc5f0eef20603b","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"02b80e7af05af2acab1d3f9ce19555ec3b989135a277d577cee4372ee58d2190","st":[1,1000,3],"unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/accepted"]},
"group#11ad8946ad34efcc131a16d2c2dd67fa962c43efc6888a7ef8323ead3e909b65":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[20,990],"pii":[1050,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11ad8946ad34efcc131a16d2c2dd67fa962c43efc6888a7ef8323ead3e909b65","st":[65,1000,3],"unstructured":"yes","targets":["state#/fields/administration"]},
"group#1c730526a58e2fa8c7ca07f5821e110c776578f13b7aae8859b2cfcf72b6d903":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[10,990],"pii":[1230,360]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1c730526a58e2fa8c7ca07f5821e110c776578f13b7aae8859b2cfcf72b6d903","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases"]},
"group#9deef6898d5fadee1dc3449ada62aa5df846aa205a2cefea2b398d648b30b881":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"structural_metadata","ip":[10,990],"pii":[1020,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9deef6898d5fadee1dc3449ada62aa5df846aa205a2cefea2b398d648b30b881","st":[65,880,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array"]},
"group#968d72a373aafdb8c6842d2b4202829821887daf49cd80987d3e7e022af4d554":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[1670,160]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"968d72a373aafdb8c6842d2b4202829821887daf49cd80987d3e7e022af4d554","st":[18,880,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array/object/address"]},
"group#475a815a0e050d18da8e4ae18fb7a534aaede40258f55f892a226d663612a1b1":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[10,1000],"pii":[1280,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"475a815a0e050d18da8e4ae18fb7a534aaede40258f55f892a226d663612a1b1","st":[66,410,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array/object/destination"]},
"group#673d1864de76d6151faae61609f303f2814086e6f0a424caa5962565891dc858":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"673d1864de76d6151faae61609f303f2814086e6f0a424caa5962565891dc858","st":[3,860,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/domains"]},
"group#e1c8e2d89345c00e5fc699cf33e5eb9b2c294b1d6f90dc06bf52dd6aa7b81a5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e1c8e2d89345c00e5fc699cf33e5eb9b2c294b1d6f90dc06bf52dd6aa7b81a5a","st":[16,830,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/domains/field_type/array"]},
"group#d1ff0bf221efc7e85733f2e11b6f2b1fcda02dc47cbba5b2558111a1838d3b4f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[10,990],"pii":[780,240]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d1ff0bf221efc7e85733f2e11b6f2b1fcda02dc47cbba5b2558111a1838d3b4f","st":[3,990,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes"]},
"group#abacf1349675ffc3223bb992843498d125256d2289d4b2ba56e48645ce17c59b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[10,990],"pii":[970,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"abacf1349675ffc3223bb992843498d125256d2289d4b2ba56e48645ce17c59b","st":[3,790,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array"]},
"group#6a4183ec14658f7eea7e777abf6e97035542e3cab3931dfd8d61f77485a02b33":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[1430,280]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a4183ec14658f7eea7e777abf6e97035542e3cab3931dfd8d61f77485a02b33","st":[18,940,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/address"]},
"group#f276f60e93922ed7767e020d8b57af93bba8c9c37268cf548a047b45fb1c64b6":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[0,1000],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f276f60e93922ed7767e020d8b57af93bba8c9c37268cf548a047b45fb1c64b6","st":[22,980,3],"unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/maildir"]},
"group#b2a0415bcd7f4ac09a9a426f53d61f11607715c7276fbada624b8f93a3fe37f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"application_component","ip":[0,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b2a0415bcd7f4ac09a9a426f53d61f11607715c7276fbada624b8f93a3fe37f4","st":[62,900,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/quota_bytes"]},
"group#c222d40d7dd99d6fb17ee2423cd0ab80a1ed1c0b3f660ad488ca087629d145d8":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c222d40d7dd99d6fb17ee2423cd0ab80a1ed1c0b3f660ad488ca087629d145d8","st":[65,980,3],"unstructured":"unresolved","targets":["state#/fields/administration/field_type/object/queue"]},
"group#eed0bbe3230b05743968bd416f09b721361d218e6db1f5c742d5f7d79317266c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"eed0bbe3230b05743968bd416f09b721361d218e6db1f5c742d5f7d79317266c","st":[62,800,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/bytes"]},
"group#e9a6131dd4ce3d83ff708d511c5b760164b50338b93b760874409dfa9e7e7aad":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e9a6131dd4ce3d83ff708d511c5b760164b50338b93b760874409dfa9e7e7aad","st":[8,900,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/messages"]},
"group#72b50754a7fbcd2e042dc191f56b20f724df03ddf652b622dee130ce4f27cf9d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"72b50754a7fbcd2e042dc191f56b20f724df03ddf652b622dee130ce4f27cf9d","st":[68,970,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/observed_at_unix"]},
"group#bf78cdedb6795532121cb1fdec6e8e4982f26bb9fa6bf44ad3bb1b546cf7240d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf78cdedb6795532121cb1fdec6e8e4982f26bb9fa6bf44ad3bb1b546cf7240d","st":[76,820,3],"unstructured":"no","targets":["state#/fields/administration/field_type/object/revision"]},
"group#45cb42fa2d9962a9a97956df5c444483f47eea783402031a8a2292afbde581bc":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45cb42fa2d9962a9a97956df5c444483f47eea783402031a8a2292afbde581bc","st":[31,1000,3],"unstructured":"yes","targets":["state#/fields/container_ip"]},
"group#1aea69f16687b03fcabc8dc46efdc31ce9d8c609d19128cc3a0f3c4c6d04a78c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1aea69f16687b03fcabc8dc46efdc31ce9d8c609d19128cc3a0f3c4c6d04a78c","st":[57,790,3],"unstructured":"yes","targets":["state#/fields/container_name"]},
"group#847583e19763b63b408d45164081dc721436c8f68ad71dd872a37781d64948e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"847583e19763b63b408d45164081dc721436c8f68ad71dd872a37781d64948e2","st":[57,740,3],"unstructured":"yes","targets":["state#/fields/dbus_service_name"]},
"group#ba7a3d6ad7f999861f40fb4929599ff46fba4c6016a795a6bb8dc9f19d14549a":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba7a3d6ad7f999861f40fb4929599ff46fba4c6016a795a6bb8dc9f19d14549a","st":[16,1000,3],"unstructured":"yes","targets":["state#/fields/domain"]},
"group#71f87febc03f83f6d6961f783f52086dd838a62ff208cfd11952cfe7823d35ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"71f87febc03f83f6d6961f783f52086dd838a62ff208cfd11952cfe7823d35ac","st":[65,740,3],"unstructured":"yes","targets":["state#/fields/endpoints"]},
"group#ce9f8f7ac5a3aa99ee417e61ebc591cfe8b94b51c37ff12e9a7d654359fab659":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"ce9f8f7ac5a3aa99ee417e61ebc591cfe8b94b51c37ff12e9a7d654359fab659","st":[1,990,3],"unstructured":"no","targets":["state#/fields/healthy"]},
"group#91862b5c51da71315e5b2e3a93b66fda88c06ec9c564e57eda259205e0a75722":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[520,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"91862b5c51da71315e5b2e3a93b66fda88c06ec9c564e57eda259205e0a75722","st":[20,1000,3],"unstructured":"yes","targets":["state#/fields/last_error"]},
"group#87323683b0920f019d44d46517f9f13df2a2d366eb790e72b6774a81a6ba238c":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"87323683b0920f019d44d46517f9f13df2a2d366eb790e72b6774a81a6ba238c","st":[22,1000,3],"unstructured":"yes","targets":["state#/fields/xray_socket_path"]},
"group#7cf4149cdb4ad1533b788ef6793b61d96705fc59904f1c01308ef96ed09a2d25":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[1040,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7cf4149cdb4ad1533b788ef6793b61d96705fc59904f1c01308ef96ed09a2d25","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args"]},
"group#4088e3e9813a3cefeff8a798a7fd4a350003528d82f777fc35dd450023f89945":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[1090,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4088e3e9813a3cefeff8a798a7fd4a350003528d82f777fc35dd450023f89945","st":[73,590,3],"unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/alias"]},
"group#8955379da7bdce7e5cd0bf9e1cc27c6bcf958207fe989315ab9745015b05cdf6":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[10,990],"pii":[1110,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8955379da7bdce7e5cd0bf9e1cc27c6bcf958207fe989315ab9745015b05cdf6","st":[18,840,3],"unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/destination"]},
"group#fd21935dbddd5ec1df28e3f50d10170913ae2c53010b86ea07473e951ec5d737":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[230,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd21935dbddd5ec1df28e3f50d10170913ae2c53010b86ea07473e951ec5d737","st":[16,990,3],"unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/domain"]},
"group#1defcd133a4298c2a2e096bdcf9d98007a9299b564c878f4eb22805e376ad957":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[1010,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1defcd133a4298c2a2e096bdcf9d98007a9299b564c878f4eb22805e376ad957","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns"]},
"group#fc2a97faa76d24d58941cae4d567044787a1bc45a9337580107f65791ded37bb":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,990],"pii":[1690,150]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc2a97faa76d24d58941cae4d567044787a1bc45a9337580107f65791ded37bb","st":[18,980,3],"unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns/properties/address"]},
"group#75179a84e0602f3703436181de3547ceb4c0db6e80cb3106f81ebef57d9de9eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"75179a84e0602f3703436181de3547ceb4c0db6e80cb3106f81ebef57d9de9eb","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_alias#/methods/add_alias/returns/properties/changed"]},
"group#2c3cf1bc620415da7334ad453241d9cdc06474e1efb960262aed20ea1a57846b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,990],"pii":[1330,360]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c3cf1bc620415da7334ad453241d9cdc06474e1efb960262aed20ea1a57846b","st":[18,800,3],"unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns/properties/destination"]},
"group#907261d95c72100313b400d9ab2c74b267b6598501c23032f0e1c133964ef976":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"907261d95c72100313b400d9ab2c74b267b6598501c23032f0e1c133964ef976","st":[30,660,3],"unstructured":"no","targets":["method_result:add_alias#/methods/add_alias/returns/properties/revision"]},
"group#db4b21ed10533b71e5d660f5222441ee95763f10f4921f90a12392bd9561e355":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[10,990],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"db4b21ed10533b71e5d660f5222441ee95763f10f4921f90a12392bd9561e355","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_domain#/methods/add_domain/args"]},
"group#df4d8325914a5e4d8283b3fb1d8cb652825712097b06a30ce4b591b8822d1583":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df4d8325914a5e4d8283b3fb1d8cb652825712097b06a30ce4b591b8822d1583","st":[16,1000,3],"unstructured":"yes","targets":["method_input:add_domain#/methods/add_domain/args/properties/domain"]},
"group#b710614decf2fb9f6746ce1eb4d714323279c44ff2dfacda61f8bbd001b025f0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b710614decf2fb9f6746ce1eb4d714323279c44ff2dfacda61f8bbd001b025f0","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns"]},
"group#8e360a307afc2dfab15e55c02e27192a7d30af6ef1b78b731680786e3decfcea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8e360a307afc2dfab15e55c02e27192a7d30af6ef1b78b731680786e3decfcea","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_domain#/methods/add_domain/returns/properties/changed"]},
"group#be4ae2581434bb4f031760fe5c5f87a53f3a95fbbd1053d056f1dd8dbf3ceb38":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be4ae2581434bb4f031760fe5c5f87a53f3a95fbbd1053d056f1dd8dbf3ceb38","st":[16,1000,3],"unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domain"]},
"group#f9a45a0a477d13557355d8218c62de7f9ca1bf6c886c069adbf8cd883cbc3b4d":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f9a45a0a477d13557355d8218c62de7f9ca1bf6c886c069adbf8cd883cbc3b4d","st":[3,980,3],"unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domains"]},
"group#db91a7f4e1f1170b6ce25083c3d5ed895b2f0a1613dfcbbafb84dc490b80ecdb":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"application_component","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db91a7f4e1f1170b6ce25083c3d5ed895b2f0a1613dfcbbafb84dc490b80ecdb","st":[16,940,3],"unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domains/items"]},
"group#a9d64eb45486f5cc1371ea2eb0c528a1f90fd8fade63580a7847aae6826d59ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9d64eb45486f5cc1371ea2eb0c528a1f90fd8fade63580a7847aae6826d59ee","st":[76,570,3],"unstructured":"no","targets":["method_result:add_domain#/methods/add_domain/returns/properties/revision"]},
"group#6a82a49b01d4442cbdc09c3dc4a420a9e9ca8111419699b14cbd9ea78f80895b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[10,990],"pii":[1340,470]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6a82a49b01d4442cbdc09c3dc4a420a9e9ca8111419699b14cbd9ea78f80895b","st":[65,1000,2],"unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args"]},
"group#1d103df9d3fd2c76832223223b3b9dfcf7932c0d39530b79b368f37eacaa0feb":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[10,990],"pii":[440,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d103df9d3fd2c76832223223b3b9dfcf7932c0d39530b79b368f37eacaa0feb","st":[16,990,3],"unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/domain"]},
"group#bb3a47da2a2a9fe581c483dc4c499311f925c40ea917e3d205b705aac3142611":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[1040,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"bb3a47da2a2a9fe581c483dc4c499311f925c40ea917e3d205b705aac3142611","st":[73,810,3],"unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/user"]},
"group#38c8b278fcd536c4b71a0a8add90d9842b102f08d965f88d8d46453e2bf9e322":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[760,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"38c8b278fcd536c4b71a0a8add90d9842b102f08d965f88d8d46453e2bf9e322","st":[65,1000,2],"unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns"]},
"group#0cc98f7bd1807134b0098fc545456a40a5f71456c2df7ed3ea8847c0c69d46c5":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[10,1000],"pii":[1810,280]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0cc98f7bd1807134b0098fc545456a40a5f71456c2df7ed3ea8847c0c69d46c5","st":[18,990,3],"unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/address"]},
"group#6f39c8e2290f12dab89119228a2799dfb90bb2969daef4f00f24c1e5b36533b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6f39c8e2290f12dab89119228a2799dfb90bb2969daef4f00f24c1e5b36533b1","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/changed"]},
"group#168f81614dca62e22170d72fa5a1fb7c45b4e20d51a1580ca269206006777b4e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"168f81614dca62e22170d72fa5a1fb7c45b4e20d51a1580ca269206006777b4e","st":[22,960,3],"unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/maildir"]},
"group#eda951ae617c6f42c545ff21b0dba2f91b97edf7b2e3d9d8fa39b5de00be5f94":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"eda951ae617c6f42c545ff21b0dba2f91b97edf7b2e3d9d8fa39b5de00be5f94","st":[1,1000,3],"unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/maildir_preserved"]},
"group#e7283babeea4d99b2e0e45783cc4ed5322a94b4950a53b13053cbc2d866893ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"e7283babeea4d99b2e0e45783cc4ed5322a94b4950a53b13053cbc2d866893ba","st":[62,720,3],"unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/quota_bytes"]},
"group#24e74eae3eaa696d68f4236ad96b23f3daaaae20b8a3b83d2b669535b4742dec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24e74eae3eaa696d68f4236ad96b23f3daaaae20b8a3b83d2b669535b4742dec","st":[76,710,3],"unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/revision"]},
"group#f90986702e59ec3b27c1f6afa3bcbfa5f05816d77b74f0e10eb03c69abddc933":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f90986702e59ec3b27c1f6afa3bcbfa5f05816d77b74f0e10eb03c69abddc933","st":[65,1000,2],"unstructured":"yes","targets":["method_input:flush_queue#/methods/flush_queue/args"]},
"group#325b7ccbae3dece89027727586bf02f2b01dfd269a937d98a027a6e657084ab7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"325b7ccbae3dece89027727586bf02f2b01dfd269a937d98a027a6e657084ab7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:flush_queue#/methods/flush_queue/returns"]},
"group#e027f778599897a0756d572dd9cbdf58c04eedc9c5f2fdd2e3c308c5ae807a88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e027f778599897a0756d572dd9cbdf58c04eedc9c5f2fdd2e3c308c5ae807a88","st":[65,930,3],"unstructured":"yes","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary"]},
"group#b74ff9424b13cbf4e974082c9b2d36876ed7cdb72d7b7b079262a15b6eda029d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b74ff9424b13cbf4e974082c9b2d36876ed7cdb72d7b7b079262a15b6eda029d","st":[65,660,3],"unstructured":"unresolved","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/after"]},
"group#43ceb4f79c7a630ad86e2f6e496a24c5a1828b30d760532465ee70870bf0b5fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[210,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43ceb4f79c7a630ad86e2f6e496a24c5a1828b30d760532465ee70870bf0b5fa","st":[65,590,3],"unstructured":"unresolved","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/before"]},
"group#8b1709efef2fc6db74f21b95ef77b40b50ad0b3d024a9427d916ad7fbfab0029":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b1709efef2fc6db74f21b95ef77b40b50ad0b3d024a9427d916ad7fbfab0029","st":[65,1000,2],"unstructured":"yes","targets":["method_input:get_queue#/methods/get_queue/args"]},
"group#1ac1729a850c46399d6346dcbbe54eb20267d9a942bb76db995935244576a43f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[620,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ac1729a850c46399d6346dcbbe54eb20267d9a942bb76db995935244576a43f","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns"]},
"group#c6ade1b85df7698132e8d3eb96f9a9ba69ebd3f1307b06827ec1443ec1b7ae11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[10,990],"pii":[760,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c6ade1b85df7698132e8d3eb96f9a9ba69ebd3f1307b06827ec1443ec1b7ae11","st":[65,930,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry"]},
"group#5ee259370c2d40ecd1b327ba1d5c1e082df96949f7cec86dc463c229f2ca0451":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[1740,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"5ee259370c2d40ecd1b327ba1d5c1e082df96949f7cec86dc463c229f2ca0451","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/recipients/items"]},
"group#ff89739a58d0594362eb9b88b0aaf6d468d43b863f80076c282be0abf223d742":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[1390,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"ff89739a58d0594362eb9b88b0aaf6d468d43b863f80076c282be0abf223d742","st":[65,960,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient"]},
"group#2d7ad72f716f21ba32d9c8a942bbbf740792ed01a53800f532f3d28c9614a630":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[1000,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d7ad72f716f21ba32d9c8a942bbbf740792ed01a53800f532f3d28c9614a630","st":[3,980,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/entries"]},
"group#44393e36c3107ed111144bca1790f3a32c419b10620a5f82d83e841147b15b5b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[1000,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44393e36c3107ed111144bca1790f3a32c419b10620a5f82d83e841147b15b5b","st":[59,1000,2],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/entries/items"]},
"group#b250e43e46f293ee3a0fa7731a67705e4825c3f5e6cbd5d5e534d62394114104":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b250e43e46f293ee3a0fa7731a67705e4825c3f5e6cbd5d5e534d62394114104","st":[59,540,3],"unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/summary"]},
"group#1a102e48ce677fd639e63104d0d174033f6ec394b040c9746389dff5865aaee6":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[670,470]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1a102e48ce677fd639e63104d0d174033f6ec394b040c9746389dff5865aaee6","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args"]},
"group#a3b2bc88aad8a0aa7ca72d6c3bd973b917056f885239c195048b72ae4d3dcf41":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[10,990],"pii":[930,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3b2bc88aad8a0aa7ca72d6c3bd973b917056f885239c195048b72ae4d3dcf41","st":[24,370,3],"unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args/properties/alias"]},
"group#641bcafa3ccf40ca0fcff586f6a1548e116915f185fa81ba0cfec2a26b467363":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[10,990],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"641bcafa3ccf40ca0fcff586f6a1548e116915f185fa81ba0cfec2a26b467363","st":[16,1000,3],"unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args/properties/domain"]},
"group#cac0690e7d2b7f6acf56b150d4b2a252e87200669a85f51f52d5f91cf4bd930d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[810,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cac0690e7d2b7f6acf56b150d4b2a252e87200669a85f51f52d5f91cf4bd930d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns"]},
"group#75d3ab5caa9655a7a87568744206a59275c927f5853b5faba0854067bd6a93f5":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[10,990],"pii":[1490,270]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75d3ab5caa9655a7a87568744206a59275c927f5853b5faba0854067bd6a93f5","st":[18,950,3],"unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/address"]},
"group#8a2b9b769276bef950c1edaa2bdc7a5eaa312eb05615df509dc0fb40175b7557":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"8a2b9b769276bef950c1edaa2bdc7a5eaa312eb05615df509dc0fb40175b7557","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/changed"]},
"group#1c7ce7de67a27c877703107959e3b98e4a3cd08cbffe659d8a515d44cea8f2e7":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[20,990],"pii":[1220,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1c7ce7de67a27c877703107959e3b98e4a3cd08cbffe659d8a515d44cea8f2e7","st":[18,720,3],"unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/destination"]},
"group#e93c110c41eca38bbba86eef676d7b2ee2f848a7dc2f9ae823028ab95befd426":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e93c110c41eca38bbba86eef676d7b2ee2f848a7dc2f9ae823028ab95befd426","st":[76,760,3],"unstructured":"no","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/revision"]},
"group#db8628a1c8693d55d6856e8b7a65d7b632682d7f463e0ed77a269781f4616716":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"db8628a1c8693d55d6856e8b7a65d7b632682d7f463e0ed77a269781f4616716","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_domain#/methods/remove_domain/args"]},
"group#891c90c1f85684a30aacda91867a4b35b4b8c7eddcf844c28b4649cad38c51c4":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"891c90c1f85684a30aacda91867a4b35b4b8c7eddcf844c28b4649cad38c51c4","st":[16,990,3],"unstructured":"yes","targets":["method_input:remove_domain#/methods/remove_domain/args/properties/domain"]},
"group#bb9b5f0eadbb8a8fe3b1bb5761a145408a7d1e35429224685c95f85fb8c6b881":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bb9b5f0eadbb8a8fe3b1bb5761a145408a7d1e35429224685c95f85fb8c6b881","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns"]},
"group#df89ad5238a42fd8d40d968941ade5ace9af0e9e381fc8360c5e430b78f3d6d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"df89ad5238a42fd8d40d968941ade5ace9af0e9e381fc8360c5e430b78f3d6d1","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/changed"]},
"group#a9d257e3aee5a3ffa280dc38e048d87f76a0226bea56f64c88eac621f4eb4823":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9d257e3aee5a3ffa280dc38e048d87f76a0226bea56f64c88eac621f4eb4823","st":[16,990,3],"unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domain"]},
"group#6bede6462d01c25b54bc18d15f95312823d2bc7e11d1174ab2248ad5feb228c6":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6bede6462d01c25b54bc18d15f95312823d2bc7e11d1174ab2248ad5feb228c6","st":[3,970,3],"unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domains"]},
"group#9fdff4d85e7498d99b470ef9c4c49d7562962eb272f3e190e2b3d6bff01e384e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fdff4d85e7498d99b470ef9c4c49d7562962eb272f3e190e2b3d6bff01e384e","st":[66,420,3],"unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domains/items"]},
"group#08d7538bfcee1e647755de5629eb8a5e516ec013098d6da9626aefd08d700b96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08d7538bfcee1e647755de5629eb8a5e516ec013098d6da9626aefd08d700b96","st":[76,810,3],"unstructured":"no","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/revision"]},
"group#1d31f2a6b4c3175443f97432df0308eb65a72c3d65199d71f78463e8c1402e0f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[1320,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d31f2a6b4c3175443f97432df0308eb65a72c3d65199d71f78463e8c1402e0f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args"]},
"group#f285aa0611f22b0bf274566e19d5b22d44730ac8011a4bb3ca79a6b1b3e3f4ed":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[10,990],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f285aa0611f22b0bf274566e19d5b22d44730ac8011a4bb3ca79a6b1b3e3f4ed","st":[16,990,3],"unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args/properties/domain"]},
"group#754c16f08f2d0550a319df0d9f776a9a81f16abdc8afc06f2173e35603197a18":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"754c16f08f2d0550a319df0d9f776a9a81f16abdc8afc06f2173e35603197a18","st":[73,570,3],"unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args/properties/user"]},
"group#3f94cbc0810e186f8b75318a73253129170833dfd3056e05a5e745e91f1e6e12":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[970,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3f94cbc0810e186f8b75318a73253129170833dfd3056e05a5e745e91f1e6e12","st":[65,1000,2],"unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns"]},
"group#f2237a4af4a70570d256b7dbd7422c53fb439bbf3b1a0e3c5d83c2b90eae9e53":{"direct_pii":"yes","domain":"communication","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_10","chunk_sha256":"ec08a98f129b36f6e184ef21da71d8c3365797fe538f009c25ae7ef5afafc9ef","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f2237a4af4a70570d256b7dbd7422c53fb439bbf3b1a0e3c5d83c2b90eae9e53","st":[18,940,3],"unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/address"]},
"group#2acdb6ce59c846d8748c5aa042fe89dc5b30d365b58e9e0f25cca67d98aaa99a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"2acdb6ce59c846d8748c5aa042fe89dc5b30d365b58e9e0f25cca67d98aaa99a","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/changed"]},
"group#f758f7ad7c5a9f6837fdf727f5115c3e455c8506da2b1ba812d1220c00ac1529":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[10,990],"pii":[480,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f758f7ad7c5a9f6837fdf727f5115c3e455c8506da2b1ba812d1220c00ac1529","st":[22,930,3],"unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/maildir"]},
"group#a708511d97d2988cce7b6dbcfb52b9b7a337c31dff4dd4c43e9e811e45e02a60":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a708511d97d2988cce7b6dbcfb52b9b7a337c31dff4dd4c43e9e811e45e02a60","st":[1,1000,3],"unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/maildir_preserved"]},
"group#910570a41d6a5870e86269be71432943e28d7bc77aa46ae09042c0b910ec8a97":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"910570a41d6a5870e86269be71432943e28d7bc77aa46ae09042c0b910ec8a97","st":[62,830,3],"unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/quota_bytes"]},
"group#7156c112d10ff386943dcabb5cf6237e89c826869aeaebc4cd56c0e605380532":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7156c112d10ff386943dcabb5cf6237e89c826869aeaebc4cd56c0e605380532","st":[76,840,3],"unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/revision"]},
"group#b74d8f116bec9c0f8ae98f3e73a00da9a70982221b8f094a63af778080f9774f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[520,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b74d8f116bec9c0f8ae98f3e73a00da9a70982221b8f094a63af778080f9774f","st":[65,1000,2],"unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args"]},
"group#290839c5a0d9f50ebbd40921c0db20b5dd6494a4897de67831de57961587ccfa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"290839c5a0d9f50ebbd40921c0db20b5dd6494a4897de67831de57961587ccfa","st":[16,960,3],"unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args/properties/domain"]},
"group#23e5a9ca5e2c8ef3c60c26e5a2c5213c4b1fa995c799fdd9de76c2daf522fcba":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23e5a9ca5e2c8ef3c60c26e5a2c5213c4b1fa995c799fdd9de76c2daf522fcba","st":[62,820,3],"unstructured":"no","targets":["method_input:set_quota#/methods/set_quota/args/properties/quota_mb"]},
"group#5318176ac41d9d9ac90a0c5412f9dc0b37a65bdb8cec21ea6cb6022b49cc0bf0":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"5318176ac41d9d9ac90a0c5412f9dc0b37a65bdb8cec21ea6cb6022b49cc0bf0","st":[73,510,3],"unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args/properties/user"]},
"group#7d2e265dfc23400067ebf6cd4afe3893a8631b077677a51d97aa098978028479":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[660,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7d2e265dfc23400067ebf6cd4afe3893a8631b077677a51d97aa098978028479","st":[65,1000,2],"unstructured":"yes","targets":["method_result:set_quota#/methods/set_quota/returns"]},
"group#e35d29ffaf34d9046e8ea53426a5a89ec82268ce9083762345380a4bb7c65d01":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,1000],"pii":[1510,210]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e35d29ffaf34d9046e8ea53426a5a89ec82268ce9083762345380a4bb7c65d01","st":[18,960,3],"unstructured":"yes","targets":["method_result:set_quota#/methods/set_quota/returns/properties/address"]},
"group#ffd7a3d2e64b85216c571875a1fb1d19c1ee765792a3d133f2c6facec8429246":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2058","chunk_sha256":"b40f645f223321284d38f69d49d9d183436817682ea00f1ea67b9eeccb42713d","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ffd7a3d2e64b85216c571875a1fb1d19c1ee765792a3d133f2c6facec8429246","st":[62,890,3],"unstructured":"no","targets":["method_result:set_quota#/methods/set_quota/returns/properties/quota_bytes"]},
"group#67fca71b56fe9098a204272ee273e63694896e5968782bd6f646ed02f8e2d46a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67fca71b56fe9098a204272ee273e63694896e5968782bd6f646ed02f8e2d46a","st":[76,890,3],"unstructured":"no","targets":["method_result:set_quota#/methods/set_quota/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.

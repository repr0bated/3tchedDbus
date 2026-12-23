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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b8a9794d56499118e1a738d8_structured-v3_2","chunk_sha256":"f04d21e88a02a9d741c89ffee3e3bd9a9051db68946f9ac5b71a2f5711f519a9","source_sha256":"f9b27fe912bd240403368cef72243426e72aa4e2f93234cf5c4d73b87d9a037b","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-5.1.md","version_id":"ver_b8a9794d56499118e1a738d8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"a23fa4e5d540755951ad72bf060cbd96eee6f9cb102aa50f278b096a2d7c6ebd","unstructured":"yes"} */ /// Dovecot passwd-file value, including its password scheme prefix.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"105ca2d9aeffe9fdb6b4c970cc8bb9d0db9a511fbf24c4282ff471734a488b09","unstructured":"no"} */ pub messages: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b79d266a8318e27c406ba2106cc50be80f46e5ac9b85cd943f8a98f7670067fd","unstructured":"no"} */ pub bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1534","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d0f931db9ad7b9f803c996d4dcd494c14d530b9f11ed82b287be9418f07f07c6","unstructured":"no"} */ pub observed_at_unix: i64,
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
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4a5de86803d808918dc7758db28805111c066f0cc81fca7dbdce89858706726a","unstructured":"yes"} */ pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[20,980],"pii":[1620,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"837982764007f58a2d457d5be1405d15f14e9ad946578256923890fbef4ff4e4","unstructured":"yes"} */ pub original_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"0a21f8c0fade090bd6a89abc1ed9e5f4d81707aae4c00934d785dff9e869d01e","unstructured":"yes"} */ /// Postfix's reason class, such as `defer` or `bounce`.
    pub reason_kind: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f65349f6da7abae6dfd2494fbe5780d40060e61d602748704c14a71ee557ea08","unstructured":"yes"} */ pub delay_reason: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct MailQueueEntry {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"baf3008ba3e22d1e27b488294c91489db82cb3a382d255677e82611d0d679544","unstructured":"yes"} */ pub queue_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1319f39a0267752785548c8023e0cb0cd107903e06d12da211cc636587ba38e5","unstructured":"yes"} */ pub queue_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_806","chunk_sha256":"ef6b5dd9ecbf77f952c502b59b7e71d7990d40e7df92f1ebadc36439d879bdde","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","pii":[770,590]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3b482181872ba8e47533c9e9432d7d9a794b4f22673682e273fc0566912835f1","unstructured":"no"} */ pub arrival_time: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1acf7853b01b2099d3bcd48bb5fb8a1c062199cf189cb9080c020da1c8da2d88","unstructured":"no"} */ pub message_size: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5cca1d4b93e59678cfccc16b43306a202a018ec7009cb46f7a703c8aff88d27","unstructured":"no"} */ pub forced_expire: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,1000],"pii":[1780,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"cae7548350b25058a3a8775629cd865e0f170d40922d25354b7f4c01845b13e8","unstructured":"yes"} */ pub sender: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[1940,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ed79abb1188caf71ff7f191ac7955c4467f19a7394424a7da5ab2f4c17696a9","unstructured":"yes"} */ pub recipients: Vec<MailQueueRecipient>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct GetQueueOutput {
    pub entries: Vec<MailQueueEntry>,
    pub summary: MailQueueSummary,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct FlushQueueOutput {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1531","chunk_sha256":"7b20464d20230e9a866de1179ef0cc58b38b0d0be926e4bae2dc5f0eef20603b","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"e63b6dc53aaa420513d266147d4f27da29d85db54811fcc5bf371bf480dd28cb","unstructured":"no"} */ /// True once Postfix accepted the at-least-once flush trigger. A lost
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
"group#07de5c6105a5945b5cccfa73a1c73a836ca9e1ad9de42cd1e2b8e723041cf5d0":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[10,1000],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"07de5c6105a5945b5cccfa73a1c73a836ca9e1ad9de42cd1e2b8e723041cf5d0","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/smtp_submission"]},
"group#3251cea8111f778059123c0bb6da187c4388904aa6df4bc469a52cfb8ff13aa5":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"application_component","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"3251cea8111f778059123c0bb6da187c4388904aa6df4bc469a52cfb8ff13aa5","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/smtp_tls"]},
"group#d5fd4d1c3c57a5c465366867df6431029e94bedbf3453e4d51408d2ce3e91f57":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[10,1000],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d5fd4d1c3c57a5c465366867df6431029e94bedbf3453e4d51408d2ce3e91f57","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/imap"]},
"group#f0b306fd1c0cad1230cd11a91b455453b11048d70d04128aea7671d381f6f42a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"f0b306fd1c0cad1230cd11a91b455453b11048d70d04128aea7671d381f6f42a","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/imaps"]},
"group#30d1f31f6cecfd92b576c1ce79ef8117ad94e5e817e9defe1070a84adb5df5ff":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"application_component","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"30d1f31f6cecfd92b576c1ce79ef8117ad94e5e817e9defe1070a84adb5df5ff","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/dovecot_lmtp"]},
"group#1ee827b46ede986c97a4ed4b27c81e140be168221990f8bfab42a8d6c1e4718e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[0,1000],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1ee827b46ede986c97a4ed4b27c81e140be168221990f8bfab42a8d6c1e4718e","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/postfix_pickup"]},
"group#e5088de0f1572338a3300f0c490530d3f2fa7e502c1f51ec6141b2659ee744b0":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"e5088de0f1572338a3300f0c490530d3f2fa7e502c1f51ec6141b2659ee744b0","unstructured":"yes","targets":["state#/fields/container_status"]},
"group#a23fa4e5d540755951ad72bf060cbd96eee6f9cb102aa50f278b096a2d7c6ebd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b8a9794d56499118e1a738d8_structured-v3_2","chunk_sha256":"f04d21e88a02a9d741c89ffee3e3bd9a9051db68946f9ac5b71a2f5711f519a9","source_sha256":"f9b27fe912bd240403368cef72243426e72aa4e2f93234cf5c4d73b87d9a037b","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-5.1.md","version_id":"ver_b8a9794d56499118e1a738d8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","pii":[1000,400]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"a23fa4e5d540755951ad72bf060cbd96eee6f9cb102aa50f278b096a2d7c6ebd","unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/password_hash"]},
"group#105ca2d9aeffe9fdb6b4c970cc8bb9d0db9a511fbf24c4282ff471734a488b09":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"105ca2d9aeffe9fdb6b4c970cc8bb9d0db9a511fbf24c4282ff471734a488b09","unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/messages","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/messages"]},
"group#b79d266a8318e27c406ba2106cc50be80f46e5ac9b85cd943f8a98f7670067fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b79d266a8318e27c406ba2106cc50be80f46e5ac9b85cd943f8a98f7670067fd","unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/bytes","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/bytes"]},
"group#d0f931db9ad7b9f803c996d4dcd494c14d530b9f11ed82b287be9418f07f07c6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1534","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d0f931db9ad7b9f803c996d4dcd494c14d530b9f11ed82b287be9418f07f07c6","unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/observed_at_unix","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/observed_at_unix"]},
"group#4a5de86803d808918dc7758db28805111c066f0cc81fca7dbdce89858706726a":{"direct_pii":"yes","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4a5de86803d808918dc7758db28805111c066f0cc81fca7dbdce89858706726a","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/address"]},
"group#837982764007f58a2d457d5be1405d15f14e9ad946578256923890fbef4ff4e4":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[20,980],"pii":[1620,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"837982764007f58a2d457d5be1405d15f14e9ad946578256923890fbef4ff4e4","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/original_address"]},
"group#0a21f8c0fade090bd6a89abc1ed9e5f4d81707aae4c00934d785dff9e869d01e":{"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"0a21f8c0fade090bd6a89abc1ed9e5f4d81707aae4c00934d785dff9e869d01e","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/reason_kind"]},
"group#f65349f6da7abae6dfd2494fbe5780d40060e61d602748704c14a71ee557ea08":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f65349f6da7abae6dfd2494fbe5780d40060e61d602748704c14a71ee557ea08","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/delay_reason"]},
"group#baf3008ba3e22d1e27b488294c91489db82cb3a382d255677e82611d0d679544":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"application_component","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"baf3008ba3e22d1e27b488294c91489db82cb3a382d255677e82611d0d679544","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/queue_name"]},
"group#1319f39a0267752785548c8023e0cb0cd107903e06d12da211cc636587ba38e5":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[0,1000],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"1319f39a0267752785548c8023e0cb0cd107903e06d12da211cc636587ba38e5","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/queue_id"]},
"group#3b482181872ba8e47533c9e9432d7d9a794b4f22673682e273fc0566912835f1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_806","chunk_sha256":"ef6b5dd9ecbf77f952c502b59b7e71d7990d40e7df92f1ebadc36439d879bdde","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","pii":[770,590]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3b482181872ba8e47533c9e9432d7d9a794b4f22673682e273fc0566912835f1","unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/arrival_time"]},
"group#1acf7853b01b2099d3bcd48bb5fb8a1c062199cf189cb9080c020da1c8da2d88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"1acf7853b01b2099d3bcd48bb5fb8a1c062199cf189cb9080c020da1c8da2d88","unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/message_size"]},
"group#e5cca1d4b93e59678cfccc16b43306a202a018ec7009cb46f7a703c8aff88d27":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"infrastructure","ip":[0,1000],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5cca1d4b93e59678cfccc16b43306a202a018ec7009cb46f7a703c8aff88d27","unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/forced_expire"]},
"group#cae7548350b25058a3a8775629cd865e0f170d40922d25354b7f4c01845b13e8":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[10,1000],"pii":[1780,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"cae7548350b25058a3a8775629cd865e0f170d40922d25354b7f4c01845b13e8","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/sender"]},
"group#3ed79abb1188caf71ff7f191ac7955c4467f19a7394424a7da5ab2f4c17696a9":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[0,1000],"pii":[1940,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ed79abb1188caf71ff7f191ac7955c4467f19a7394424a7da5ab2f4c17696a9","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/recipients"]},
"group#e63b6dc53aaa420513d266147d4f27da29d85db54811fcc5bf371bf480dd28cb":{"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1531","chunk_sha256":"7b20464d20230e9a866de1179ef0cc58b38b0d0be926e4bae2dc5f0eef20603b","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"e63b6dc53aaa420513d266147d4f27da29d85db54811fcc5bf371bf480dd28cb","unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/accepted"]},
"group#a605e0ef772274a2f595b6486447660c2a3392c7e7fbff77c519e8ae809b81ee":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"application_component","ip":[20,990],"pii":[1050,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a605e0ef772274a2f595b6486447660c2a3392c7e7fbff77c519e8ae809b81ee","unstructured":"yes","targets":["state#/fields/administration"]},
"group#7ce7a6f954620e0e4f400edd021f3d04787a37409f4bcab91ba1570a78b9fce7":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[10,990],"pii":[1230,360]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7ce7a6f954620e0e4f400edd021f3d04787a37409f4bcab91ba1570a78b9fce7","unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases"]},
"group#2ffe3f392ca9a0fb10d6dc454242c3ba241c22ceb526c1ec34dbc9d87d1eb352":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"structural_metadata","ip":[10,990],"pii":[1020,490]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ffe3f392ca9a0fb10d6dc454242c3ba241c22ceb526c1ec34dbc9d87d1eb352","unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array"]},
"group#0e1312896248a16640cb03ad9c46385226a1981b1e47c0f6a36f83ea2662a134":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[1670,160]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e1312896248a16640cb03ad9c46385226a1981b1e47c0f6a36f83ea2662a134","unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array/object/address"]},
"group#7f0a949cc78426e767598c4211bf25882c113443f24f333b78a278d77aa91e03":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[10,1000],"pii":[1280,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f0a949cc78426e767598c4211bf25882c113443f24f333b78a278d77aa91e03","unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array/object/destination"]},
"group#447453cb4d35165f399287749510b5d219b9cce12ddde1e319879832816e7f19":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"application_component","ip":[10,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"447453cb4d35165f399287749510b5d219b9cce12ddde1e319879832816e7f19","unstructured":"yes","targets":["state#/fields/administration/field_type/object/domains"]},
"group#46ba00f431f0766259f24d90b14305d07c824d77f56d836ba32c497d7dbb78d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46ba00f431f0766259f24d90b14305d07c824d77f56d836ba32c497d7dbb78d4","unstructured":"yes","targets":["state#/fields/administration/field_type/object/domains/field_type/array"]},
"group#372f31a8926e6ef7a58e42bd6ed47714d0492a9872b1fea5688fa69ef3c89b35":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"application_component","ip":[10,990],"pii":[780,240]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"372f31a8926e6ef7a58e42bd6ed47714d0492a9872b1fea5688fa69ef3c89b35","unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes"]},
"group#1b157484de371b71b6e4f89bf7f2de7e08516e8d6a3ced0f662c768a22e19e31":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[10,990],"pii":[970,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b157484de371b71b6e4f89bf7f2de7e08516e8d6a3ced0f662c768a22e19e31","unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array"]},
"group#4f9cc92d208ace70115094b024c1abc474757420395e86397b2a49423d667fbd":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"application_component","ip":[10,990],"pii":[1430,280]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4f9cc92d208ace70115094b024c1abc474757420395e86397b2a49423d667fbd","unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/address"]},
"group#8dea13f11abf8639b36bea360d55b9ee02a793ddd2c32252b1d67716053a5c77":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"application_component","ip":[0,1000],"pii":[330,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8dea13f11abf8639b36bea360d55b9ee02a793ddd2c32252b1d67716053a5c77","unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/maildir"]},
"group#8c8702c4b8dee5d002a73f6ce290b029b8c6bfb502c7797b10ea7f5942a80e4d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"application_component","ip":[0,1000],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c8702c4b8dee5d002a73f6ce290b029b8c6bfb502c7797b10ea7f5942a80e4d","unstructured":"no","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/quota_bytes"]},
"group#12673319c9605028ab62130eda267a2585be16ed53bda90180f570680e226d44":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[0,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"12673319c9605028ab62130eda267a2585be16ed53bda90180f570680e226d44","unstructured":"unresolved","targets":["state#/fields/administration/field_type/object/queue"]},
"group#f048297c639d7a0cab50ab3a093507528c357d93389b73c4357e539865b4c4c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"f048297c639d7a0cab50ab3a093507528c357d93389b73c4357e539865b4c4c4","unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/bytes"]},
"group#b1f0e8cd1bae6b3d55bd82f3a0e91f00fe92728c230abd1dbf9fa6624cfd74ac":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"b1f0e8cd1bae6b3d55bd82f3a0e91f00fe92728c230abd1dbf9fa6624cfd74ac","unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/messages"]},
"group#7ce7b8120a457d515c565c2d8edd76d3f3feee23c673e39ccf920f8b7bff0100":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[0,1000],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7ce7b8120a457d515c565c2d8edd76d3f3feee23c673e39ccf920f8b7bff0100","unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/observed_at_unix"]},
"group#63867153b4265a95704ce07ab2609a26cf2801207e39fea4479200ebf2f21548":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63867153b4265a95704ce07ab2609a26cf2801207e39fea4479200ebf2f21548","unstructured":"no","targets":["state#/fields/administration/field_type/object/revision"]},
"group#453db75dc9045c7a4d25e31cae7158d6e0f1829b629dc2a6b3f3cd07be66f578":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"453db75dc9045c7a4d25e31cae7158d6e0f1829b629dc2a6b3f3cd07be66f578","unstructured":"yes","targets":["state#/fields/container_ip"]},
"group#335b383dd4cb0f4300d36a8fb4c263c6de0af45d3523ab0264256570f9c3f15c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"335b383dd4cb0f4300d36a8fb4c263c6de0af45d3523ab0264256570f9c3f15c","unstructured":"yes","targets":["state#/fields/container_name"]},
"group#18a03632bb4b7e3adb462798799cac07de5187ebcbde7f9942155fcac314cbff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18a03632bb4b7e3adb462798799cac07de5187ebcbde7f9942155fcac314cbff","unstructured":"yes","targets":["state#/fields/dbus_service_name"]},
"group#f48066cf6f5124a239dd449f6410427a2e2f1334128fdfd65b50eb300849c0b1":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"application_component","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f48066cf6f5124a239dd449f6410427a2e2f1334128fdfd65b50eb300849c0b1","unstructured":"yes","targets":["state#/fields/domain"]},
"group#ca0d48eb9da229edf2a7a17fc0ae65e5c7c4d2c611331f54ba1ffade9d1f92e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca0d48eb9da229edf2a7a17fc0ae65e5c7c4d2c611331f54ba1ffade9d1f92e5","unstructured":"yes","targets":["state#/fields/endpoints"]},
"group#6a69382f41133e3992afa18628006b40f3525ff0d0e79a0b76ec0e86f9e42960":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6a69382f41133e3992afa18628006b40f3525ff0d0e79a0b76ec0e86f9e42960","unstructured":"no","targets":["state#/fields/healthy"]},
"group#f4f289970dd978ba38eea416ec52f1ba0a2c2896a238ffb94c6b8c74ec8a206f":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"infrastructure","ip":[10,990],"pii":[520,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4f289970dd978ba38eea416ec52f1ba0a2c2896a238ffb94c6b8c74ec8a206f","unstructured":"yes","targets":["state#/fields/last_error"]},
"group#197d39f46fd604e89de4a9f2f6bc656e1a26c27edae3a6a169519fa41adaee3a":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"197d39f46fd604e89de4a9f2f6bc656e1a26c27edae3a6a169519fa41adaee3a","unstructured":"yes","targets":["state#/fields/xray_socket_path"]},
"group#43d1e3e5c46cb87b017a00939ff18a41c1daf0243908f1e706ec5414f0eb5ef1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[1040,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"43d1e3e5c46cb87b017a00939ff18a41c1daf0243908f1e706ec5414f0eb5ef1","unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args"]},
"group#b40163af05eded9e5f5df7d857a82306d1995415f227bb1d25a250e840fcdff5":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[1090,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b40163af05eded9e5f5df7d857a82306d1995415f227bb1d25a250e840fcdff5","unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/alias"]},
"group#c09400fcc4301872652bac7ea5b62a98253861dc93ccba1f75b932c66ca2bbd6":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":730,"context":"application_component","ip":[10,990],"pii":[1110,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c09400fcc4301872652bac7ea5b62a98253861dc93ccba1f75b932c66ca2bbd6","unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/destination"]},
"group#f7926e8b9da65171a6b1a86acb928cfe2d0abf7894cb942f59322be4201bd2c8":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[230,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f7926e8b9da65171a6b1a86acb928cfe2d0abf7894cb942f59322be4201bd2c8","unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/domain"]},
"group#6fcf91ed49addaa21f1edfc6c35ff7a1650d3de914eba16082904856fd06d3c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[1010,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6fcf91ed49addaa21f1edfc6c35ff7a1650d3de914eba16082904856fd06d3c7","unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns"]},
"group#394fad6a2359cd9d1b04eb53231371f5a17a6c19e2b3fdab46f3a7c8d29cd40c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,990],"pii":[1690,150]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"394fad6a2359cd9d1b04eb53231371f5a17a6c19e2b3fdab46f3a7c8d29cd40c","unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns/properties/address"]},
"group#21a8fb70f00ff820f32f5a4dc0c065dfc7655f5e5c624c80cefadc65f99cd00d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"21a8fb70f00ff820f32f5a4dc0c065dfc7655f5e5c624c80cefadc65f99cd00d","unstructured":"no","targets":["method_result:add_alias#/methods/add_alias/returns/properties/changed"]},
"group#9b9533fe2047ce1eb3ea726aff99eb5a87a040d66648ccfa213f07374567426c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,990],"pii":[1330,360]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b9533fe2047ce1eb3ea726aff99eb5a87a040d66648ccfa213f07374567426c","unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns/properties/destination"]},
"group#72c5a5894c22d4425137e3accb0fcea0132d81692ac0ab22be3b577c4ee97d2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72c5a5894c22d4425137e3accb0fcea0132d81692ac0ab22be3b577c4ee97d2d","unstructured":"no","targets":["method_result:add_alias#/methods/add_alias/returns/properties/revision"]},
"group#f34eb5e805086f25ec25041320e1c65e27b633a970b57965208800e63230d0bf":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[10,990],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f34eb5e805086f25ec25041320e1c65e27b633a970b57965208800e63230d0bf","unstructured":"yes","targets":["method_input:add_domain#/methods/add_domain/args"]},
"group#ad52e465d0fe5f08b37cf1b21399c4d2d0030a84fedd0aba5c457b6b5488e666":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad52e465d0fe5f08b37cf1b21399c4d2d0030a84fedd0aba5c457b6b5488e666","unstructured":"yes","targets":["method_input:add_domain#/methods/add_domain/args/properties/domain"]},
"group#54cc65221be76f661c4599b1381ea0d6276b43005b020d4bcc8015f92b5c909d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[10,990],"pii":[290,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"54cc65221be76f661c4599b1381ea0d6276b43005b020d4bcc8015f92b5c909d","unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns"]},
"group#d139a6ce606153661168b2c7d92cef87d18d06eb4c0f1387edeb937a6fdf78d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"structural_metadata","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d139a6ce606153661168b2c7d92cef87d18d06eb4c0f1387edeb937a6fdf78d1","unstructured":"no","targets":["method_result:add_domain#/methods/add_domain/returns/properties/changed"]},
"group#c35c8ae7d972291494330a1ade1b2467d103027c361743f3f021187424c3d8bc":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[10,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c35c8ae7d972291494330a1ade1b2467d103027c361743f3f021187424c3d8bc","unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domain"]},
"group#f90bb31e848d4cce7d4db59e280835fd0e0d15b7efb0270a70a4a2a819b04d58":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f90bb31e848d4cce7d4db59e280835fd0e0d15b7efb0270a70a4a2a819b04d58","unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domains"]},
"group#bb0ba33e2076118e3666881f261cb827ed57936ac17c24907b8d075e3d0eb0fe":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"application_component","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb0ba33e2076118e3666881f261cb827ed57936ac17c24907b8d075e3d0eb0fe","unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domains/items"]},
"group#050505b86037c716641264e3d8ee7f1559fee198de004522674c653dc10d48f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"050505b86037c716641264e3d8ee7f1559fee198de004522674c653dc10d48f9","unstructured":"no","targets":["method_result:add_domain#/methods/add_domain/returns/properties/revision"]},
"group#9a3118a37654a823262d4432f7d8e3b82df4c6a0b52b7974ae7b220b17d68037":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[10,990],"pii":[1340,470]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9a3118a37654a823262d4432f7d8e3b82df4c6a0b52b7974ae7b220b17d68037","unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args"]},
"group#e869262a553a2fdda6616286efa9a673dc10f019bcb3fff24fa79e21bebc8ac2":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[10,990],"pii":[440,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e869262a553a2fdda6616286efa9a673dc10f019bcb3fff24fa79e21bebc8ac2","unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/domain"]},
"group#686a45c5be1898a7549ceac05e29dcff1bbb2e5821928571673d16395b7e459a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[1040,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"686a45c5be1898a7549ceac05e29dcff1bbb2e5821928571673d16395b7e459a","unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/user"]},
"group#4f4c5632f2d3d6c8e989bab4baa0b3f1ea42bd640e11ea6643b834ea10bc91cb":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[760,520]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4f4c5632f2d3d6c8e989bab4baa0b3f1ea42bd640e11ea6643b834ea10bc91cb","unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns"]},
"group#76baf03a9303396caa59abcc3885979eea1710170101f22bf7d5d0b53cbf31c2":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"identity_access","ip":[10,1000],"pii":[1810,280]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76baf03a9303396caa59abcc3885979eea1710170101f22bf7d5d0b53cbf31c2","unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/address"]},
"group#a414a91a402b17654c53c3d595d5a37df8931b75dac95618047fb54b4904c7a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a414a91a402b17654c53c3d595d5a37df8931b75dac95618047fb54b4904c7a0","unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/changed"]},
"group#478f8bd71e31d930e862e30ee2771dfe5ce91f885cbcef32ccca88a7b91586a5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"478f8bd71e31d930e862e30ee2771dfe5ce91f885cbcef32ccca88a7b91586a5","unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/maildir"]},
"group#e2d7a885a58d8a0a39e2b95367feced4ec0d8042ad23f99532961256859267ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"infrastructure","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e2d7a885a58d8a0a39e2b95367feced4ec0d8042ad23f99532961256859267ab","unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/maildir_preserved"]},
"group#80f9255f3824ad5f1af9e7611ac64cd916835c9c7ca759b924d65640c4727091":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"80f9255f3824ad5f1af9e7611ac64cd916835c9c7ca759b924d65640c4727091","unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/quota_bytes"]},
"group#c9f1424fff605838f55537436627906a15c83b1752778009c19cef987c7eaed6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c9f1424fff605838f55537436627906a15c83b1752778009c19cef987c7eaed6","unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/revision"]},
"group#af2db9ae1789fccb547d95030d84774a21acb1a229aa76dc3bc1060132dc8f35":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af2db9ae1789fccb547d95030d84774a21acb1a229aa76dc3bc1060132dc8f35","unstructured":"yes","targets":["method_input:flush_queue#/methods/flush_queue/args"]},
"group#04758cfd4df1246c2d240b645a85ca0c81b354dda66b6b5667efd660bf01c6d4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"04758cfd4df1246c2d240b645a85ca0c81b354dda66b6b5667efd660bf01c6d4","unstructured":"yes","targets":["method_result:flush_queue#/methods/flush_queue/returns"]},
"group#38b5910c0c4e66c3d5fc500d4dc428c8292b977701db59c0b549e007c10add72":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"38b5910c0c4e66c3d5fc500d4dc428c8292b977701db59c0b549e007c10add72","unstructured":"yes","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary"]},
"group#124777db1d459db94339a3a354780d25132f46795b4c3e4be6ac3383b5ee7d83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"infrastructure","ip":[10,1000],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"124777db1d459db94339a3a354780d25132f46795b4c3e4be6ac3383b5ee7d83","unstructured":"unresolved","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/after"]},
"group#0b1857990f84365a4d098128788ee155816610f75675233d03736f899efe0f38":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[10,990],"pii":[210,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0b1857990f84365a4d098128788ee155816610f75675233d03736f899efe0f38","unstructured":"unresolved","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/before"]},
"group#f87137bf7fcc598a84ba0a15cd426b621694073cbada3a6679ec76ef896b3666":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[250,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f87137bf7fcc598a84ba0a15cd426b621694073cbada3a6679ec76ef896b3666","unstructured":"yes","targets":["method_input:get_queue#/methods/get_queue/args"]},
"group#d0f3031b9d87fdbd8c9ecc336a3e3dc27c3b45b0e19396f5eb84a658d98df0a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[20,980],"pii":[620,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d0f3031b9d87fdbd8c9ecc336a3e3dc27c3b45b0e19396f5eb84a658d98df0a3","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns"]},
"group#2f4c17241e519f5bd0ff0809006efb8962b1627b3876990d70b356835d593570":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":740,"context":"code_schema","ip":[10,990],"pii":[760,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2f4c17241e519f5bd0ff0809006efb8962b1627b3876990d70b356835d593570","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry"]},
"group#d02ccfeb8c0c82a0b0c034612095e8cc0b70dc589c03a0982692bf880f3d34fc":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[1740,290]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d02ccfeb8c0c82a0b0c034612095e8cc0b70dc589c03a0982692bf880f3d34fc","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/recipients/items"]},
"group#af73d718236609b3c8cd89b571ea9077b085e813a55e42ef31518b661d2cc38f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[1390,320]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"af73d718236609b3c8cd89b571ea9077b085e813a55e42ef31518b661d2cc38f","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient"]},
"group#e646b43a4434c012d1c3dc833b3190ce369eb02d34946d13499fbd10a9fe0f4b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"infrastructure","ip":[10,990],"pii":[1000,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e646b43a4434c012d1c3dc833b3190ce369eb02d34946d13499fbd10a9fe0f4b","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/entries"]},
"group#60f8f6a5eabc6e32b066f9a77aa008d8591931229e7cb3b1869da2ff658552b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[1000,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"60f8f6a5eabc6e32b066f9a77aa008d8591931229e7cb3b1869da2ff658552b0","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/entries/items"]},
"group#5003eb4b108ed40ad11ec23020413f32b6a22fdcdf718843ae77ce90bbdf6889":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[320,690]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5003eb4b108ed40ad11ec23020413f32b6a22fdcdf718843ae77ce90bbdf6889","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/summary"]},
"group#649d8b60b71827e900c2c9f00282c2d0c593d943a4716582d1f8855180f4d72b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,980],"pii":[670,470]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"649d8b60b71827e900c2c9f00282c2d0c593d943a4716582d1f8855180f4d72b","unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args"]},
"group#1506732f5e61098c11e93ed333b84200020bad1a35cdb6d30655fff95f6f6b74":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"application_component","ip":[10,990],"pii":[930,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1506732f5e61098c11e93ed333b84200020bad1a35cdb6d30655fff95f6f6b74","unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args/properties/alias"]},
"group#9c2c85687dcfe614461e9777c2fc4fe5d736613c3187b800c60b2442f6b09a1e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[10,990],"pii":[170,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c2c85687dcfe614461e9777c2fc4fe5d736613c3187b800c60b2442f6b09a1e","unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args/properties/domain"]},
"group#7c31c286534db9b7848fe7297ed2bba75d3a6f1114ee33d5b9614411c73ef3d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[810,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c31c286534db9b7848fe7297ed2bba75d3a6f1114ee33d5b9614411c73ef3d0","unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns"]},
"group#f3288795d82b9cc999060e98fad96f0b2ad6b228181745b3c5d831f14cf8fa21":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"application_component","ip":[10,990],"pii":[1490,270]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f3288795d82b9cc999060e98fad96f0b2ad6b228181745b3c5d831f14cf8fa21","unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/address"]},
"group#293eab29ea97deb484da276b8ba8fbc8a0c80a2e6fded5496a6e4c4a142a23f8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"293eab29ea97deb484da276b8ba8fbc8a0c80a2e6fded5496a6e4c4a142a23f8","unstructured":"no","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/changed"]},
"group#ea9a85510e224ce7ba436cd60a1ac11b4042adaa6fe01107380dfc92478edb88":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[20,990],"pii":[1220,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ea9a85510e224ce7ba436cd60a1ac11b4042adaa6fe01107380dfc92478edb88","unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/destination"]},
"group#15d0f61debab27b619ca9f5c8c16d86a22a47f4abb0ddffac188d43c27aafbde":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15d0f61debab27b619ca9f5c8c16d86a22a47f4abb0ddffac188d43c27aafbde","unstructured":"no","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/revision"]},
"group#ce1a8e84f7d5bc1646c6079c8186310e0aa53ca270e592f2fc686784e9da3b8e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"structural_metadata","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ce1a8e84f7d5bc1646c6079c8186310e0aa53ca270e592f2fc686784e9da3b8e","unstructured":"yes","targets":["method_input:remove_domain#/methods/remove_domain/args"]},
"group#8fadd75301f0601589a9753bf8c5be8cfc7c13e8fe19dc8597ee9c1babe73306":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"application_component","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fadd75301f0601589a9753bf8c5be8cfc7c13e8fe19dc8597ee9c1babe73306","unstructured":"yes","targets":["method_input:remove_domain#/methods/remove_domain/args/properties/domain"]},
"group#4a7ba94684eb2bf6dbace46edfb4658a7367bf51c6621768d899e2a28038bc22":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a7ba94684eb2bf6dbace46edfb4658a7367bf51c6621768d899e2a28038bc22","unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns"]},
"group#ec723affd98b300608e0af3dd3d1510b88106c3583b73a4934462bf441c76451":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ec723affd98b300608e0af3dd3d1510b88106c3583b73a4934462bf441c76451","unstructured":"no","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/changed"]},
"group#009c5139378be2be9c6eb014573cee54a8aaea1e177d27e8a2c0febb10fd405c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[10,990],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"009c5139378be2be9c6eb014573cee54a8aaea1e177d27e8a2c0febb10fd405c","unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domain"]},
"group#23c56cbb9e72801be7fe26fb68fba12dd87da7416104bf1ff9ac49e93abf7068":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component","ip":[10,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"23c56cbb9e72801be7fe26fb68fba12dd87da7416104bf1ff9ac49e93abf7068","unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domains"]},
"group#fa4b65424d48aa9d5b39bd5fb52fb68620c0640ab785af0666b3d2efd9e4a7c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"application_component","ip":[10,990],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa4b65424d48aa9d5b39bd5fb52fb68620c0640ab785af0666b3d2efd9e4a7c9","unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domains/items"]},
"group#cebd33a20bccdc707970ae153ba822371ac724eaceb040cddf0fac26e2218606":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cebd33a20bccdc707970ae153ba822371ac724eaceb040cddf0fac26e2218606","unstructured":"no","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/revision"]},
"group#17bb59e1ce2b149818117cb9d9e796700e156f5befd81fb45527560ec7a7ddf7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[1320,420]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"17bb59e1ce2b149818117cb9d9e796700e156f5befd81fb45527560ec7a7ddf7","unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args"]},
"group#a87b246226d95d5aa0d66ff8bdd36de0f9f3041da944b7274301913130d595d0":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[10,990],"pii":[150,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a87b246226d95d5aa0d66ff8bdd36de0f9f3041da944b7274301913130d595d0","unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args/properties/domain"]},
"group#26fc1e546c3c5c870377e90cad212852d17597c71e7de84f898d2ea1680e0c32":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"26fc1e546c3c5c870377e90cad212852d17597c71e7de84f898d2ea1680e0c32","unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args/properties/user"]},
"group#6466a5fb8ef25ea4a2d3ee7865ea3807c502e173c2a1bb5645af95897d718bbd":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[10,990],"pii":[970,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6466a5fb8ef25ea4a2d3ee7865ea3807c502e173c2a1bb5645af95897d718bbd","unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns"]},
"group#ab304f8c615ed515b16c82a4229fc32bf12a00cc2a661b493ad2ff94d50d8350":{"direct_pii":"yes","domain":"communication","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_10","chunk_sha256":"ec08a98f129b36f6e184ef21da71d8c3365797fe538f009c25ae7ef5afafc9ef","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ab304f8c615ed515b16c82a4229fc32bf12a00cc2a661b493ad2ff94d50d8350","unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/address"]},
"group#0c84e1ec5a0de4555f17c38ce9dd05ffa861e1de06ce7689c7b3d242b25b1e8f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"workflow_operation","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0c84e1ec5a0de4555f17c38ce9dd05ffa861e1de06ce7689c7b3d242b25b1e8f","unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/changed"]},
"group#dbfe253d29e60709ff94d41652b6d867d05f49fb416dbcf9826286ca476d8b44":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[10,990],"pii":[480,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbfe253d29e60709ff94d41652b6d867d05f49fb416dbcf9826286ca476d8b44","unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/maildir"]},
"group#f38f4dab0cf93c363ed15376bc9e32e6a23ca5ba76664f65ad8cd0ca699803a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[0,1000],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f38f4dab0cf93c363ed15376bc9e32e6a23ca5ba76664f65ad8cd0ca699803a0","unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/maildir_preserved"]},
"group#3ed3c0cdf7371ed0c669c93cae4cfe699248391238a8d2df81a95a95a93fd2f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"application_component","ip":[0,1000],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3ed3c0cdf7371ed0c669c93cae4cfe699248391238a8d2df81a95a95a93fd2f5","unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/quota_bytes"]},
"group#a6b4ba813ec5015d280ad09f59b29106fe060da98f6dbf222bc3184b516d7305":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6b4ba813ec5015d280ad09f59b29106fe060da98f6dbf222bc3184b516d7305","unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/revision"]},
"group#1ddb7d1f1934728181c63f2e2daa761acfdfd10560990df21acd2d797aaea14e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[10,990],"pii":[520,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ddb7d1f1934728181c63f2e2daa761acfdfd10560990df21acd2d797aaea14e","unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args"]},
"group#47535539662c5bedae26dd259d3381589b1dc8f36ce9e023f89ad9ac2fcb5ad7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47535539662c5bedae26dd259d3381589b1dc8f36ce9e023f89ad9ac2fcb5ad7","unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args/properties/domain"]},
"group#bc78e8de729b62425f5a2a72e5f5f4e34da7e25c3f06d3dd9ecf482353c36086":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc78e8de729b62425f5a2a72e5f5f4e34da7e25c3f06d3dd9ecf482353c36086","unstructured":"no","targets":["method_input:set_quota#/methods/set_quota/args/properties/quota_mb"]},
"group#c96cbded555527c2798209b93f530ffcd33e46ecca78989a26d5d4650362dc9c":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[0,1000]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"c96cbded555527c2798209b93f530ffcd33e46ecca78989a26d5d4650362dc9c","unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args/properties/user"]},
"group#24f90131853524786932c2801b957b802d3c0097b3e6a5d5779b10a2708b6d2e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[660,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"24f90131853524786932c2801b957b802d3c0097b3e6a5d5779b10a2708b6d2e","unstructured":"yes","targets":["method_result:set_quota#/methods/set_quota/returns"]},
"group#83ced4287ad13d9f4bd531f7bea1fc8846b72361775a5e0a9ffc702cfb1cb1f9":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"application_component","ip":[10,1000],"pii":[1510,210]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"83ced4287ad13d9f4bd531f7bea1fc8846b72361775a5e0a9ffc702cfb1cb1f9","unstructured":"yes","targets":["method_result:set_quota#/methods/set_quota/returns/properties/address"]},
"group#77b6830ef08fc68b897104e6771fbe974c10a861d1d46612e3140d9d0d487775":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2058","chunk_sha256":"b40f645f223321284d38f69d49d9d183436817682ea00f1ea67b9eeccb42713d","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":620,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"77b6830ef08fc68b897104e6771fbe974c10a861d1d46612e3140d9d0d487775","unstructured":"no","targets":["method_result:set_quota#/methods/set_quota/returns/properties/quota_bytes"]},
"group#53b35b437d3e3fb752bc608b3dd292c49185c7e9d9f68d017b03a932ff314731":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"structural_metadata","ip":[0,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"53b35b437d3e3fb752bc608b3dd292c49185c7e9d9f68d017b03a932ff314731","unstructured":"no","targets":["method_result:set_quota#/methods/set_quota/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.

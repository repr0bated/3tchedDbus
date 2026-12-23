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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b8a9794d56499118e1a738d8_structured-v3_2","chunk_sha256":"f04d21e88a02a9d741c89ffee3e3bd9a9051db68946f9ac5b71a2f5711f519a9","source_sha256":"f9b27fe912bd240403368cef72243426e72aa4e2f93234cf5c4d73b87d9a037b","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-5.1.md","version_id":"ver_b8a9794d56499118e1a738d8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"b020e33e9d9b8f04084eeb92506c3f6593dfd27aad2b258d4a3b1002713a3981","unstructured":"yes"} */ /// Dovecot passwd-file value, including its password scheme prefix.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"50d7e1c02c0ea0da6cf994c74cb462e24acac08eade541bce12b3649b1fd6926","unstructured":"no"} */ pub messages: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5a39c56d287b3aafcddb71e3a3b62e9b33c764f3eee2b02e4c019a7aa16c0162","unstructured":"no"} */ pub bytes: u64,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1534","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"cfdb0eeb3a029540fea728982468864e152e63bea8f2f7687cc36d5f63072952","unstructured":"no"} */ pub observed_at_unix: i64,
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
    /* x-3tched-field-context: {"direct_pii":"yes","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"3a961d4155aec667934fed45e350a3d56a70464ddc6f03eb9cbf8316ea1b57e6","unstructured":"yes"} */ pub address: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d9ff13210a28333744e9ae8609c251a344a5cd8a616ee64f68dcc60ae4fbfd9","unstructured":"yes"} */ pub original_address: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"c887381982d84d89d549c4553244e2804ba64aa8905f1c4e222afe1563dc2e2b","unstructured":"yes"} */ /// Postfix's reason class, such as `defer` or `bounce`.
    pub reason_kind: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39a0dac7472056ee585b0734ff1888873070a1c30dd8dcfe2163a807eb848ac1","unstructured":"yes"} */ pub delay_reason: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct MailQueueEntry {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"078255074068e4b8896b125f23e2aece1716a2f10f911f53587e2261e7af55a9","unstructured":"yes"} */ pub queue_name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"844d478572bcba42b3f406ce8ac4689831786719c025cd5b4fd0f243c83ab84d","unstructured":"yes"} */ pub queue_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_806","chunk_sha256":"ef6b5dd9ecbf77f952c502b59b7e71d7990d40e7df92f1ebadc36439d879bdde","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"9984b685b0109881ac06e0823527735ae2e062d0873c19d087ae4e751ab7bf77","unstructured":"no"} */ pub arrival_time: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d6e73c49d9b8182ce008453af5152dbdc2a70a63bbac66579aa17d050d1024a7","unstructured":"no"} */ pub message_size: u64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29db05a1d2c426429271860c6bd6d1916cd9264f4eef57159c6a770e7f495894","unstructured":"no"} */ pub forced_expire: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"2d268f61be23b1c275447a981cac96a305e68a0255ec1e4215be05243e7ff74e","unstructured":"yes"} */ pub sender: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6be400669b6b4d07cd2c4fc13bd51e1f1b1872609acbcf10b50729b8a4bf017c","unstructured":"yes"} */ pub recipients: Vec<MailQueueRecipient>,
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
"group#30c9a56025dcb6c522fc868de8b3b1c29c972ddbadad79b24d529bf73ba8c5b8":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"30c9a56025dcb6c522fc868de8b3b1c29c972ddbadad79b24d529bf73ba8c5b8","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/smtp_submission"]},
"group#18d22890e365f869302e300b95cd2540dbefeea0ed6b8cb705f1467586dd208f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"18d22890e365f869302e300b95cd2540dbefeea0ed6b8cb705f1467586dd208f","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/smtp_tls"]},
"group#12628a17bdb38f8bafd0c01a15bbc40f198d41615a35a5947ccee18d0a5672e1":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"12628a17bdb38f8bafd0c01a15bbc40f198d41615a35a5947ccee18d0a5672e1","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/imap"]},
"group#9ae674dc851dee3c3a7be02ffee7d82137c5dc059a5101161d4d90c984d4695d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9ae674dc851dee3c3a7be02ffee7d82137c5dc059a5101161d4d90c984d4695d","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/imaps"]},
"group#c95cd673eadb09bb10ae70456d12e4d5efc8bae0bf64059a1a4508f839a1c8aa":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c95cd673eadb09bb10ae70456d12e4d5efc8bae0bf64059a1a4508f839a1c8aa","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/dovecot_lmtp"]},
"group#55971d0d5990c80fb52edca1ce13f25d746ab9239e9497a3ba87d34caf9f1fbf":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"55971d0d5990c80fb52edca1ce13f25d746ab9239e9497a3ba87d34caf9f1fbf","unstructured":"yes","targets":["state#/fields/endpoints/field_type/object/postfix_pickup"]},
"group#0d784871b562cef9f67f99141dd106fbf48ebee39b6abc4b685253d066a29351":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_22","chunk_sha256":"9ad2f1d5d9654ec8dbe53be5694e0e20c13f49404d1701e8ad1511614c3eb92a","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"0d784871b562cef9f67f99141dd106fbf48ebee39b6abc4b685253d066a29351","unstructured":"yes","targets":["state#/fields/container_status"]},
"group#b020e33e9d9b8f04084eeb92506c3f6593dfd27aad2b258d4a3b1002713a3981":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_b8a9794d56499118e1a738d8_structured-v3_2","chunk_sha256":"f04d21e88a02a9d741c89ffee3e3bd9a9051db68946f9ac5b71a2f5711f519a9","source_sha256":"f9b27fe912bd240403368cef72243426e72aa4e2f93234cf5c4d73b87d9a037b","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ia/ia-5.1.md","version_id":"ver_b8a9794d56499118e1a738d8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"credential","source_fingerprint":"b020e33e9d9b8f04084eeb92506c3f6593dfd27aad2b258d4a3b1002713a3981","unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/password_hash"]},
"group#50d7e1c02c0ea0da6cf994c74cb462e24acac08eade541bce12b3649b1fd6926":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"50d7e1c02c0ea0da6cf994c74cb462e24acac08eade541bce12b3649b1fd6926","unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/messages","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/messages"]},
"group#5a39c56d287b3aafcddb71e3a3b62e9b33c764f3eee2b02e4c019a7aa16c0162":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"5a39c56d287b3aafcddb71e3a3b62e9b33c764f3eee2b02e4c019a7aa16c0162","unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/bytes","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/bytes"]},
"group#cfdb0eeb3a029540fea728982468864e152e63bea8f2f7687cc36d5f63072952":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1534","chunk_sha256":"714ea4f634219a25fc761830eca828848bafca74b30aabde300e5a27548c0469","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"cfdb0eeb3a029540fea728982468864e152e63bea8f2f7687cc36d5f63072952","unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary/properties/observed_at_unix","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary/properties/observed_at_unix"]},
"group#3a961d4155aec667934fed45e350a3d56a70464ddc6f03eb9cbf8316ea1b57e6":{"direct_pii":"yes","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"3a961d4155aec667934fed45e350a3d56a70464ddc6f03eb9cbf8316ea1b57e6","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/address"]},
"group#6d9ff13210a28333744e9ae8609c251a344a5cd8a616ee64f68dcc60ae4fbfd9":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6d9ff13210a28333744e9ae8609c251a344a5cd8a616ee64f68dcc60ae4fbfd9","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/original_address"]},
"group#c887381982d84d89d549c4553244e2804ba64aa8905f1c4e222afe1563dc2e2b":{"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_811","chunk_sha256":"c0953ceb1d907ee9ac1f05782a90c35825b89b0b57c168700680f747a13b26ac","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"c887381982d84d89d549c4553244e2804ba64aa8905f1c4e222afe1563dc2e2b","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/reason_kind"]},
"group#39a0dac7472056ee585b0734ff1888873070a1c30dd8dcfe2163a807eb848ac1":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39a0dac7472056ee585b0734ff1888873070a1c30dd8dcfe2163a807eb848ac1","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient/properties/delay_reason"]},
"group#078255074068e4b8896b125f23e2aece1716a2f10f911f53587e2261e7af55a9":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"078255074068e4b8896b125f23e2aece1716a2f10f911f53587e2261e7af55a9","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/queue_name"]},
"group#844d478572bcba42b3f406ce8ac4689831786719c025cd5b4fd0f243c83ab84d":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"844d478572bcba42b3f406ce8ac4689831786719c025cd5b4fd0f243c83ab84d","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/queue_id"]},
"group#9984b685b0109881ac06e0823527735ae2e062d0873c19d087ae4e751ab7bf77":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_11eba0056d2b055999b0daf4_structured-v2_806","chunk_sha256":"ef6b5dd9ecbf77f952c502b59b7e71d7990d40e7df92f1ebadc36439d879bdde","source_sha256":"4d254976acfcb6b208538c6f859bca516e6e5bf220fbfc8d3bbfb4afb60838ec","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_11eba0056d2b055999b0daf4"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"9984b685b0109881ac06e0823527735ae2e062d0873c19d087ae4e751ab7bf77","unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/arrival_time"]},
"group#d6e73c49d9b8182ce008453af5152dbdc2a70a63bbac66579aa17d050d1024a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"d6e73c49d9b8182ce008453af5152dbdc2a70a63bbac66579aa17d050d1024a7","unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/message_size"]},
"group#29db05a1d2c426429271860c6bd6d1916cd9264f4eef57159c6a770e7f495894":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29db05a1d2c426429271860c6bd6d1916cd9264f4eef57159c6a770e7f495894","unstructured":"no","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/forced_expire"]},
"group#2d268f61be23b1c275447a981cac96a305e68a0255ec1e4215be05243e7ff74e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"2d268f61be23b1c275447a981cac96a305e68a0255ec1e4215be05243e7ff74e","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/sender"]},
"group#6be400669b6b4d07cd2c4fc13bd51e1f1b1872609acbcf10b50729b8a4bf017c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6be400669b6b4d07cd2c4fc13bd51e1f1b1872609acbcf10b50729b8a4bf017c","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/recipients"]},
"group#e63b6dc53aaa420513d266147d4f27da29d85db54811fcc5bf371bf480dd28cb":{"direct_pii":"no","domain":"communication","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1531","chunk_sha256":"7b20464d20230e9a866de1179ef0cc58b38b0d0be926e4bae2dc5f0eef20603b","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"e63b6dc53aaa420513d266147d4f27da29d85db54811fcc5bf371bf480dd28cb","unstructured":"no","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/accepted"]},
"group#47cabaeb6398ee66ceb523c0bfe1d9eb03f06d2d6319b5b5683aada952c942b8":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"47cabaeb6398ee66ceb523c0bfe1d9eb03f06d2d6319b5b5683aada952c942b8","unstructured":"yes","targets":["state#/fields/administration"]},
"group#e9db0283db04cb5db15e17eb3ba2bddc03f7d587b88ffe8ad39aa0cfd006f96f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9db0283db04cb5db15e17eb3ba2bddc03f7d587b88ffe8ad39aa0cfd006f96f","unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases"]},
"group#af198151d7c60e70ba2d99471067914bc48c6a12c7ab511a37a50327cbf8d7e2":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"af198151d7c60e70ba2d99471067914bc48c6a12c7ab511a37a50327cbf8d7e2","unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array"]},
"group#6fb35f9c696eb42488e3a4d0cc25aa854ea01f360928de6cf2ddfafc7b2fd5a1":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6fb35f9c696eb42488e3a4d0cc25aa854ea01f360928de6cf2ddfafc7b2fd5a1","unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array/object/address"]},
"group#faa9ebb7d38722f760e877f2e5130288d55a1d72c63e6b6565565cb2c7c113ff":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"faa9ebb7d38722f760e877f2e5130288d55a1d72c63e6b6565565cb2c7c113ff","unstructured":"yes","targets":["state#/fields/administration/field_type/object/aliases/field_type/array/object/destination"]},
"group#3cd2e00512969f1d87656d6f1678f4d09fb4a45b19ec279f076b8b9140cded42":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cd2e00512969f1d87656d6f1678f4d09fb4a45b19ec279f076b8b9140cded42","unstructured":"yes","targets":["state#/fields/administration/field_type/object/domains"]},
"group#b449ca5448b0faa5bf6960eef66bfefcf41bd755d5bf1061f8e756e1c0fca833":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b449ca5448b0faa5bf6960eef66bfefcf41bd755d5bf1061f8e756e1c0fca833","unstructured":"yes","targets":["state#/fields/administration/field_type/object/domains/field_type/array"]},
"group#37f465b4d0f31eb4e55249566bbec265b4cc2af69bf7029a6e019744aaaa8e6b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"37f465b4d0f31eb4e55249566bbec265b4cc2af69bf7029a6e019744aaaa8e6b","unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes"]},
"group#f5f6cae06e210177c19d45d1dadfe7125df54ddd2ab01258af4ebdc4b81e00b3":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f5f6cae06e210177c19d45d1dadfe7125df54ddd2ab01258af4ebdc4b81e00b3","unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array"]},
"group#07d06f768faa511e3177f03990c32eecdd3b71dc1d86703bd1a092b41910245a":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07d06f768faa511e3177f03990c32eecdd3b71dc1d86703bd1a092b41910245a","unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/address"]},
"group#d36bb45d41a7ca93d5715692f5d17c1bfe8368d98974dc207a27a30f68cebda7":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d36bb45d41a7ca93d5715692f5d17c1bfe8368d98974dc207a27a30f68cebda7","unstructured":"yes","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/maildir"]},
"group#3799795162f4643a051325221924cd3f59c649e137172ef15b0d1d5d33762f83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3799795162f4643a051325221924cd3f59c649e137172ef15b0d1d5d33762f83","unstructured":"no","targets":["state#/fields/administration/field_type/object/mailboxes/field_type/array/object/quota_bytes"]},
"group#508714c780c2c841fb54c319c05ad33c727a7180835cf3d44596d24cf0e16862":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"508714c780c2c841fb54c319c05ad33c727a7180835cf3d44596d24cf0e16862","unstructured":"unresolved","targets":["state#/fields/administration/field_type/object/queue"]},
"group#81e1c781f3933efcba54332432d1b8e3e652406ff2f626c5ced6c4a36740db14":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"81e1c781f3933efcba54332432d1b8e3e652406ff2f626c5ced6c4a36740db14","unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/bytes"]},
"group#3173e4fa69f3bc9d2d017983b1828dd7d48c7d17f7d85e1683b9b1271853a79c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3173e4fa69f3bc9d2d017983b1828dd7d48c7d17f7d85e1683b9b1271853a79c","unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/messages"]},
"group#be4d59f85dc5f36c4137c2957bd85d2f0349bfba99b2ae522b3e7ee2f2083c55":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"be4d59f85dc5f36c4137c2957bd85d2f0349bfba99b2ae522b3e7ee2f2083c55","unstructured":"no","targets":["state#/fields/administration/field_type/object/queue/field_type/object/observed_at_unix"]},
"group#8ef263af2038f804123118f7ac7fee835e89e2e6e69e5f47b9151f24d4814b42":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ef263af2038f804123118f7ac7fee835e89e2e6e69e5f47b9151f24d4814b42","unstructured":"no","targets":["state#/fields/administration/field_type/object/revision"]},
"group#be25ca6d47fa52059576b58425eb53f0353a3f33f2e42862946d3ba925a536a7":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"be25ca6d47fa52059576b58425eb53f0353a3f33f2e42862946d3ba925a536a7","unstructured":"yes","targets":["state#/fields/container_ip"]},
"group#3b7c24d80e0b5fa1ea1cfdc7e2b463345f2518bc8b6527c4915756d93e743ada":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b7c24d80e0b5fa1ea1cfdc7e2b463345f2518bc8b6527c4915756d93e743ada","unstructured":"yes","targets":["state#/fields/container_name"]},
"group#612756093c0a3a3fe0000ae5ad915634430e440764b675bb64999421901532d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"612756093c0a3a3fe0000ae5ad915634430e440764b675bb64999421901532d3","unstructured":"yes","targets":["state#/fields/dbus_service_name"]},
"group#c3f1b09c40efb0f5e267987d2c955ba3d415b9c8c7d3f669143a95808bef610f":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3f1b09c40efb0f5e267987d2c955ba3d415b9c8c7d3f669143a95808bef610f","unstructured":"yes","targets":["state#/fields/domain"]},
"group#7028ce8d0fa409857ba2ade67af210bab59b656182b3577da72c72f5e7f6aff6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7028ce8d0fa409857ba2ade67af210bab59b656182b3577da72c72f5e7f6aff6","unstructured":"yes","targets":["state#/fields/endpoints"]},
"group#d76a9efb3ba98d05213e41084919a80db42c6620162ca1dd062af31020b696e6":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d76a9efb3ba98d05213e41084919a80db42c6620162ca1dd062af31020b696e6","unstructured":"no","targets":["state#/fields/healthy"]},
"group#d46bc79fef75b8d667c4f7d36efb60abb0d60fe4d47bb3ff4de01d1e8066d3c4":{"direct_pii":"unresolved","domain":"observability","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d46bc79fef75b8d667c4f7d36efb60abb0d60fe4d47bb3ff4de01d1e8066d3c4","unstructured":"yes","targets":["state#/fields/last_error"]},
"group#d50d140032d2bafadbfbddd15a783e07b3fa0b348d36dbe7d9718e0bc23b6e71":{"direct_pii":"unresolved","domain":"network","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d50d140032d2bafadbfbddd15a783e07b3fa0b348d36dbe7d9718e0bc23b6e71","unstructured":"yes","targets":["state#/fields/xray_socket_path"]},
"group#529bd4269a62f4394bbf74bd26bc9c7040be37e798788bfa2c003104974ffa7a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"529bd4269a62f4394bbf74bd26bc9c7040be37e798788bfa2c003104974ffa7a","unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args"]},
"group#3bebf11a0428b92840ff055ca5c8c9e8628d5a4787d43ae575868b4d9f28cf84":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3bebf11a0428b92840ff055ca5c8c9e8628d5a4787d43ae575868b4d9f28cf84","unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/alias"]},
"group#f61da1723ddce301197a919622b65551d679c361217381e43398a0ead930602b":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f61da1723ddce301197a919622b65551d679c361217381e43398a0ead930602b","unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/destination"]},
"group#61963ecb9269b638f6dcec05ce1ccac50ec8517b4a3d7a40dee9fe374f4ab939":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61963ecb9269b638f6dcec05ce1ccac50ec8517b4a3d7a40dee9fe374f4ab939","unstructured":"yes","targets":["method_input:add_alias#/methods/add_alias/args/properties/domain"]},
"group#412561049d3c07444c48179cb5f0cd904ff388efc21538c4f17af13f87a4de3d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"412561049d3c07444c48179cb5f0cd904ff388efc21538c4f17af13f87a4de3d","unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns"]},
"group#88b871355c740e0d42aeae171d4a20cf7ad8359a90c3c703b6c34875175ecbcc":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"88b871355c740e0d42aeae171d4a20cf7ad8359a90c3c703b6c34875175ecbcc","unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns/properties/address"]},
"group#9059f8e178a36625b117a9955bdb9c6ff1019fdb8d4feb669b1c71acb8391943":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9059f8e178a36625b117a9955bdb9c6ff1019fdb8d4feb669b1c71acb8391943","unstructured":"no","targets":["method_result:add_alias#/methods/add_alias/returns/properties/changed"]},
"group#89be5d37ec24692e4b6bbb67ac6571e002f0829b615bdb76b309b691bea93b1e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"89be5d37ec24692e4b6bbb67ac6571e002f0829b615bdb76b309b691bea93b1e","unstructured":"yes","targets":["method_result:add_alias#/methods/add_alias/returns/properties/destination"]},
"group#41bd0f9e287b485be07cd2d805bb4fc60441a37a5e155cd5b9520edc5a131a6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41bd0f9e287b485be07cd2d805bb4fc60441a37a5e155cd5b9520edc5a131a6a","unstructured":"no","targets":["method_result:add_alias#/methods/add_alias/returns/properties/revision"]},
"group#867c391367c7fc9bf0713f31d1773652603e129443d0748c94350d9156fc41af":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"867c391367c7fc9bf0713f31d1773652603e129443d0748c94350d9156fc41af","unstructured":"yes","targets":["method_input:add_domain#/methods/add_domain/args"]},
"group#73b3c959b3e7a7e90a9d2b762f4ea64ede6f164a9f20145ec90ba5d1e86d05c6":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73b3c959b3e7a7e90a9d2b762f4ea64ede6f164a9f20145ec90ba5d1e86d05c6","unstructured":"yes","targets":["method_input:add_domain#/methods/add_domain/args/properties/domain"]},
"group#351329811a8fff62f954fbebd795222ddbd84b9316be236ec46c719aa008254a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"351329811a8fff62f954fbebd795222ddbd84b9316be236ec46c719aa008254a","unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns"]},
"group#bbd67d632122a8db690fb3e9f5eac672a351f4233b97d31774e66513c92bd987":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"bbd67d632122a8db690fb3e9f5eac672a351f4233b97d31774e66513c92bd987","unstructured":"no","targets":["method_result:add_domain#/methods/add_domain/returns/properties/changed"]},
"group#7961069a4b39611f26388c43c5b457ba74e21ad888321deadbab7778658c260e":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7961069a4b39611f26388c43c5b457ba74e21ad888321deadbab7778658c260e","unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domain"]},
"group#6f6aa92de5f78da0091a2c901d14f38aa032694470139d3f2e970b5870198bdb":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6f6aa92de5f78da0091a2c901d14f38aa032694470139d3f2e970b5870198bdb","unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domains"]},
"group#f6529aa0508f250ae17150039ddb0ef24a8f3ae98b17af956159b82f591ec910":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f6529aa0508f250ae17150039ddb0ef24a8f3ae98b17af956159b82f591ec910","unstructured":"yes","targets":["method_result:add_domain#/methods/add_domain/returns/properties/domains/items"]},
"group#b334656728371f9d072261e77b59fa2edf67e3ffcdf0de8dacc54b93212069f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b334656728371f9d072261e77b59fa2edf67e3ffcdf0de8dacc54b93212069f7","unstructured":"no","targets":["method_result:add_domain#/methods/add_domain/returns/properties/revision"]},
"group#c726b7cf0814a581617125ffdaeacd7f47c65bcaf085307115c3680619d43dbc":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c726b7cf0814a581617125ffdaeacd7f47c65bcaf085307115c3680619d43dbc","unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args"]},
"group#46c02a46b498b4b8b335d40b37d51084b1d9fb336f3d37d97b058292785e6868":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46c02a46b498b4b8b335d40b37d51084b1d9fb336f3d37d97b058292785e6868","unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/domain"]},
"group#14780f4353beef5af7fe97ea5917399df2a2d577869d79976889dc3c42fa45b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"14780f4353beef5af7fe97ea5917399df2a2d577869d79976889dc3c42fa45b1","unstructured":"yes","targets":["method_input:add_mailbox#/methods/add_mailbox/args/properties/user"]},
"group#78bb1e56840366a80ee65ea8825d383ade571a41f44ed36dcd3a033d328ac7ae":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"78bb1e56840366a80ee65ea8825d383ade571a41f44ed36dcd3a033d328ac7ae","unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns"]},
"group#8c42a34775b3c36171f8d06948f4d419a5ddcaa3e54c00168e3cb3eb4777cf57":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c42a34775b3c36171f8d06948f4d419a5ddcaa3e54c00168e3cb3eb4777cf57","unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/address"]},
"group#a3448a66932c62da192e114b5df60bdf781c2570517c9502ec816c7806a5a4e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a3448a66932c62da192e114b5df60bdf781c2570517c9502ec816c7806a5a4e6","unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/changed"]},
"group#affa2bcaab2e16e764270a4e0affc6a806d4fee82ed99fd32c732aea361bb9b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"affa2bcaab2e16e764270a4e0affc6a806d4fee82ed99fd32c732aea361bb9b2","unstructured":"yes","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/maildir"]},
"group#774c7bc34527382804e79581a41ba0530788edfa749a07def18be8ac6e884537":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"774c7bc34527382804e79581a41ba0530788edfa749a07def18be8ac6e884537","unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/maildir_preserved"]},
"group#3dfefa95e0dc21f68cd3f3929436c1c17e61244af22504cfbbae67983d866307":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"3dfefa95e0dc21f68cd3f3929436c1c17e61244af22504cfbbae67983d866307","unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/quota_bytes"]},
"group#17972e09a8004500cf2a4004c47c7989c8d4f6fc15238e7c05e3da8d699092c4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"17972e09a8004500cf2a4004c47c7989c8d4f6fc15238e7c05e3da8d699092c4","unstructured":"no","targets":["method_result:add_mailbox#/methods/add_mailbox/returns/properties/revision"]},
"group#2750bfc3e01fc16af0e72ba51388f47359134d3ecad4243953e73fdbfc6959cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2750bfc3e01fc16af0e72ba51388f47359134d3ecad4243953e73fdbfc6959cf","unstructured":"yes","targets":["method_input:flush_queue#/methods/flush_queue/args"]},
"group#72e202b730c182cbefabb87b0affbf6e40f59d424765853b4ddc4629bf0e7072":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"72e202b730c182cbefabb87b0affbf6e40f59d424765853b4ddc4629bf0e7072","unstructured":"yes","targets":["method_result:flush_queue#/methods/flush_queue/returns"]},
"group#39318dae8bc834d854d47602d184506af18a38af289fa7fb2e8c877f696b7607":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39318dae8bc834d854d47602d184506af18a38af289fa7fb2e8c877f696b7607","unstructured":"yes","targets":["method_result:flush_queue#/methods/flush_queue/returns/$defs/MailQueueSummary","method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueSummary"]},
"group#16b1fea027e946056d58088622d6fc199963bee3a64b2aa88c5e9bbb46f48fb0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16b1fea027e946056d58088622d6fc199963bee3a64b2aa88c5e9bbb46f48fb0","unstructured":"unresolved","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/after"]},
"group#ad906155586bab1bbf6d7be716c5d8fb9b336948a037d7e6f76f1b6b33252dee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad906155586bab1bbf6d7be716c5d8fb9b336948a037d7e6f76f1b6b33252dee","unstructured":"unresolved","targets":["method_result:flush_queue#/methods/flush_queue/returns/properties/before"]},
"group#6882e34c5cbe31c647ec412d598bd573e57b5ca86179a296023e857ccbbc8ba0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6882e34c5cbe31c647ec412d598bd573e57b5ca86179a296023e857ccbbc8ba0","unstructured":"yes","targets":["method_input:get_queue#/methods/get_queue/args"]},
"group#681699866d2ffee38a66c5a9b5df170a814ce7cca485f6f1946a18e29cc657d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"681699866d2ffee38a66c5a9b5df170a814ce7cca485f6f1946a18e29cc657d8","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns"]},
"group#b6deec30dadffdd7f5e47bcfc335f0f4e45934760c4a0c47ef0850ff6c0cabb8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6deec30dadffdd7f5e47bcfc335f0f4e45934760c4a0c47ef0850ff6c0cabb8","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry"]},
"group#f0a4c02f74bcddbcd9a8a9cde25696525b86f88235b0938e0d24f6fed37907cf":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f0a4c02f74bcddbcd9a8a9cde25696525b86f88235b0938e0d24f6fed37907cf","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueEntry/properties/recipients/items"]},
"group#38d3af8241e21e0c7120e34af49bbf17b35db5e4a2eb260320a8215f994e7b55":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"38d3af8241e21e0c7120e34af49bbf17b35db5e4a2eb260320a8215f994e7b55","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/$defs/MailQueueRecipient"]},
"group#fa180567874c4443e27284cbaa323408730cb241ed14ac9e8d2f2b80bb1dec79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa180567874c4443e27284cbaa323408730cb241ed14ac9e8d2f2b80bb1dec79","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/entries"]},
"group#06ed5623dba7e4ce4c5ddc064bbc66760e97c3900210500f0f9bc0b91630ca96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"06ed5623dba7e4ce4c5ddc064bbc66760e97c3900210500f0f9bc0b91630ca96","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/entries/items"]},
"group#ccc701eacc636972b1ab67cf1b67b22f3c6f173d580c975a398bb2b3572386a2":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ccc701eacc636972b1ab67cf1b67b22f3c6f173d580c975a398bb2b3572386a2","unstructured":"yes","targets":["method_result:get_queue#/methods/get_queue/returns/properties/summary"]},
"group#c7b18c034113813e703046c80f8a1f478cfcbdea4d910c82afbab68108ce6bb2":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c7b18c034113813e703046c80f8a1f478cfcbdea4d910c82afbab68108ce6bb2","unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args"]},
"group#6e9de73344e7129216e0f870eb8af7e6e51f630a1e3c266789e4e89035d7d84c":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e9de73344e7129216e0f870eb8af7e6e51f630a1e3c266789e4e89035d7d84c","unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args/properties/alias"]},
"group#76ffb34c491f8cf3b18ebd5e6f0db83825d2710805a7073e79d11cebc83b0075":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"76ffb34c491f8cf3b18ebd5e6f0db83825d2710805a7073e79d11cebc83b0075","unstructured":"yes","targets":["method_input:remove_alias#/methods/remove_alias/args/properties/domain"]},
"group#666175c66a7d5c3c45ebbf436fe0b74596263164b929cde02d1ac1a27af2a616":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"666175c66a7d5c3c45ebbf436fe0b74596263164b929cde02d1ac1a27af2a616","unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns"]},
"group#dd4abb7ca1cd769217f93ce0407b509bca249598551c3ffb3c765bd8ecfed010":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd4abb7ca1cd769217f93ce0407b509bca249598551c3ffb3c765bd8ecfed010","unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/address"]},
"group#693e1664c87111952064ae04c70d2b3836b12e5839839e7c85e33eb218938f75":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"693e1664c87111952064ae04c70d2b3836b12e5839839e7c85e33eb218938f75","unstructured":"no","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/changed"]},
"group#d6dfb03aad34af263c1635c182cf51ea06d00d3eb93d34b922a02876a44e1956":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d6dfb03aad34af263c1635c182cf51ea06d00d3eb93d34b922a02876a44e1956","unstructured":"yes","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/destination"]},
"group#28986ef79ac9b13cc67dfb69bae4cd8d1152298e889fdd5d35eda33412b6498e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28986ef79ac9b13cc67dfb69bae4cd8d1152298e889fdd5d35eda33412b6498e","unstructured":"no","targets":["method_result:remove_alias#/methods/remove_alias/returns/properties/revision"]},
"group#835d65f128d8c49ab0336584815c1490f08abb67314a5e4b070c95408fb77b68":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"835d65f128d8c49ab0336584815c1490f08abb67314a5e4b070c95408fb77b68","unstructured":"yes","targets":["method_input:remove_domain#/methods/remove_domain/args"]},
"group#fff918bcc33c4d8f4998fb3967acf33417dd1be4e3f9ff01147168f21c4ac0d2":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fff918bcc33c4d8f4998fb3967acf33417dd1be4e3f9ff01147168f21c4ac0d2","unstructured":"yes","targets":["method_input:remove_domain#/methods/remove_domain/args/properties/domain"]},
"group#e5f74864168f61b5c33b562ff3ea17e5ce5400f754a0dada97ddf94dc85d040d":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e5f74864168f61b5c33b562ff3ea17e5ce5400f754a0dada97ddf94dc85d040d","unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns"]},
"group#c98071f6a2e46c234f51112b20da997d3f6e6ec8c525beb64d4f97c759ffa06f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c98071f6a2e46c234f51112b20da997d3f6e6ec8c525beb64d4f97c759ffa06f","unstructured":"no","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/changed"]},
"group#480137cec5d26eb44bb06e825c8037e9e22c2799bf15d93eabf74ffb92d1bc78":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"480137cec5d26eb44bb06e825c8037e9e22c2799bf15d93eabf74ffb92d1bc78","unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domain"]},
"group#f6976f5bccfd79108030b8928548ade48d67dc54abce8f7343206811dd5f4456":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f6976f5bccfd79108030b8928548ade48d67dc54abce8f7343206811dd5f4456","unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domains"]},
"group#4b925e9fb761044d7fcdd54b2fc5f04d2886b1c0806013b5c67f5f3aebae5c20":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b925e9fb761044d7fcdd54b2fc5f04d2886b1c0806013b5c67f5f3aebae5c20","unstructured":"yes","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/domains/items"]},
"group#580e0c9e42b29939d9c06c0975ae386e5c889a3a1826ab7e3b455fa040ebc8d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"580e0c9e42b29939d9c06c0975ae386e5c889a3a1826ab7e3b455fa040ebc8d8","unstructured":"no","targets":["method_result:remove_domain#/methods/remove_domain/returns/properties/revision"]},
"group#91f16dea901155353422e7a2a8988e590456296cd46de3c95fa2bd4c7d62ccd7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"91f16dea901155353422e7a2a8988e590456296cd46de3c95fa2bd4c7d62ccd7","unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args"]},
"group#4cc9bd880d26040b447964a53e1ef744aa2af2cd3134db1612065203bfce0d70":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4cc9bd880d26040b447964a53e1ef744aa2af2cd3134db1612065203bfce0d70","unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args/properties/domain"]},
"group#20be3e2b523ea9398f0f622c50533dde0a7156830881f0c93ffdd49fa15ce29c":{"direct_pii":"yes","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"20be3e2b523ea9398f0f622c50533dde0a7156830881f0c93ffdd49fa15ce29c","unstructured":"yes","targets":["method_input:remove_mailbox#/methods/remove_mailbox/args/properties/user"]},
"group#a5cec3169ba474b45315dbc668ee845dd38776f42235b634c353c0a5f31401f3":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a5cec3169ba474b45315dbc668ee845dd38776f42235b634c353c0a5f31401f3","unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns"]},
"group#1ad3cf4c9aa73a92cd84882a200d462f6a40ce056c1f0d32699a7a1e07acdb13":{"direct_pii":"yes","domain":"communication","evidence":[{"chunk_id":"chk_ver_2b0f192aa466b5f3c18072f8_structured-v3_10","chunk_sha256":"ec08a98f129b36f6e184ef21da71d8c3365797fe538f009c25ae7ef5afafc9ef","source_sha256":"c0ae626d6bafe318db68692152d0cbbebf29ba7226b1596a5513cc5d1754504d","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_catalog_schema.json","version_id":"ver_2b0f192aa466b5f3c18072f8"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1ad3cf4c9aa73a92cd84882a200d462f6a40ce056c1f0d32699a7a1e07acdb13","unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/address"]},
"group#56b0f41b4c93565e328a60b1f9c09c700943c79beeef66657cda6bff802b8572":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"56b0f41b4c93565e328a60b1f9c09c700943c79beeef66657cda6bff802b8572","unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/changed"]},
"group#ec8bc8ab18b8f54b8b9f2af2e91b7342c0b09223c4ed81e207bc40ddbc15f121":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec8bc8ab18b8f54b8b9f2af2e91b7342c0b09223c4ed81e207bc40ddbc15f121","unstructured":"yes","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/maildir"]},
"group#9b9e7e9966d1fe0994867557a1dfaafaef337c59d76566f67e8e83c8c2d4b54e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"9b9e7e9966d1fe0994867557a1dfaafaef337c59d76566f67e8e83c8c2d4b54e","unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/maildir_preserved"]},
"group#6c38769b83d3f800448144268d6c2f022d618a717ec6e35a5f941cba79c59ed9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"6c38769b83d3f800448144268d6c2f022d618a717ec6e35a5f941cba79c59ed9","unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/quota_bytes"]},
"group#97957587f4e92f1c9b118e9095a3f7fb1e9ba8a89983efbfabfa949df17f0ed0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97957587f4e92f1c9b118e9095a3f7fb1e9ba8a89983efbfabfa949df17f0ed0","unstructured":"no","targets":["method_result:remove_mailbox#/methods/remove_mailbox/returns/properties/revision"]},
"group#475740212adf5d2cebd617e23a4d3f8cf7e9aa9216d4c3f5db67e20e084ab0ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"475740212adf5d2cebd617e23a4d3f8cf7e9aa9216d4c3f5db67e20e084ab0ef","unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args"]},
"group#3f9367871c478068ff680ee337672e3be98d58327c9a4fabbf87e8c5f7e7d016":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f9367871c478068ff680ee337672e3be98d58327c9a4fabbf87e8c5f7e7d016","unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args/properties/domain"]},
"group#0ba19814c851a848cc94644fde4e9d6930fc2c7e4d4e93cc164511656a780f21":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ba19814c851a848cc94644fde4e9d6930fc2c7e4d4e93cc164511656a780f21","unstructured":"no","targets":["method_input:set_quota#/methods/set_quota/args/properties/quota_mb"]},
"group#87eaf1705c7ca5523406ef37fd5cb86284ac72c657f18e83257945bb4352f759":{"direct_pii":"yes","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"87eaf1705c7ca5523406ef37fd5cb86284ac72c657f18e83257945bb4352f759","unstructured":"yes","targets":["method_input:set_quota#/methods/set_quota/args/properties/user"]},
"group#7d5d0865cda3874ffbc1db53e6c654ec82b0475a1c50e31e573f325b979b8ad5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7d5d0865cda3874ffbc1db53e6c654ec82b0475a1c50e31e573f325b979b8ad5","unstructured":"yes","targets":["method_result:set_quota#/methods/set_quota/returns"]},
"group#64b7424e26cd3b2b7e9cb10c15ed68d0bb05fb32d9623ac19ee2ebc4130403c1":{"direct_pii":"unresolved","domain":"communication","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"64b7424e26cd3b2b7e9cb10c15ed68d0bb05fb32d9623ac19ee2ebc4130403c1","unstructured":"yes","targets":["method_result:set_quota#/methods/set_quota/returns/properties/address"]},
"group#6cb5acc16de8e38c7e38a6073f1ddff05fdf7c24b187a92dcbdc9d89085d9a29":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_2058","chunk_sha256":"b40f645f223321284d38f69d49d9d183436817682ea00f1ea67b9eeccb42713d","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"6cb5acc16de8e38c7e38a6073f1ddff05fdf7c24b187a92dcbdc9d89085d9a29","unstructured":"no","targets":["method_result:set_quota#/methods/set_quota/returns/properties/quota_bytes"]},
"group#5c69bb975c49532e0e8fdd7bb47911f70acec3bd06bc245afffa7f265f212bdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5c69bb975c49532e0e8fdd7bb47911f70acec3bd06bc245afffa7f265f212bdd","unstructured":"no","targets":["method_result:set_quota#/methods/set_quota/returns/properties/revision"]}
}"####,
    }
}
// End source-owned Jev field context.

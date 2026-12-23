//! OCI application-container lifecycle backed by the native Incus REST API.
//!
//! Incus imports OCI registry images, initializes its `oci.*` configuration
//! from the image configuration, and owns instance lifecycle. This plugin does
//! not interpret runc bundles or invoke Docker-compatible tooling.

use anyhow::{Context, Result};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, DiffMetadata, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;
use std::collections::BTreeMap;

use super::incus::{IncusApi, instance_path, validate_segment};

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("x-oscal-subid" = "sch.container.oci.schema@v2"))]
pub struct OciState {
    pub provider: String,
    pub instance_type: String,
}

impl Default for OciState {
    fn default() -> Self {
        Self {
            provider: "incus".into(),
            instance_type: "application_container".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PullImageInput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8000ff09f4a80b4c455ee87e88ceb5da67f1c15fa5ccdab995419dd97248b72c","unstructured":"yes"} */ /// HTTPS OCI registry endpoint, for example `https://docker.io`.
    pub registry: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"eb8007ec68ed8889a9c831baa4b8f96a39536446cf7d32ed2d3c49a976e06213","unstructured":"yes"} */ /// OCI repository reference accepted by the registry, for example `library/alpine:3.22`.
    pub image: String,
    #[serde(default)]
    pub auto_update: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateContainerInput {
    pub name: String,
    pub registry: String,
    pub image: String,
    #[serde(default)]
    pub privileged: bool,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

pub type RunContainerInput = CreateContainerInput;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartContainerInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KillSignal {
    Sigkill,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KillContainerInput {
    pub name: String,
    #[serde(default)]
    pub signal: Option<KillSignal>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteContainerInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetContainerStateInput {
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImagePullOutput {
    pub registry: String,
    pub image: String,
    pub fingerprint: String,
    pub cached: bool,
    pub auto_update: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContainerStateOutput {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"118e0f0f37565b4287777fe44c6d3d3fd0befcdbeef2b70f8d2a416aff3d8069","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8a0062f6826facf8268f28414f6073836d2619b8143f50a5d242309fc44b960","unstructured":"yes"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3ac35c375bae37f8970a07619f4dd25e78aaf0c11d629fa61609c92802a2781","unstructured":"no"} */ pub status_code: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d935d6c2cbc1508b038876e8c45ce6062ed9413dc366d986543edb68c19225de","unstructured":"yes"} */ pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"771f173cceeb8035a1aa5be63ec0350f1269176ee7dd7b1885fb13a7597468dd","unstructured":"no"} */ pub ephemeral: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f9e3aa6a36cadac6fb3b1b5b1cd2f932e08a7c600d011d2b32306af04bae0ca","unstructured":"yes"} */ pub image_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContainerMutationOutput {
    pub operation: String,
    pub changed: bool,
    pub name: String,
    pub deleted: bool,
    pub container: Option<ContainerStateOutput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteContainerOutput {
    pub name: String,
    pub deleted: bool,
}

fn validate_image_source(registry: &str, image: &str) -> Result<()> {
    let url = reqwest::Url::parse(registry).context("OCI registry must be a valid HTTPS URL")?;
    anyhow::ensure!(url.scheme() == "https", "OCI registry must use HTTPS");
    anyhow::ensure!(
        url.host_str().is_some(),
        "OCI registry URL must include a host"
    );
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "OCI registry URL must not contain credentials"
    );
    anyhow::ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "OCI registry URL must not contain a query or fragment"
    );
    anyhow::ensure!(
        !image.is_empty()
            && image.len() <= 512
            && !image.chars().any(|c| c.is_whitespace() || c.is_control()),
        "OCI image reference must be nonempty and contain no whitespace or control characters"
    );
    Ok(())
}

fn validate_environment(env: &BTreeMap<String, String>) -> Result<()> {
    for (key, value) in env {
        let mut bytes = key.bytes();
        anyhow::ensure!(
            bytes
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == b'_')
                && bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_'),
            "invalid environment variable name '{key}'"
        );
        anyhow::ensure!(!value.contains('\0'), "environment value contains NUL");
    }
    Ok(())
}

fn reject_retired_loopback(args: &serde_json::Value) -> Result<()> {
    if args.get("loopback_required").is_some() {
        anyhow::bail!(
            "loopback_required is unsupported: Incus owns OCI network-namespace initialization and no separate loopback mutation backend is registered"
        );
    }
    Ok(())
}

fn image_source(registry: &str, image: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "image", "mode": "pull", "protocol": "oci",
        "server": registry, "alias": image
    })
}

fn instance_body(input: &CreateContainerInput) -> Result<serde_json::Value> {
    validate_segment(&input.name, "OCI instance name")?;
    validate_image_source(&input.registry, &input.image)?;
    validate_environment(&input.env)?;
    let mut config = serde_json::Map::new();
    config.insert(
        "security.privileged".into(),
        input.privileged.to_string().into(),
    );
    for (key, value) in &input.env {
        config.insert(format!("environment.{key}"), value.clone().into());
    }
    Ok(serde_json::json!({
        "name": input.name,
        "type": "container",
        "ephemeral": input.ephemeral,
        "source": image_source(&input.registry, &input.image),
        "config": config
    }))
}

fn parse_instance(value: &serde_json::Value) -> Result<ContainerStateOutput> {
    let config = value
        .get("config")
        .and_then(serde_json::Value::as_object)
        .context("Incus instance is missing config")?;
    let output = ContainerStateOutput {
        name: value["name"]
            .as_str()
            .context("Incus instance is missing name")?
            .into(),
        status: value["status"]
            .as_str()
            .context("Incus instance is missing status")?
            .into(),
        status_code: value["status_code"]
            .as_i64()
            .context("Incus instance is missing status_code")?,
        instance_type: value["type"]
            .as_str()
            .context("Incus instance is missing type")?
            .into(),
        ephemeral: value["ephemeral"]
            .as_bool()
            .context("Incus instance is missing ephemeral")?,
        image_fingerprint: config
            .get("volatile.base_image")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    };
    anyhow::ensure!(
        output.instance_type == "container",
        "Incus provider returned a non-container instance"
    );
    let expanded = value
        .get("expanded_config")
        .and_then(serde_json::Value::as_object);
    let is_oci = config
        .get("volatile.container.oci")
        .and_then(serde_json::Value::as_str)
        == Some("true")
        || config.get("image.type").and_then(serde_json::Value::as_str) == Some("oci")
        || expanded
            .and_then(|config| config.get("volatile.container.oci"))
            .and_then(serde_json::Value::as_str)
            == Some("true")
        || expanded
            .and_then(|config| config.get("image.type"))
            .and_then(serde_json::Value::as_str)
            == Some("oci");
    anyhow::ensure!(is_oci, "Incus instance is not an OCI application container");
    Ok(output)
}

async fn read_instance(api: &IncusApi, name: &str) -> Result<ContainerStateOutput> {
    let (value, _) = api.instance(name).await?;
    let observed = parse_instance(&value)?;
    anyhow::ensure!(
        observed.name == name,
        "Incus readback returned foreign instance '{}' for requested '{name}'",
        observed.name
    );
    Ok(observed)
}

async fn create_stopped(
    api: &IncusApi,
    input: &CreateContainerInput,
) -> Result<ContainerStateOutput> {
    let body = instance_body(input)?;
    api.call("POST", "/1.0/instances", Some(&body.to_string()), None)
        .await?;
    let observed = read_instance(api, &input.name).await.context(
        "Incus create completed but instance readback failed; creation effect is indeterminate",
    )?;
    anyhow::ensure!(
        observed.status == "Stopped",
        "Incus create completed but instance readback status was '{}' rather than 'Stopped'",
        observed.status
    );
    Ok(observed)
}

async fn set_state(
    api: &IncusApi,
    name: &str,
    action: &str,
    force: bool,
    expected: &str,
) -> Result<ContainerStateOutput> {
    let body = serde_json::json!({"action": action, "force": force, "timeout": 120});
    api.call(
        "PUT",
        &format!("{}/state", instance_path(name)?),
        Some(&body.to_string()),
        None,
    )
    .await?;
    let observed = read_instance(api, name).await.with_context(|| {
        format!("Incus {action} completed but instance readback failed; lifecycle state is indeterminate")
    })?;
    anyhow::ensure!(
        observed.status == expected,
        "Incus {action} completed but observed status was '{}' rather than '{expected}'",
        observed.status
    );
    Ok(observed)
}

async fn force_stop(
    api: &IncusApi,
    before: ContainerStateOutput,
) -> Result<(bool, Option<ContainerStateOutput>)> {
    let body = serde_json::json!({"action":"stop","force":true,"timeout":120});
    api.call(
        "PUT",
        &format!("{}/state", instance_path(&before.name)?),
        Some(&body.to_string()),
        None,
    )
    .await?;
    match api.instance_optional(&before.name).await? {
        Some((value, _)) => {
            let observed = parse_instance(&value)?;
            anyhow::ensure!(
                observed.name == before.name,
                "Incus forced-stop readback returned foreign instance '{}' for requested '{}'",
                observed.name,
                before.name
            );
            anyhow::ensure!(
                observed.status == "Stopped",
                "Incus forced stop completed but observed status was '{}'",
                observed.status
            );
            Ok((false, Some(observed)))
        }
        None if before.ephemeral => Ok((true, None)),
        None => {
            anyhow::bail!("Incus forced stop completed but non-ephemeral OCI instance disappeared")
        }
    }
}

async fn pull_image(api: &IncusApi, input: PullImageInput) -> Result<serde_json::Value> {
    validate_image_source(&input.registry, &input.image)?;
    let body = serde_json::json!({
        "auto_update": input.auto_update,
        "source": image_source(&input.registry, &input.image)
    });
    api.call("POST", "/1.0/images", Some(&body.to_string()), None)
        .await?;
    let images = api
        .call("GET", "/1.0/images?recursion=1", None, None)
        .await
        .context(
            "Incus image import completed but image readback failed; cache state is indeterminate",
        )?;
    let image = images
        .as_array()
        .context("Incus image list metadata must be an array")?
        .iter()
        .find(|candidate| {
            let source = &candidate["update_source"];
            source["server"] == input.registry
                && source["protocol"] == "oci"
                && source["alias"] == input.image
        })
        .context("Incus image import completed but matching cached OCI image was not observed")?;
    Ok(serde_json::to_value(ImagePullOutput {
        registry: input.registry,
        image: input.image,
        fingerprint: image["fingerprint"]
            .as_str()
            .context("Incus image readback is missing fingerprint")?
            .into(),
        cached: image["cached"]
            .as_bool()
            .context("Incus image readback is missing cached")?,
        auto_update: image["auto_update"]
            .as_bool()
            .context("Incus image readback is missing auto_update")?,
    })?)
}

pub async fn dispatch_oci_method(
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    dispatch_oci_with_api(&IncusApi::local(), method, args).await
}

async fn dispatch_oci_with_api(
    api: &IncusApi,
    method: &str,
    args: &serde_json::Value,
) -> Result<serde_json::Value> {
    reject_retired_loopback(args)?;
    match method {
        "pull_image" => {
            let input = serde_json::from_value::<PullImageInput>(args.clone())
                .context("invalid pull_image arguments")?;
            pull_image(api, input).await
        }
        "create" => {
            let input = serde_json::from_value::<CreateContainerInput>(args.clone())
                .context("invalid create arguments")?;
            let container = create_stopped(api, &input).await?;
            Ok(serde_json::to_value(ContainerMutationOutput {
                operation: "created".into(),
                changed: true,
                name: input.name,
                deleted: false,
                container: Some(container),
            })?)
        }
        "run_container" => {
            let input = serde_json::from_value::<RunContainerInput>(args.clone())
                .context("invalid run_container arguments")?;
            create_stopped(api, &input).await?;
            let container = set_state(api, &input.name, "start", false, "Running")
                .await
                .context(
                    "OCI instance was created but start failed; stopped instance may remain",
                )?;
            Ok(serde_json::to_value(ContainerMutationOutput {
                operation: "created_and_started".into(),
                changed: true,
                name: input.name,
                deleted: false,
                container: Some(container),
            })?)
        }
        "start" => {
            let input = serde_json::from_value::<StartContainerInput>(args.clone())
                .context("invalid start arguments")?;
            validate_segment(&input.name, "OCI instance name")?;
            let before = read_instance(api, &input.name).await?;
            let (changed, container) = if before.status == "Running" {
                (false, before)
            } else {
                (
                    true,
                    set_state(api, &input.name, "start", false, "Running").await?,
                )
            };
            Ok(serde_json::to_value(ContainerMutationOutput {
                operation: "started".into(),
                changed,
                name: input.name,
                deleted: false,
                container: Some(container),
            })?)
        }
        "kill" => {
            let input = serde_json::from_value::<KillContainerInput>(args.clone())
                .context("invalid kill arguments; only signal 'sigkill' is supported")?;
            validate_segment(&input.name, "OCI instance name")?;
            let before = read_instance(api, &input.name).await?;
            let (changed, deleted, container) = if before.status == "Stopped" {
                (false, false, Some(before))
            } else {
                let (deleted, container) = force_stop(api, before).await?;
                (true, deleted, container)
            };
            Ok(serde_json::to_value(ContainerMutationOutput {
                operation: "force_stopped".into(),
                changed,
                name: input.name,
                deleted,
                container,
            })?)
        }
        "delete" => {
            let input = serde_json::from_value::<DeleteContainerInput>(args.clone())
                .context("invalid delete arguments")?;
            validate_segment(&input.name, "OCI instance name")?;
            read_instance(api, &input.name).await?;
            api.delete(&input.name)
                .await
                .context("Incus delete failed; forced-stop or deletion effect may be partial")?;
            Ok(serde_json::to_value(DeleteContainerOutput {
                name: input.name,
                deleted: true,
            })?)
        }
        "state" => {
            let input = serde_json::from_value::<GetContainerStateInput>(args.clone())
                .context("invalid state arguments")?;
            validate_segment(&input.name, "OCI instance name")?;
            Ok(serde_json::to_value(
                read_instance(api, &input.name).await?,
            )?)
        }
        other => anyhow::bail!("unknown OCI method '{other}'"),
    }
}

pub(crate) fn oci_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(OciState)).expect("schema serializes");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "oci",
        "2.0.0",
        "Incus-managed OCI image import and application-container lifecycle",
        &root,
    );
    schema.category = "container".into();
    macro_rules! method {
        ($name:literal, $input:ty, $output:ty, $effect:expr_2021, $idempotent:expr_2021, $cap:literal, $subid:literal) => {
            schema.methods.insert(
                $name.into(),
                super::plugin_scaffold_helpers::method_decl_from_schemars_with_output::<
                    $input,
                    $output,
                >($name, $effect, $idempotent, $cap, $subid),
            );
            schema.capabilities.insert(
                $cap.into(),
                op_state_store::CapabilityDecl {
                    id: $cap.into(),
                    description: concat!("Grants: ", $name, ".").into(),
                },
            );
        };
    }
    method!(
        "pull_image",
        PullImageInput,
        ImagePullOutput,
        SideEffect::Mutation,
        false,
        "cap.container.oci.image.pull@v1",
        "mut.container.oci.image.pull@v2"
    );
    method!(
        "run_container",
        RunContainerInput,
        ContainerMutationOutput,
        SideEffect::Mutation,
        false,
        "cap.container.oci.run@v1",
        "mut.container.oci.run@v2"
    );
    method!(
        "create",
        CreateContainerInput,
        ContainerMutationOutput,
        SideEffect::Mutation,
        false,
        "cap.container.oci.create@v1",
        "mut.container.oci.create@v2"
    );
    method!(
        "start",
        StartContainerInput,
        ContainerMutationOutput,
        SideEffect::Mutation,
        false,
        "cap.container.oci.start@v1",
        "mut.container.oci.start@v2"
    );
    method!(
        "kill",
        KillContainerInput,
        ContainerMutationOutput,
        SideEffect::Mutation,
        false,
        "cap.container.oci.kill@v1",
        "mut.container.oci.kill@v2"
    );
    method!(
        "delete",
        DeleteContainerInput,
        DeleteContainerOutput,
        SideEffect::Mutation,
        false,
        "cap.container.oci.delete@v1",
        "mut.container.oci.delete@v2"
    );
    method!(
        "state",
        GetContainerStateInput,
        ContainerStateOutput,
        SideEffect::Read,
        true,
        "cap.container.oci.state.get@v1",
        "obs.container.oci.state.get@v2"
    );
    schema.example = Some(simd_json::json!({
        "provider": "incus", "instance_type": "application_container"
    }));
    schema
}

pub struct OciPlugin;
impl Default for OciPlugin {
    fn default() -> Self {
        Self
    }
}
impl OciPlugin {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatePlugin for OciPlugin {
    fn name(&self) -> &str {
        "oci"
    }
    fn version(&self) -> &str {
        "2.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(
            oci_schema()
                .subsidiary(|capability| matches!(capability, "cap.container.oci.state.get@v1")),
        )
    }
    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        Ok(StateDiff {
            plugin: self.name().into(),
            actions: vec![],
            metadata: DiffMetadata {
                timestamp: chrono::Utc::now().timestamp(),
                current_hash: String::new(),
                desired_hash: String::new(),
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
            plugin: self.name().into(),
            timestamp: chrono::Utc::now().timestamp(),
            state_snapshot: simd_json::serde::to_owned_value(OciState::default())?,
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

inventory::submit! {
    crate::default_registry::PluginReg::new("oci", |_ctx| std::sync::Arc::new(OciPlugin::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    struct Step {
        method: &'static str,
        path: &'static str,
        body: Option<serde_json::Value>,
        response: serde_json::Value,
        etag: Option<&'static str>,
    }

    fn sync(metadata: serde_json::Value) -> serde_json::Value {
        serde_json::json!({"type":"sync","status":"Success","status_code":200,"error":"","metadata":metadata})
    }
    fn asynchronous() -> serde_json::Value {
        serde_json::json!({"type":"async","status":"Operation created","status_code":100,"error":"","operation":"/1.0/operations/12345678-1234-1234-1234-123456789abc"})
    }
    fn mutation(method: &'static str, path: &'static str, body: serde_json::Value) -> Vec<Step> {
        vec![
            Step {
                method,
                path,
                body: Some(body),
                response: asynchronous(),
                etag: None,
            },
            Step {
                method: "GET",
                path: "/1.0/operations/12345678-1234-1234-1234-123456789abc/wait?timeout=120",
                body: None,
                response: sync(
                    serde_json::json!({"status":"Success","status_code":200,"err":"","metadata":{}}),
                ),
                etag: None,
            },
        ]
    }
    fn instance(status: &str) -> serde_json::Value {
        serde_json::json!({"name":"demo","status":status,"status_code":if status == "Running" {103} else {102},"type":"container","ephemeral":false,"config":{"volatile.base_image":"abc123","volatile.container.oci":"true","image.type":"oci"},"expanded_config":{"volatile.container.oci":"true"}})
    }
    fn read(status: &'static str) -> Step {
        Step {
            method: "GET",
            path: "/1.0/instances/demo",
            body: None,
            response: sync(instance(status)),
            etag: Some("\"rev1\""),
        }
    }

    async fn fixture(
        method: &str,
        args: serde_json::Value,
        steps: Vec<Step>,
    ) -> Result<serde_json::Value> {
        let dir = tempfile::tempdir()?;
        let socket = dir.path().join("incus.sock");
        let listener = UnixListener::bind(&socket)?;
        let server = tokio::spawn(async move {
            let mut steps = VecDeque::from(steps);
            while let Some(step) = steps.pop_front() {
                let (mut stream, _) = listener.accept().await?;
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    header.push(stream.read_u8().await?);
                }
                let header = String::from_utf8(header)?;
                let mut lines = header.split("\r\n");
                anyhow::ensure!(
                    lines.next()
                        == Some(format!("{} {} HTTP/1.1", step.method, step.path).as_str()),
                    "unexpected request: {header}"
                );
                let headers: BTreeMap<_, _> = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string()))
                    .collect();
                let length = headers
                    .get("content-length")
                    .map(|v| v.parse::<usize>())
                    .transpose()?
                    .unwrap_or(0);
                let mut body = vec![0; length];
                stream.read_exact(&mut body).await?;
                let body = if body.is_empty() {
                    None
                } else {
                    Some(serde_json::from_slice(&body)?)
                };
                anyhow::ensure!(body == step.body, "unexpected body: {body:?}");
                let status = step
                    .response
                    .get("fixture_http_status")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(200);
                let payload = if status == 404 {
                    serde_json::json!({"error":"not found"})
                } else {
                    step.response
                };
                let encoded = payload.to_string();
                let etag = step
                    .etag
                    .map(|v| format!("ETag: {v}\r\n"))
                    .unwrap_or_default();
                stream.write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Type: application/json\r\n{etag}Content-Length: {}\r\nConnection: close\r\n\r\n{encoded}", encoded.len()).as_bytes()).await?;
            }
            anyhow::Ok(())
        });
        let api = IncusApi::on_socket(socket, Duration::from_secs(2));
        let result = dispatch_oci_with_api(&api, method, &args).await;
        server.await??;
        result
    }

    fn create_args() -> serde_json::Value {
        serde_json::json!({"name":"demo","registry":"https://docker.io","image":"library/alpine:3.22","env":{"PORT":"8080"}})
    }
    fn create_body() -> serde_json::Value {
        serde_json::json!({"name":"demo","type":"container","ephemeral":false,"source":{"type":"image","mode":"pull","protocol":"oci","server":"https://docker.io","alias":"library/alpine:3.22"},"config":{"security.privileged":"false","environment.PORT":"8080"}})
    }

    #[tokio::test]
    async fn all_seven_methods_use_real_incus_uds_contracts() {
        let pull_body = serde_json::json!({"auto_update":false,"source":{"type":"image","mode":"pull","protocol":"oci","server":"https://docker.io","alias":"library/alpine:3.22"}});
        let mut pull_steps = mutation("POST", "/1.0/images", pull_body);
        pull_steps.push(Step { method:"GET", path:"/1.0/images?recursion=1", body:None, response:sync(serde_json::json!([{"fingerprint":"abc123","cached":true,"auto_update":false,"update_source":{"server":"https://docker.io","protocol":"oci","alias":"library/alpine:3.22"}}])), etag:None });
        let pulled = fixture(
            "pull_image",
            serde_json::json!({"registry":"https://docker.io","image":"library/alpine:3.22"}),
            pull_steps,
        )
        .await
        .unwrap();
        assert_eq!(pulled["fingerprint"], "abc123");

        let mut create_steps = mutation("POST", "/1.0/instances", create_body());
        create_steps.push(read("Stopped"));
        assert_eq!(
            fixture("create", create_args(), create_steps)
                .await
                .unwrap()["container"]["status"],
            "Stopped"
        );

        let mut run_steps = mutation("POST", "/1.0/instances", create_body());
        run_steps.push(read("Stopped"));
        run_steps.extend(mutation(
            "PUT",
            "/1.0/instances/demo/state",
            serde_json::json!({"action":"start","force":false,"timeout":120}),
        ));
        run_steps.push(read("Running"));
        assert_eq!(
            fixture("run_container", create_args(), run_steps)
                .await
                .unwrap()["container"]["status"],
            "Running"
        );

        let mut start_steps = vec![read("Stopped")];
        start_steps.extend(mutation(
            "PUT",
            "/1.0/instances/demo/state",
            serde_json::json!({"action":"start","force":false,"timeout":120}),
        ));
        start_steps.push(read("Running"));
        assert_eq!(
            fixture("start", serde_json::json!({"name":"demo"}), start_steps)
                .await
                .unwrap()["changed"],
            true
        );

        let mut kill_steps = vec![read("Running")];
        kill_steps.extend(mutation(
            "PUT",
            "/1.0/instances/demo/state",
            serde_json::json!({"action":"stop","force":true,"timeout":120}),
        ));
        kill_steps.push(read("Stopped"));
        assert_eq!(
            fixture(
                "kill",
                serde_json::json!({"name":"demo","signal":"sigkill"}),
                kill_steps
            )
            .await
            .unwrap()["container"]["status"],
            "Stopped"
        );

        let mut delete_steps = vec![read("Stopped"), read("Stopped")];
        delete_steps.extend(
            mutation("DELETE", "/1.0/instances/demo", serde_json::Value::Null)
                .into_iter()
                .map(|mut step| {
                    if step.method == "DELETE" {
                        step.body = None;
                    }
                    step
                })
                .collect::<Vec<_>>(),
        );
        assert_eq!(
            fixture("delete", serde_json::json!({"name":"demo"}), delete_steps)
                .await
                .unwrap()["deleted"],
            true
        );

        assert_eq!(
            fixture(
                "state",
                serde_json::json!({"name":"demo"}),
                vec![read("Running")]
            )
            .await
            .unwrap()["status"],
            "Running"
        );
    }

    #[tokio::test]
    async fn rejects_unsupported_and_invalid_inputs_before_socket_access() {
        for (method, args, expected) in [
            (
                "create",
                serde_json::json!({"name":"demo","registry":"http://docker.io","image":"x"}),
                "HTTPS",
            ),
            (
                "create",
                serde_json::json!({"name":"demo","registry":"https://docker.io","image":"x","loopback_required":true}),
                "loopback_required is unsupported",
            ),
            (
                "kill",
                serde_json::json!({"name":"demo","signal":"sigterm"}),
                "only signal 'sigkill'",
            ),
        ] {
            let error = dispatch_oci_with_api(
                &IncusApi::on_socket("/nonexistent".into(), Duration::from_millis(1)),
                method,
                &args,
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains(expected), "{error:#}");
        }
    }

    #[tokio::test]
    async fn run_reports_created_instance_when_start_operation_fails() {
        let mut steps = mutation("POST", "/1.0/instances", create_body());
        steps.push(read("Stopped"));
        steps.push(Step {
            method: "PUT",
            path: "/1.0/instances/demo/state",
            body: Some(serde_json::json!({"action":"start","force":false,"timeout":120})),
            response: asynchronous(),
            etag: None,
        });
        steps.push(Step {
            method: "GET",
            path: "/1.0/operations/12345678-1234-1234-1234-123456789abc/wait?timeout=120",
            body: None,
            response: sync(serde_json::json!({
                "status":"Failure", "status_code":400, "err":"start rejected", "metadata":{}
            })),
            etag: None,
        });
        let error = fixture("run_container", create_args(), steps)
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("instance was created but start failed")
        );
    }

    #[tokio::test]
    async fn lifecycle_rejects_non_oci_before_mutation() {
        let non_oci = serde_json::json!({
            "name":"demo", "status":"Running", "status_code":103,
            "type":"container", "ephemeral":false,
            "config":{"volatile.base_image":"system-image"}
        });
        let error = fixture(
            "kill",
            serde_json::json!({"name":"demo","signal":"sigkill"}),
            vec![Step {
                method: "GET",
                path: "/1.0/instances/demo",
                body: None,
                response: sync(non_oci),
                etag: Some("\"rev1\""),
            }],
        )
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not an OCI application container")
        );
    }

    #[tokio::test]
    async fn force_stop_reports_ephemeral_instance_deletion() {
        let ephemeral = serde_json::json!({
            "name":"demo", "status":"Running", "status_code":103,
            "type":"container", "ephemeral":true,
            "config":{"volatile.base_image":"abc123","volatile.container.oci":"true"},
            "expanded_config":{"image.type":"oci"}
        });
        let mut steps = vec![Step {
            method: "GET",
            path: "/1.0/instances/demo",
            body: None,
            response: sync(ephemeral),
            etag: Some("\"rev1\""),
        }];
        steps.extend(mutation(
            "PUT",
            "/1.0/instances/demo/state",
            serde_json::json!({"action":"stop","force":true,"timeout":120}),
        ));
        steps.push(Step {
            method: "GET",
            path: "/1.0/instances/demo",
            body: None,
            response: serde_json::json!({"fixture_http_status":404}),
            etag: None,
        });
        let output = fixture(
            "kill",
            serde_json::json!({"name":"demo","signal":"sigkill"}),
            steps,
        )
        .await
        .unwrap();
        assert_eq!(output["deleted"], true);
        assert!(output["container"].is_null());
    }

    #[test]
    fn schema_declares_exact_seven_typed_methods_without_bundle_or_loopback() {
        let schema = oci_schema();
        assert_eq!(schema.methods.len(), 7);
        let encoded = serde_json::to_string(&schema).unwrap();
        assert!(!encoded.contains("bundle_path"));
        assert!(!encoded.contains("loopback_required"));
        assert!(!encoded.contains("AckOutput"));
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "oci",
        contract_sha256: "f0ea06c26ff0ff08794a925c30fff48cd79ff57e4ca739f4abd5ee367006fbab",
        annotations_json: r####"{
"group#8000ff09f4a80b4c455ee87e88ceb5da67f1c15fa5ccdab995419dd97248b72c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"8000ff09f4a80b4c455ee87e88ceb5da67f1c15fa5ccdab995419dd97248b72c","unstructured":"yes","targets":["method_input:pull_image#/methods/pull_image/args/properties/registry"]},
"group#eb8007ec68ed8889a9c831baa4b8f96a39536446cf7d32ed2d3c49a976e06213":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"eb8007ec68ed8889a9c831baa4b8f96a39536446cf7d32ed2d3c49a976e06213","unstructured":"yes","targets":["method_input:pull_image#/methods/pull_image/args/properties/image"]},
"group#118e0f0f37565b4287777fe44c6d3d3fd0befcdbeef2b70f8d2a416aff3d8069":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"118e0f0f37565b4287777fe44c6d3d3fd0befcdbeef2b70f8d2a416aff3d8069","unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/name","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/name","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/name","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/name"]},
"group#e8a0062f6826facf8268f28414f6073836d2619b8143f50a5d242309fc44b960":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e8a0062f6826facf8268f28414f6073836d2619b8143f50a5d242309fc44b960","unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/status","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/status","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/status","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/status"]},
"group#e3ac35c375bae37f8970a07619f4dd25e78aaf0c11d629fa61609c92802a2781":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3ac35c375bae37f8970a07619f4dd25e78aaf0c11d629fa61609c92802a2781","unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/status_code","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/status_code","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/status_code","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/status_code"]},
"group#d935d6c2cbc1508b038876e8c45ce6062ed9413dc366d986543edb68c19225de":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d935d6c2cbc1508b038876e8c45ce6062ed9413dc366d986543edb68c19225de","unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/instance_type"]},
"group#771f173cceeb8035a1aa5be63ec0350f1269176ee7dd7b1885fb13a7597468dd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"771f173cceeb8035a1aa5be63ec0350f1269176ee7dd7b1885fb13a7597468dd","unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/ephemeral"]},
"group#5f9e3aa6a36cadac6fb3b1b5b1cd2f932e08a7c600d011d2b32306af04bae0ca":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f9e3aa6a36cadac6fb3b1b5b1cd2f932e08a7c600d011d2b32306af04bae0ca","unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/image_fingerprint"]},
"group#a36e36be2663d06127912e81abcc402fe54d279b8e892679248ad0700b405c2d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a36e36be2663d06127912e81abcc402fe54d279b8e892679248ad0700b405c2d","unstructured":"yes","targets":["state#/fields/instance_type"]},
"group#5a03cd388dafc6e8edc51b8b80d08fb634537fef63b862778122f63b8023784e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a03cd388dafc6e8edc51b8b80d08fb634537fef63b862778122f63b8023784e","unstructured":"yes","targets":["state#/fields/provider"]},
"group#09967d79e684ed58d82991a7f8f62798f0587d706838b931abdbb4ca97f6577c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"09967d79e684ed58d82991a7f8f62798f0587d706838b931abdbb4ca97f6577c","unstructured":"unresolved","targets":["method_input:create#/methods/create/args"]},
"group#9268075d1e74f285333a62f2c35d4f248e5c75aa90777c7e8603d6f17aae7cd9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9268075d1e74f285333a62f2c35d4f248e5c75aa90777c7e8603d6f17aae7cd9","unstructured":"no","targets":["method_input:create#/methods/create/args/additionalProperties"]},
"group#e6e7e2677400cfd0ee82a738ddeae97e1eaa934dbe1b1d9353e73ea68e6367ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6e7e2677400cfd0ee82a738ddeae97e1eaa934dbe1b1d9353e73ea68e6367ec","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/env"]},
"group#4f707075d0dd10e356ad9caea33442fa7f40e958a4243da0de62d7e7f2d81318":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4f707075d0dd10e356ad9caea33442fa7f40e958a4243da0de62d7e7f2d81318","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/env/additionalProperties"]},
"group#5095ec9b07a8c239000419e1049247c861246beadafcd7507081de4a6833f060":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_6503692f3df5e35bc13b229a_structured-v3_108","chunk_sha256":"19ca0a08a99e4056c3c2050d5986e758cefc447692c0b78e11e1b8552a99ad82","source_sha256":"1f15e846363c402a1d8bb231ad35e146cd7e7377cff4e17ed47ccedb2d56b3ba","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/yaml/NIST_SP800-172_rev3_catalog.yaml","version_id":"ver_6503692f3df5e35bc13b229a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"5095ec9b07a8c239000419e1049247c861246beadafcd7507081de4a6833f060","unstructured":"no","targets":["method_input:create#/methods/create/args/properties/ephemeral"]},
"group#34e45b79caecfd0646a1259e7ae04597fb6e2c25d2823ebf9d77b242a9d0a42d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_86","chunk_sha256":"6b922567d32465d40eef072430d4ce147fbc0e9a5771c81508ad1294b596af14","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"34e45b79caecfd0646a1259e7ae04597fb6e2c25d2823ebf9d77b242a9d0a42d","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/image"]},
"group#c4f184b88d44792ccfeb93e147a4029af07da0293af99fad5a8e264e91c6aff2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c4f184b88d44792ccfeb93e147a4029af07da0293af99fad5a8e264e91c6aff2","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/name"]},
"group#1f80c80016d2a0bdb10a0bcedada728577326e9021fd2d7700e2cea8e5603e24":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1f80c80016d2a0bdb10a0bcedada728577326e9021fd2d7700e2cea8e5603e24","unstructured":"no","targets":["method_input:create#/methods/create/args/properties/privileged"]},
"group#96ace85edc3b0c24c79229e20f972b75df2c69c9972e14ab4d14fdc96bd7df51":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_67d8d521f1c42022a51ebf05_structured-v3_4","chunk_sha256":"c8a301c90ec5c7fc720890a2a88e54b06552bcfa3eaa0675a75edde8e7ed049b","source_sha256":"f97d12f914f4be1a9de33251105a2367dc2c27e65393202a8e6039e151b97799","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/component-definitions/kubecon-storefront/component-definition.json","version_id":"ver_67d8d521f1c42022a51ebf05"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"96ace85edc3b0c24c79229e20f972b75df2c69c9972e14ab4d14fdc96bd7df51","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/registry"]},
"group#0511239efa25cc48c9502687aac0419fe2076fe52900f8a9153fe41e8832697d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0511239efa25cc48c9502687aac0419fe2076fe52900f8a9153fe41e8832697d","unstructured":"unresolved","targets":["method_result:create#/methods/create/returns"]},
"group#82531f4ccde798a99459030945e6fe1722c437ffcc2772baa2340179bdf01461":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82531f4ccde798a99459030945e6fe1722c437ffcc2772baa2340179bdf01461","unstructured":"unresolved","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput","method_result:start#/methods/start/returns/$defs/ContainerStateOutput"]},
"group#8cd49adef86c0e51ed75f6258eb8d78f72a009ed6d21bab7f7ecb4d8f3818f8c":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8cd49adef86c0e51ed75f6258eb8d78f72a009ed6d21bab7f7ecb4d8f3818f8c","unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/additionalProperties","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/additionalProperties","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/additionalProperties","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/additionalProperties"]},
"group#c5a4691becefad4cfbad6bed84d77fd0d808ace924d045857a5894e6a7d22878":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5a4691becefad4cfbad6bed84d77fd0d808ace924d045857a5894e6a7d22878","unstructured":"no","targets":["method_result:create#/methods/create/returns/additionalProperties"]},
"group#47f3eff483a51ae045cba622fddc2399e7bb5a00c720dd875a4cb0584c70b4eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"47f3eff483a51ae045cba622fddc2399e7bb5a00c720dd875a4cb0584c70b4eb","unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/changed"]},
"group#f81c55271023aaee8b07ec25b9a00cd371a2cd168906aba3856315bf462033f5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f81c55271023aaee8b07ec25b9a00cd371a2cd168906aba3856315bf462033f5","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/container"]},
"group#afa7ffefafcd2b6bd57822ea243fdcb21c8126cb229c865380b2b1e0615234c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"afa7ffefafcd2b6bd57822ea243fdcb21c8126cb229c865380b2b1e0615234c2","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/container/anyOf/0"]},
"group#485caa7b19e265e69225be876be89d21adbc8457e25f9d2ff377dc5af9e32edc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"485caa7b19e265e69225be876be89d21adbc8457e25f9d2ff377dc5af9e32edc","unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/container/anyOf/1"]},
"group#1817d4ccc383abd3859aa973e7f8b982a8c03a4ec59edeb13e14cc84ebdb0018":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1817d4ccc383abd3859aa973e7f8b982a8c03a4ec59edeb13e14cc84ebdb0018","unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/deleted"]},
"group#9c2cf5a0bf8bdfbcf6de89f2344bf534a4938e8d6fe3146356eec14d60d834ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9c2cf5a0bf8bdfbcf6de89f2344bf534a4938e8d6fe3146356eec14d60d834ea","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/name"]},
"group#e81db27c9bb570958daec778c03f7c6cd2eefa01cf872dbbce8134361f4b2ae8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e81db27c9bb570958daec778c03f7c6cd2eefa01cf872dbbce8134361f4b2ae8","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/operation"]},
"group#0911a3ee937e710ed05f58e4fac6378c56fc9c0084fb0730a76a40ae575ead12":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0911a3ee937e710ed05f58e4fac6378c56fc9c0084fb0730a76a40ae575ead12","unstructured":"unresolved","targets":["method_input:delete#/methods/delete/args"]},
"group#502e7a405b2eb6cd5bafec9b7a7c202c5a0f788f2e25f5d5a78232401124af7d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"502e7a405b2eb6cd5bafec9b7a7c202c5a0f788f2e25f5d5a78232401124af7d","unstructured":"no","targets":["method_input:delete#/methods/delete/args/additionalProperties"]},
"group#a6207208d389d4a8a2f92060feca2eeac196f68c225119f295735d234b31881c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6207208d389d4a8a2f92060feca2eeac196f68c225119f295735d234b31881c","unstructured":"yes","targets":["method_input:delete#/methods/delete/args/properties/name"]},
"group#37d87872a89496d3c77990048e3694d8bc8ca696a7c04283c55ca652abbf80a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"37d87872a89496d3c77990048e3694d8bc8ca696a7c04283c55ca652abbf80a4","unstructured":"unresolved","targets":["method_result:delete#/methods/delete/returns"]},
"group#dab67460555afc2a4acff1f9f3a522dcddc73ae10e44a96d8d1f3b39556e60c9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dab67460555afc2a4acff1f9f3a522dcddc73ae10e44a96d8d1f3b39556e60c9","unstructured":"no","targets":["method_result:delete#/methods/delete/returns/additionalProperties"]},
"group#adbcee6f3f9c47cb870155b63687d2fa19a9ad9e37f6d3facac5418bcb1df5c7":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3501","chunk_sha256":"7aa003fcac804fcf4891db66bc87a9f43aa9d0b4466bf997ac7ade332d711ae0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"adbcee6f3f9c47cb870155b63687d2fa19a9ad9e37f6d3facac5418bcb1df5c7","unstructured":"no","targets":["method_result:delete#/methods/delete/returns/properties/deleted"]},
"group#946594390337a93b46b07b133d5bba288843ac4568e03f041e3e0a8fead254ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"946594390337a93b46b07b133d5bba288843ac4568e03f041e3e0a8fead254ab","unstructured":"yes","targets":["method_result:delete#/methods/delete/returns/properties/name"]},
"group#e3a388301ba55d51ae196a1cb533d46968e265073e2db01c9d913d7889d66a74":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e3a388301ba55d51ae196a1cb533d46968e265073e2db01c9d913d7889d66a74","unstructured":"unresolved","targets":["method_input:kill#/methods/kill/args"]},
"group#383229757f43fb6cc9690bac3fe9cd6a44ff7ae01cdfeaa515d00fcfb6bb5fd7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"383229757f43fb6cc9690bac3fe9cd6a44ff7ae01cdfeaa515d00fcfb6bb5fd7","unstructured":"yes","targets":["method_input:kill#/methods/kill/args/$defs/KillSignal"]},
"group#4e04cb3841d1e8833b9a6661fe5479fae57ffdf62b850a6637d5d7f592023683":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4e04cb3841d1e8833b9a6661fe5479fae57ffdf62b850a6637d5d7f592023683","unstructured":"no","targets":["method_input:kill#/methods/kill/args/additionalProperties"]},
"group#6c61663bf10c8b62a8605abfad20d1c02de6e8aee868ed30d5cfbfba34a27deb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c61663bf10c8b62a8605abfad20d1c02de6e8aee868ed30d5cfbfba34a27deb","unstructured":"yes","targets":["method_input:kill#/methods/kill/args/properties/name"]},
"group#28c409439a9d050b37055d88f7dccf5d68db38876346694226190f92048b9f7b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28c409439a9d050b37055d88f7dccf5d68db38876346694226190f92048b9f7b","unstructured":"no","targets":["method_input:kill#/methods/kill/args/properties/signal"]},
"group#6a2a222d26e96a02535d10e3f347ce74899fe28b29fd807027070fe5c9a05d0f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a2a222d26e96a02535d10e3f347ce74899fe28b29fd807027070fe5c9a05d0f","unstructured":"unresolved","targets":["method_input:kill#/methods/kill/args/properties/signal/anyOf/0"]},
"group#043fd0f0b079a27f3b6fa03a561267872810972ef77dbb997924e1eba042ca5a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"043fd0f0b079a27f3b6fa03a561267872810972ef77dbb997924e1eba042ca5a","unstructured":"no","targets":["method_input:kill#/methods/kill/args/properties/signal/anyOf/1"]},
"group#fa9943cb24004abdcc77fd7cb88fc3b593c5ceb1aa5998a34d686f023beeb98a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa9943cb24004abdcc77fd7cb88fc3b593c5ceb1aa5998a34d686f023beeb98a","unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns"]},
"group#61c18e184ffbe2b6f4ac64feb5d40893c0d15afc904375e19e5ce47c16d9d791":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"61c18e184ffbe2b6f4ac64feb5d40893c0d15afc904375e19e5ce47c16d9d791","unstructured":"no","targets":["method_result:kill#/methods/kill/returns/additionalProperties"]},
"group#90b6e82c2382d511a30693b86ffbeed23c4b2c1373e9eb974fe24e368e43298b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"90b6e82c2382d511a30693b86ffbeed23c4b2c1373e9eb974fe24e368e43298b","unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/changed"]},
"group#cd3aaa9e0633297c391e21b74af9d7446756501f867e68c961d14253b2b40cfc":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cd3aaa9e0633297c391e21b74af9d7446756501f867e68c961d14253b2b40cfc","unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns/properties/container"]},
"group#d30b46606188e0a1bf14b5fc6b819c898c14add7af066e7445835111890806cf":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d30b46606188e0a1bf14b5fc6b819c898c14add7af066e7445835111890806cf","unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns/properties/container/anyOf/0"]},
"group#81156bea3ab896d9b5aee65c83c058b8231833dd1476980b7046848510bfc942":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81156bea3ab896d9b5aee65c83c058b8231833dd1476980b7046848510bfc942","unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/container/anyOf/1"]},
"group#3c05707a5fc0ce00705f2741a5c7810eeb81391454f744c6065665128a7d9c5c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1553","chunk_sha256":"b3738b9a7fa1e86044f4c20187efeb9f05bac47392486a8b7e39949e6b85eece","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"3c05707a5fc0ce00705f2741a5c7810eeb81391454f744c6065665128a7d9c5c","unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/deleted"]},
"group#0309d6709f0062cce371e7fa14c33a2ee7b35fbb9848dbdedf70fe51cf3deda6":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0309d6709f0062cce371e7fa14c33a2ee7b35fbb9848dbdedf70fe51cf3deda6","unstructured":"yes","targets":["method_result:kill#/methods/kill/returns/properties/name"]},
"group#a895c3712e7dbd60c8af6b7ade7f9ff8f5d4f3869f9cb2cc98e034388f8ae4e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"a895c3712e7dbd60c8af6b7ade7f9ff8f5d4f3869f9cb2cc98e034388f8ae4e1","unstructured":"yes","targets":["method_result:kill#/methods/kill/returns/properties/operation"]},
"group#df6433a30654d639d91480357b14105d8bed63f1982e429d81914bd1a7662e0c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df6433a30654d639d91480357b14105d8bed63f1982e429d81914bd1a7662e0c","unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args"]},
"group#6175db8f2e7058affcdd4117546d056281addb9b14d48299b571c88607ed8543":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6175db8f2e7058affcdd4117546d056281addb9b14d48299b571c88607ed8543","unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args/additionalProperties"]},
"group#c4058998281bb4055bc1e2d228d1405f70ef8a586038481dee8d26f5cd303d13":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c4058998281bb4055bc1e2d228d1405f70ef8a586038481dee8d26f5cd303d13","unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args/properties/auto_update"]},
"group#b4d2617d6840c1eebdf399fe812dc7a29880a0c0a576053fcb3091db5cba36d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b4d2617d6840c1eebdf399fe812dc7a29880a0c0a576053fcb3091db5cba36d6","unstructured":"unresolved","targets":["method_result:pull_image#/methods/pull_image/returns"]},
"group#09614a61919d19ccfac5e730eb059bac26b6fa2ca8f411f749a96d020c4353ae":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"09614a61919d19ccfac5e730eb059bac26b6fa2ca8f411f749a96d020c4353ae","unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/additionalProperties"]},
"group#a5507b07f9037f36c7a6d5cad4bd9a233cf61a76783eb58f0ca537c73e4ae0f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5507b07f9037f36c7a6d5cad4bd9a233cf61a76783eb58f0ca537c73e4ae0f1","unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/properties/auto_update"]},
"group#de0dfc03d0d61a923ee44a1c539bf9fb63ece32b8777cd04ffa4b718a9a8d3b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"de0dfc03d0d61a923ee44a1c539bf9fb63ece32b8777cd04ffa4b718a9a8d3b8","unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/properties/cached"]},
"group#ca5e9ca2c685f9b30e5b9a3303d86fc4caa52aec9fe3292f33a608cc142abcd5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"ca5e9ca2c685f9b30e5b9a3303d86fc4caa52aec9fe3292f33a608cc142abcd5","unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/fingerprint"]},
"group#349128e1d61fc9725611ea386312e904d8d5d2e9d75e40eba9a1b2b5704ccc80":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"349128e1d61fc9725611ea386312e904d8d5d2e9d75e40eba9a1b2b5704ccc80","unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/image"]},
"group#61f156b75e8176c6e8b96ab2024c741af41ab41c014fb5fd456fa4678171124c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61f156b75e8176c6e8b96ab2024c741af41ab41c014fb5fd456fa4678171124c","unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/registry"]},
"group#73af4602625f620881cc14c1df5b17671989a8fe3c577dd482324eece691a152":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"73af4602625f620881cc14c1df5b17671989a8fe3c577dd482324eece691a152","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args"]},
"group#e6ead68d64920543e62cd93e71ca34f594435fe36385b8297dff843b49433c0f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6ead68d64920543e62cd93e71ca34f594435fe36385b8297dff843b49433c0f","unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/additionalProperties"]},
"group#051c9be834405e06103dadf62d5ac52d39f63dd1e842ff59faf6e7498cac91cd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"051c9be834405e06103dadf62d5ac52d39f63dd1e842ff59faf6e7498cac91cd","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/env"]},
"group#39661c2ef5543101c10d87e9f47bdfa764d28e1210b661bcd6399ea7b1a61f6b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39661c2ef5543101c10d87e9f47bdfa764d28e1210b661bcd6399ea7b1a61f6b","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/env/additionalProperties"]},
"group#48baaa0882c9e4f5f6474f9f54308135aec5ee7fad7fb2b7fd03b4fe097e1aad":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1684","chunk_sha256":"e54b4a62514cf9d281154912982a0d6ee7dbf549eeabbc01f97ef31b7f29cc0b","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"48baaa0882c9e4f5f6474f9f54308135aec5ee7fad7fb2b7fd03b4fe097e1aad","unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/properties/ephemeral"]},
"group#9007dfa2ff3e2bba09f10433093166797865a012d12d4fde4b3b95a2739ee064":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9007dfa2ff3e2bba09f10433093166797865a012d12d4fde4b3b95a2739ee064","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/image"]},
"group#3a63c0ffc91a574e667bc0579302487a47d159518c368e946af5055ccbf6086f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a63c0ffc91a574e667bc0579302487a47d159518c368e946af5055ccbf6086f","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/name"]},
"group#e01823f67353d79e171a3fcb3e20e1ea4b32259b34b3af65df8989fdbfd3a460":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e01823f67353d79e171a3fcb3e20e1ea4b32259b34b3af65df8989fdbfd3a460","unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/properties/privileged"]},
"group#a840db0d0009b22007d0189992d18f8eb866984aa36b9912eef00b16b93b7fdc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a840db0d0009b22007d0189992d18f8eb866984aa36b9912eef00b16b93b7fdc","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/registry"]},
"group#4dca5ed378a1d91004bf5db8a6cba652b59ca354521a7cd5aceb491f91361e2b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dca5ed378a1d91004bf5db8a6cba652b59ca354521a7cd5aceb491f91361e2b","unstructured":"unresolved","targets":["method_result:run_container#/methods/run_container/returns"]},
"group#2105a7c7120cc5d9ecdede85e0b81017043ac8d2f78e8751763c79f0a6d9fb5e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2105a7c7120cc5d9ecdede85e0b81017043ac8d2f78e8751763c79f0a6d9fb5e","unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/additionalProperties"]},
"group#d4af55d8ce11ec7caf1946e4af4dbac60103b0675c58a2258366d83a00e185f3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d4af55d8ce11ec7caf1946e4af4dbac60103b0675c58a2258366d83a00e185f3","unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/changed"]},
"group#d111431c51a09cb2193915c16d50299686692268a9d9041de0527aa3b9194027":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d111431c51a09cb2193915c16d50299686692268a9d9041de0527aa3b9194027","unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/container"]},
"group#06e41f5724b8e00c1cac11757f3e93014b6467713fcce4104d254806aa933e0d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"06e41f5724b8e00c1cac11757f3e93014b6467713fcce4104d254806aa933e0d","unstructured":"unresolved","targets":["method_result:run_container#/methods/run_container/returns/properties/container/anyOf/0"]},
"group#b4382eae4e27b968b190e240832a6cd83b653ac77750fc30df658aef51a057de":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4382eae4e27b968b190e240832a6cd83b653ac77750fc30df658aef51a057de","unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/container/anyOf/1"]},
"group#5014247879e9d347203a20e4b013241208d5643143add28164b9006acbdab02b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1553","chunk_sha256":"b3738b9a7fa1e86044f4c20187efeb9f05bac47392486a8b7e39949e6b85eece","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5014247879e9d347203a20e4b013241208d5643143add28164b9006acbdab02b","unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/deleted"]},
"group#e7d26ffed8ec13d64338f1d1bd576303d117a9b82c358721ab04268a2ba7174e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7d26ffed8ec13d64338f1d1bd576303d117a9b82c358721ab04268a2ba7174e","unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/name"]},
"group#92ecfeaf7a6d0612ff206ea7064e42d59809695aed2b3e7b4b183d0b2f1c8acb":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_7127fcfe0d0b9496b42ee8b3_structured-v3_2","chunk_sha256":"064226132a8430b7708a2b6c3dbcebcf5396c71b5a914465a0ecc1faf5bd66d5","source_sha256":"23d00efbc83013aa12c2df1a8660f879a341fcc30c91deafbf77d20f529d0f7a","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/out-vap/assessment-results.json","version_id":"ver_7127fcfe0d0b9496b42ee8b3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"92ecfeaf7a6d0612ff206ea7064e42d59809695aed2b3e7b4b183d0b2f1c8acb","unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/operation"]},
"group#088b9db1aeb2293b998b2b661f56515f5976c164e854e4a8b017fe8893cd8fe7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"088b9db1aeb2293b998b2b661f56515f5976c164e854e4a8b017fe8893cd8fe7","unstructured":"unresolved","targets":["method_input:start#/methods/start/args"]},
"group#61570e72f0c003f77181663e9340555cb21aac07957057305acef6695e126199":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61570e72f0c003f77181663e9340555cb21aac07957057305acef6695e126199","unstructured":"no","targets":["method_input:start#/methods/start/args/additionalProperties"]},
"group#ca2abf9efd081be752fb327eeb4123a9d927be8b94827cc1622560cde678cde9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_205","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ca2abf9efd081be752fb327eeb4123a9d927be8b94827cc1622560cde678cde9","unstructured":"yes","targets":["method_input:start#/methods/start/args/properties/name"]},
"group#d9c20b22b87cd22a386a602094a7cb48d6ee8cd40829b26e547f8e6377d8ea31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d9c20b22b87cd22a386a602094a7cb48d6ee8cd40829b26e547f8e6377d8ea31","unstructured":"unresolved","targets":["method_result:start#/methods/start/returns"]},
"group#03e4e021b7b6dae13c69e4d439218008d139077d8d018f4ba3e5cfcb5ebd6e0f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03e4e021b7b6dae13c69e4d439218008d139077d8d018f4ba3e5cfcb5ebd6e0f","unstructured":"no","targets":["method_result:start#/methods/start/returns/additionalProperties"]},
"group#d255dbf179cb16e5f56ab0620ec4cec7ecc8971729f22872d56caf5093bf37f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d255dbf179cb16e5f56ab0620ec4cec7ecc8971729f22872d56caf5093bf37f1","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/changed"]},
"group#82572746bc3082ba4e923cc71630231de2149f0b53923c05f2153fcc3b49bdd2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82572746bc3082ba4e923cc71630231de2149f0b53923c05f2153fcc3b49bdd2","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/container"]},
"group#b5ed2b34f656d582a2197777a862c6570bb36ebd8fbd3b180a02bbe77f95fbbd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5ed2b34f656d582a2197777a862c6570bb36ebd8fbd3b180a02bbe77f95fbbd","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/container/anyOf/0"]},
"group#365a7427cd5727971fa6b4e7749559fe427b266fffc38067bf9966be238a9df5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"365a7427cd5727971fa6b4e7749559fe427b266fffc38067bf9966be238a9df5","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/container/anyOf/1"]},
"group#a032f5a3786fec6e3355900c06bffa62ba5bdc5c5493fc1c5a21dce4bfdaa4f6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a032f5a3786fec6e3355900c06bffa62ba5bdc5c5493fc1c5a21dce4bfdaa4f6","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/deleted"]},
"group#169839632631a3f64cf9710f8166a6b7835bf4cf4e71b4e15483e58098efde85":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"169839632631a3f64cf9710f8166a6b7835bf4cf4e71b4e15483e58098efde85","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/name"]},
"group#3d89bbc6da25a28d4fb078476f7edf3c37970b0896b0287d7b3746f421e52497":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"3d89bbc6da25a28d4fb078476f7edf3c37970b0896b0287d7b3746f421e52497","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/operation"]},
"group#0b0b5226a870cd9322f56974334887bf3010e1e02d8246c786ace9afc8e59ddf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b0b5226a870cd9322f56974334887bf3010e1e02d8246c786ace9afc8e59ddf","unstructured":"unresolved","targets":["method_input:state#/methods/state/args"]},
"group#de28f5614798deb1159905627070ce474742ea4692b429fb5c5db247dfe96443":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"de28f5614798deb1159905627070ce474742ea4692b429fb5c5db247dfe96443","unstructured":"no","targets":["method_input:state#/methods/state/args/additionalProperties"]},
"group#06920d13af3eee4ff868ee8947dee66307a2cd8952bd49519f6a2ecf2a6c05c1":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_205","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"06920d13af3eee4ff868ee8947dee66307a2cd8952bd49519f6a2ecf2a6c05c1","unstructured":"yes","targets":["method_input:state#/methods/state/args/properties/name"]},
"group#04cb721e7eadaebbbd0fe40c2d4fd73001f825498b19744aa46c93245e68c2b2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"04cb721e7eadaebbbd0fe40c2d4fd73001f825498b19744aa46c93245e68c2b2","unstructured":"unresolved","targets":["method_result:state#/methods/state/returns"]},
"group#c0e13d9f91b42f6c31dbaf64a51bc07dbad33460cf6ed465dcb99a228287e302":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c0e13d9f91b42f6c31dbaf64a51bc07dbad33460cf6ed465dcb99a228287e302","unstructured":"no","targets":["method_result:state#/methods/state/returns/additionalProperties"]},
"group#b5952764da63898d0306e2abc67511b2b9be6f24269d52a4de4a0b3757407b7e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b5952764da63898d0306e2abc67511b2b9be6f24269d52a4de4a0b3757407b7e","unstructured":"no","targets":["method_result:state#/methods/state/returns/properties/ephemeral"]},
"group#89979ad8d9d18239265326c769bbdc22e610504490b1d3374bf5cbf0df134931":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"89979ad8d9d18239265326c769bbdc22e610504490b1d3374bf5cbf0df134931","unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/image_fingerprint"]},
"group#912e6dde4fa10c978685c9f421b8e6a80fbc7aab9c9c687484c6ce9641e5d4f1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"912e6dde4fa10c978685c9f421b8e6a80fbc7aab9c9c687484c6ce9641e5d4f1","unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/instance_type"]},
"group#eabba9ac44d4ca8da23d3850e2f902c9602da490760f1aca20c3c940a17d73c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eabba9ac44d4ca8da23d3850e2f902c9602da490760f1aca20c3c940a17d73c6","unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/name"]},
"group#f8645cefddd76505564c5511d227bb5e92fcdd109657590322313ce8089b7072":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8645cefddd76505564c5511d227bb5e92fcdd109657590322313ce8089b7072","unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/status"]},
"group#04020abb633c64a957f7d7795d6786a8c56f0905dec49b69a24bb13d56c2e412":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04020abb633c64a957f7d7795d6786a8c56f0905dec49b69a24bb13d56c2e412","unstructured":"no","targets":["method_result:state#/methods/state/returns/properties/status_code"]}
}"####,
    }
}
// End source-owned Jev field context.

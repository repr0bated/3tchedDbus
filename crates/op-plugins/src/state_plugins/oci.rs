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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9551eb2ccdf02e2b968eb4429b238c220214396d4aaaf6769451c6e1c0eebfec","unstructured":"yes"} */ /// HTTPS OCI registry endpoint, for example `https://docker.io`.
    pub registry: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[50,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8dd5f1ddba50591bf1143332f2f6d5292e6217ba5c6ac25b616bd339bd357584","unstructured":"yes"} */ /// OCI repository reference accepted by the registry, for example `library/alpine:3.22`.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c60e0025fcf12bcc7e79aea5858e58713b685e4e41d56be3a84dfd836373e86","unstructured":"yes"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63a7cf2a93e7fc0d7a5b1f9c2604fa897c3e2346e923a300491706780675a710","unstructured":"yes"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb40a5b5e3645770736e5c5ce578c9be2b9eb7961a47dafffa5e4984c26aaf85","unstructured":"no"} */ pub status_code: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9ef5e0f5235a36680128d14aabec77d13529dd8c0dd254f9ed33d0a06ba1cbd","unstructured":"yes"} */ pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b52148498ed273dd921cb0c4a0e53a93e11e097d719e240c2a08c5d973488359","unstructured":"no"} */ pub ephemeral: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45794f648b251f0a4f0d1d3638f7c49b380cb4d438c083daaa0fa75763b37dc7","unstructured":"yes"} */ pub image_fingerprint: Option<String>,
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
"group#9551eb2ccdf02e2b968eb4429b238c220214396d4aaaf6769451c6e1c0eebfec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9551eb2ccdf02e2b968eb4429b238c220214396d4aaaf6769451c6e1c0eebfec","unstructured":"yes","targets":["method_input:pull_image#/methods/pull_image/args/properties/registry"]},
"group#8dd5f1ddba50591bf1143332f2f6d5292e6217ba5c6ac25b616bd339bd357584":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[50,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8dd5f1ddba50591bf1143332f2f6d5292e6217ba5c6ac25b616bd339bd357584","unstructured":"yes","targets":["method_input:pull_image#/methods/pull_image/args/properties/image"]},
"group#2c60e0025fcf12bcc7e79aea5858e58713b685e4e41d56be3a84dfd836373e86":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c60e0025fcf12bcc7e79aea5858e58713b685e4e41d56be3a84dfd836373e86","unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/name","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/name","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/name","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/name"]},
"group#63a7cf2a93e7fc0d7a5b1f9c2604fa897c3e2346e923a300491706780675a710":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"63a7cf2a93e7fc0d7a5b1f9c2604fa897c3e2346e923a300491706780675a710","unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/status","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/status","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/status","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/status"]},
"group#eb40a5b5e3645770736e5c5ce578c9be2b9eb7961a47dafffa5e4984c26aaf85":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eb40a5b5e3645770736e5c5ce578c9be2b9eb7961a47dafffa5e4984c26aaf85","unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/status_code","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/status_code","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/status_code","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/status_code"]},
"group#d9ef5e0f5235a36680128d14aabec77d13529dd8c0dd254f9ed33d0a06ba1cbd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9ef5e0f5235a36680128d14aabec77d13529dd8c0dd254f9ed33d0a06ba1cbd","unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/instance_type"]},
"group#b52148498ed273dd921cb0c4a0e53a93e11e097d719e240c2a08c5d973488359":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b52148498ed273dd921cb0c4a0e53a93e11e097d719e240c2a08c5d973488359","unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/ephemeral"]},
"group#45794f648b251f0a4f0d1d3638f7c49b380cb4d438c083daaa0fa75763b37dc7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45794f648b251f0a4f0d1d3638f7c49b380cb4d438c083daaa0fa75763b37dc7","unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/image_fingerprint"]},
"group#9787a5ddc78ae51110636c8b9c22e54dc9ea511beea46a43b0667e5d01b6e50d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9787a5ddc78ae51110636c8b9c22e54dc9ea511beea46a43b0667e5d01b6e50d","unstructured":"yes","targets":["state#/fields/instance_type"]},
"group#324da9bbc819c1cec1db1e369d4c2dd70cc56b56c91e61d94c89cf4e78ffc545":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"324da9bbc819c1cec1db1e369d4c2dd70cc56b56c91e61d94c89cf4e78ffc545","unstructured":"yes","targets":["state#/fields/provider"]},
"group#44dcf44ad64a509f1d7c87fdd0a9320e54bab63aaeb51a5b7400dd3e98e53354":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[60,940],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"44dcf44ad64a509f1d7c87fdd0a9320e54bab63aaeb51a5b7400dd3e98e53354","unstructured":"unresolved","targets":["method_input:create#/methods/create/args"]},
"group#9c3db8b9d8414a107322b7c68543a5a512edfa037dc917e77724a85dcfee0366":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c3db8b9d8414a107322b7c68543a5a512edfa037dc917e77724a85dcfee0366","unstructured":"no","targets":["method_input:create#/methods/create/args/additionalProperties"]},
"group#835dac0436b877174a880a644ffd9a1223d861b773d52ddf1a754bc4502e2bff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[100,900],"pii":[430,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"835dac0436b877174a880a644ffd9a1223d861b773d52ddf1a754bc4502e2bff","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/env"]},
"group#a8c717c412df9a8de7667263f7ea627a239e64a679d5609ef3da541e7fa7d41d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[80,920],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"a8c717c412df9a8de7667263f7ea627a239e64a679d5609ef3da541e7fa7d41d","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/env/additionalProperties"]},
"group#5095ec9b07a8c239000419e1049247c861246beadafcd7507081de4a6833f060":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_6503692f3df5e35bc13b229a_structured-v3_108","chunk_sha256":"19ca0a08a99e4056c3c2050d5986e758cefc447692c0b78e11e1b8552a99ad82","source_sha256":"1f15e846363c402a1d8bb231ad35e146cd7e7377cff4e17ed47ccedb2d56b3ba","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/yaml/NIST_SP800-172_rev3_catalog.yaml","version_id":"ver_6503692f3df5e35bc13b229a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"5095ec9b07a8c239000419e1049247c861246beadafcd7507081de4a6833f060","unstructured":"no","targets":["method_input:create#/methods/create/args/properties/ephemeral"]},
"group#9776b66708cc6f125bd3a18554de5297f9fce99c7b697fd8e321559624f1fdd2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_86","chunk_sha256":"6b922567d32465d40eef072430d4ce147fbc0e9a5771c81508ad1294b596af14","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":400,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9776b66708cc6f125bd3a18554de5297f9fce99c7b697fd8e321559624f1fdd2","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/image"]},
"group#fd3cd23766482702b5da6195474dd43369e913afead39130757ec675635ad0da":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"fd3cd23766482702b5da6195474dd43369e913afead39130757ec675635ad0da","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/name"]},
"group#5c56f0e87fe08f394c1dcefa73d6310c100c2eb1385c161b26b67a8eb9c70636":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5c56f0e87fe08f394c1dcefa73d6310c100c2eb1385c161b26b67a8eb9c70636","unstructured":"no","targets":["method_input:create#/methods/create/args/properties/privileged"]},
"group#22fc4e398e32aa690dc9681710b59a01aaeeb897ed55b23ff6abf8edd8d7a709":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_67d8d521f1c42022a51ebf05_structured-v3_4","chunk_sha256":"c8a301c90ec5c7fc720890a2a88e54b06552bcfa3eaa0675a75edde8e7ed049b","source_sha256":"f97d12f914f4be1a9de33251105a2367dc2c27e65393202a8e6039e151b97799","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/component-definitions/kubecon-storefront/component-definition.json","version_id":"ver_67d8d521f1c42022a51ebf05"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":520,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"22fc4e398e32aa690dc9681710b59a01aaeeb897ed55b23ff6abf8edd8d7a709","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/registry"]},
"group#e4058945ff46d65b973b8dcf9a315f2a911acc6cf8e5d35d95448a92f57b813d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e4058945ff46d65b973b8dcf9a315f2a911acc6cf8e5d35d95448a92f57b813d","unstructured":"unresolved","targets":["method_result:create#/methods/create/returns"]},
"group#cb95ad2e4dee47e134bb5d7c275dcfae2f83182dbf597b037b0ece90a16e5f20":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb95ad2e4dee47e134bb5d7c275dcfae2f83182dbf597b037b0ece90a16e5f20","unstructured":"unresolved","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput","method_result:start#/methods/start/returns/$defs/ContainerStateOutput"]},
"group#8cd49adef86c0e51ed75f6258eb8d78f72a009ed6d21bab7f7ecb4d8f3818f8c":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"8cd49adef86c0e51ed75f6258eb8d78f72a009ed6d21bab7f7ecb4d8f3818f8c","unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/additionalProperties","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/additionalProperties","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/additionalProperties","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/additionalProperties"]},
"group#8fc157eb11920927dfb2a8511d9ab10fb6bb45d97d4d12bc543463c393e6e74b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8fc157eb11920927dfb2a8511d9ab10fb6bb45d97d4d12bc543463c393e6e74b","unstructured":"no","targets":["method_result:create#/methods/create/returns/additionalProperties"]},
"group#d94311009ec750c7ad71f74296000aaf83e4fa58efcb0a7b239181c932669e91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d94311009ec750c7ad71f74296000aaf83e4fa58efcb0a7b239181c932669e91","unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/changed"]},
"group#1d03aecaa626f4e8d942103af0b9a7bca0341ff992f31788255dc5e2d5423538":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d03aecaa626f4e8d942103af0b9a7bca0341ff992f31788255dc5e2d5423538","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/container"]},
"group#02c83c773375cb7d2908a7d4dbdf3e531db42220d86131c353c1ba51ca3eceaa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"02c83c773375cb7d2908a7d4dbdf3e531db42220d86131c353c1ba51ca3eceaa","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/container/anyOf/0"]},
"group#35cf7e70276ab9815625e6405c83ab7c4fedd47098196d26c29b778dd4c2d102":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"35cf7e70276ab9815625e6405c83ab7c4fedd47098196d26c29b778dd4c2d102","unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/container/anyOf/1"]},
"group#b654a9d0275a5b6334d497adab1c8130a44458d08e27356c823d35e3a24b2bbd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"b654a9d0275a5b6334d497adab1c8130a44458d08e27356c823d35e3a24b2bbd","unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/deleted"]},
"group#761065d38ca4acde65f414d48ce161c64f2931fb34765c776c92f4b67b1cf238":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"761065d38ca4acde65f414d48ce161c64f2931fb34765c776c92f4b67b1cf238","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/name"]},
"group#7e2b45306c4326babc5d799774803088fe13f01e0ed8f1c02db7540e224aaae8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7e2b45306c4326babc5d799774803088fe13f01e0ed8f1c02db7540e224aaae8","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/operation"]},
"group#091a1c4c0fc931eef1480279f0c95ac711e312a1e8e5ea49adf0a6a455d5be15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"091a1c4c0fc931eef1480279f0c95ac711e312a1e8e5ea49adf0a6a455d5be15","unstructured":"unresolved","targets":["method_input:delete#/methods/delete/args"]},
"group#277a209b33d79f608b58aa7d04b5b2382b12df69a806e44e377defb11c91c733":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"277a209b33d79f608b58aa7d04b5b2382b12df69a806e44e377defb11c91c733","unstructured":"no","targets":["method_input:delete#/methods/delete/args/additionalProperties"]},
"group#d9a16723011122c5543aa5cf0fbd3a49a692219b9a1ce790c64e72133e938252":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9a16723011122c5543aa5cf0fbd3a49a692219b9a1ce790c64e72133e938252","unstructured":"yes","targets":["method_input:delete#/methods/delete/args/properties/name"]},
"group#684700a0fe8fd2a5dbf3eda72b7210ca59f38bb25a98c7a613234d6f326ceb32":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"684700a0fe8fd2a5dbf3eda72b7210ca59f38bb25a98c7a613234d6f326ceb32","unstructured":"unresolved","targets":["method_result:delete#/methods/delete/returns"]},
"group#b9fa11f9b7754955e1df1ac86076c28392ad17f2a7ea98db09e40c2716b7a029":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b9fa11f9b7754955e1df1ac86076c28392ad17f2a7ea98db09e40c2716b7a029","unstructured":"no","targets":["method_result:delete#/methods/delete/returns/additionalProperties"]},
"group#adbcee6f3f9c47cb870155b63687d2fa19a9ad9e37f6d3facac5418bcb1df5c7":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3501","chunk_sha256":"7aa003fcac804fcf4891db66bc87a9f43aa9d0b4466bf997ac7ade332d711ae0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"adbcee6f3f9c47cb870155b63687d2fa19a9ad9e37f6d3facac5418bcb1df5c7","unstructured":"no","targets":["method_result:delete#/methods/delete/returns/properties/deleted"]},
"group#f96cc26b3482c4c391dc62bb7817478fc5ba827fd6933a0ed1eddb9f4b280cd8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f96cc26b3482c4c391dc62bb7817478fc5ba827fd6933a0ed1eddb9f4b280cd8","unstructured":"yes","targets":["method_result:delete#/methods/delete/returns/properties/name"]},
"group#b7c7047b7cc3c18ee31ab9caee158b2528347500e80cb0eaf6808df1cd85cb4b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b7c7047b7cc3c18ee31ab9caee158b2528347500e80cb0eaf6808df1cd85cb4b","unstructured":"unresolved","targets":["method_input:kill#/methods/kill/args"]},
"group#c7e422499dbbc4be10cadc624dd6b58cc1595d1cd2d732c9e13802b0f2c4e964":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c7e422499dbbc4be10cadc624dd6b58cc1595d1cd2d732c9e13802b0f2c4e964","unstructured":"yes","targets":["method_input:kill#/methods/kill/args/$defs/KillSignal"]},
"group#6b07c8b244ff2b7b8774a63c9af8ab2539ff590688f923634293be8af2ff7589":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b07c8b244ff2b7b8774a63c9af8ab2539ff590688f923634293be8af2ff7589","unstructured":"no","targets":["method_input:kill#/methods/kill/args/additionalProperties"]},
"group#886d48fc46b3c557843a06b34a4530a45df88588f5f12073ae8408ea464c067c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"886d48fc46b3c557843a06b34a4530a45df88588f5f12073ae8408ea464c067c","unstructured":"yes","targets":["method_input:kill#/methods/kill/args/properties/name"]},
"group#45e108887678774c0464c57097849a6af1a314a94c12f167468071482caf4767":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45e108887678774c0464c57097849a6af1a314a94c12f167468071482caf4767","unstructured":"no","targets":["method_input:kill#/methods/kill/args/properties/signal"]},
"group#c511cbab8efc222f80cac8b6be0928d434440f34718bcee8daa6e2790429c254":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c511cbab8efc222f80cac8b6be0928d434440f34718bcee8daa6e2790429c254","unstructured":"unresolved","targets":["method_input:kill#/methods/kill/args/properties/signal/anyOf/0"]},
"group#93bfcadb7587267863241f64c53b68ba2ca73a97b9a68252e9e8585770b3f9f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93bfcadb7587267863241f64c53b68ba2ca73a97b9a68252e9e8585770b3f9f7","unstructured":"no","targets":["method_input:kill#/methods/kill/args/properties/signal/anyOf/1"]},
"group#64aa1c06e4c6bd984e0ebac561474f85f6f7d0ecac99dfc32a8b03eff81c0782":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"64aa1c06e4c6bd984e0ebac561474f85f6f7d0ecac99dfc32a8b03eff81c0782","unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns"]},
"group#c4dcadebbefc0b20f4e20b45b535d848cdc2e498418750d70aaf491b0d22c646":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c4dcadebbefc0b20f4e20b45b535d848cdc2e498418750d70aaf491b0d22c646","unstructured":"no","targets":["method_result:kill#/methods/kill/returns/additionalProperties"]},
"group#e81589c8db0f624a3b82088d0dde29a7a8eb085092d3663bc560cb4fde6f15e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"e81589c8db0f624a3b82088d0dde29a7a8eb085092d3663bc560cb4fde6f15e2","unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/changed"]},
"group#f54cd20f4973f5b8d6fcd2cdfb10910de501f2c5027664b99202a0ee87ecff7a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f54cd20f4973f5b8d6fcd2cdfb10910de501f2c5027664b99202a0ee87ecff7a","unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns/properties/container"]},
"group#cbbc41ce8d7b83b20b79c264028a0cce862820e5704411c394e7354dc646d3c0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cbbc41ce8d7b83b20b79c264028a0cce862820e5704411c394e7354dc646d3c0","unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns/properties/container/anyOf/0"]},
"group#9f170e19e3edaa2a57d51f1e15f42903654b0d7402fa5897d51de647708cd094":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f170e19e3edaa2a57d51f1e15f42903654b0d7402fa5897d51de647708cd094","unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/container/anyOf/1"]},
"group#f7df5ba7db16e6e7739b784ef7a39d321214a2ba42798664a04787b36d7413cc":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1553","chunk_sha256":"b3738b9a7fa1e86044f4c20187efeb9f05bac47392486a8b7e39949e6b85eece","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":270,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"f7df5ba7db16e6e7739b784ef7a39d321214a2ba42798664a04787b36d7413cc","unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/deleted"]},
"group#988b0e8d8b3ff2cbd5a5be5c361924150fd54ced8b70f74945837956cb9168fd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[20,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"988b0e8d8b3ff2cbd5a5be5c361924150fd54ced8b70f74945837956cb9168fd","unstructured":"yes","targets":["method_result:kill#/methods/kill/returns/properties/name"]},
"group#fb8d28ec4f01297345e9bd59e7d8df3b5f77e764a192ff0b459a01b577fc956d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"fb8d28ec4f01297345e9bd59e7d8df3b5f77e764a192ff0b459a01b577fc956d","unstructured":"yes","targets":["method_result:kill#/methods/kill/returns/properties/operation"]},
"group#ce2d3b7671763c5eaf773f27da403ef0ac6163b14490f648df75c274576614a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce2d3b7671763c5eaf773f27da403ef0ac6163b14490f648df75c274576614a7","unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args"]},
"group#34165f04fb7ec6e52c66c3f7f7f966ec5b85ebab03387d472eb961e27facfa3e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"34165f04fb7ec6e52c66c3f7f7f966ec5b85ebab03387d472eb961e27facfa3e","unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args/additionalProperties"]},
"group#fbbebb74cd0b0bd8a9bfe8a5d0bbb4bb56832f22abb51ebc3f6d24988207a4c2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fbbebb74cd0b0bd8a9bfe8a5d0bbb4bb56832f22abb51ebc3f6d24988207a4c2","unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args/properties/auto_update"]},
"group#cccf41574ee3b0c4fa2b3e32fc2a9dc0174137311721e05a2e629d07bcaf17a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cccf41574ee3b0c4fa2b3e32fc2a9dc0174137311721e05a2e629d07bcaf17a1","unstructured":"unresolved","targets":["method_result:pull_image#/methods/pull_image/returns"]},
"group#37fd42d049e77c47ce6cf727de63c1cb0edf8d8450658b3e84dba2331690258a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"37fd42d049e77c47ce6cf727de63c1cb0edf8d8450658b3e84dba2331690258a","unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/additionalProperties"]},
"group#8b5911d13497cc96787b5b93a683a3c0a6f30773d08f72d5ee679d196062bf70":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8b5911d13497cc96787b5b93a683a3c0a6f30773d08f72d5ee679d196062bf70","unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/properties/auto_update"]},
"group#5906f709035f4d4e2e7c5865663bfd5b0d6f78ae53c6ac9c233a488526ba3c16":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5906f709035f4d4e2e7c5865663bfd5b0d6f78ae53c6ac9c233a488526ba3c16","unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/properties/cached"]},
"group#0373d73274135f6a3ffbc7810d2b3e39c556b4adaf3883f589201c094a2584bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"0373d73274135f6a3ffbc7810d2b3e39c556b4adaf3883f589201c094a2584bb","unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/fingerprint"]},
"group#ee30b0863e4cc608ea07af2ad00ee992d009d2b6749742708279a5b52b7126f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[70,940],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee30b0863e4cc608ea07af2ad00ee992d009d2b6749742708279a5b52b7126f4","unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/image"]},
"group#46a7f1c2c27b6ce2b7587e55c8244ba5ce99350858e1ae36673fbb0f4bb84438":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46a7f1c2c27b6ce2b7587e55c8244ba5ce99350858e1ae36673fbb0f4bb84438","unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/registry"]},
"group#ad690690857719816e146081ac73dc424ad6fa7e4686c977df881de08b4f703c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[50,950],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ad690690857719816e146081ac73dc424ad6fa7e4686c977df881de08b4f703c","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args"]},
"group#bf99460079de9be85a76cf457b782a017b18944ce48fd4bcd5b3631907289028":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[30,970],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf99460079de9be85a76cf457b782a017b18944ce48fd4bcd5b3631907289028","unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/additionalProperties"]},
"group#4be96dc2e011106469d748ce6c8f67e587d1525fecc924e94ceb91ef8e58d344":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[80,920],"pii":[480,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"4be96dc2e011106469d748ce6c8f67e587d1525fecc924e94ceb91ef8e58d344","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/env"]},
"group#410374647844918045e1084b1d18fe97085e506a5709863658d534ae980c7612":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[50,950],"pii":[510,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"410374647844918045e1084b1d18fe97085e506a5709863658d534ae980c7612","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/env/additionalProperties"]},
"group#48baaa0882c9e4f5f6474f9f54308135aec5ee7fad7fb2b7fd03b4fe097e1aad":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1684","chunk_sha256":"e54b4a62514cf9d281154912982a0d6ee7dbf549eeabbc01f97ef31b7f29cc0b","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"48baaa0882c9e4f5f6474f9f54308135aec5ee7fad7fb2b7fd03b4fe097e1aad","unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/properties/ephemeral"]},
"group#9a82370490e9933c51a0b7eca9db5d21e71b2e954a36a823b5af56a6192961dd":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a82370490e9933c51a0b7eca9db5d21e71b2e954a36a823b5af56a6192961dd","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/image"]},
"group#bf9f6af87498faf925ab08a357ca7f0aacc8271d4172e4072cbd266c42a3f253":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf9f6af87498faf925ab08a357ca7f0aacc8271d4172e4072cbd266c42a3f253","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/name"]},
"group#9f1e4b2846a200c693459897505ba626fc8f383137d710933ac01b5cbd740125":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f1e4b2846a200c693459897505ba626fc8f383137d710933ac01b5cbd740125","unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/properties/privileged"]},
"group#85b01107088b8c1b03b8ce184f496daa4c23723aaf58ee3bda87843bcc435774":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"85b01107088b8c1b03b8ce184f496daa4c23723aaf58ee3bda87843bcc435774","unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/registry"]},
"group#7234ae5c290461faf73b555b834af7cf9daff41fd744d00f7f2fc6e95216a9a5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7234ae5c290461faf73b555b834af7cf9daff41fd744d00f7f2fc6e95216a9a5","unstructured":"unresolved","targets":["method_result:run_container#/methods/run_container/returns"]},
"group#aceb7d71e69403b3bd777db93538195c17842c2108f6db183db11da10a3b5155":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aceb7d71e69403b3bd777db93538195c17842c2108f6db183db11da10a3b5155","unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/additionalProperties"]},
"group#6f708846be16f3bf1bc1be951393af5a830b91b36b972a0f7e8d73731efa7568":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f708846be16f3bf1bc1be951393af5a830b91b36b972a0f7e8d73731efa7568","unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/changed"]},
"group#dcab253d3368f8feabe005db377c90950710e904e4157e1704e98c56ce60c6ba":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dcab253d3368f8feabe005db377c90950710e904e4157e1704e98c56ce60c6ba","unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/container"]},
"group#82f2885b93112da2257d80391e5d8f153dc511e915e6462f04c2275b5ec1d524":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82f2885b93112da2257d80391e5d8f153dc511e915e6462f04c2275b5ec1d524","unstructured":"unresolved","targets":["method_result:run_container#/methods/run_container/returns/properties/container/anyOf/0"]},
"group#6e8eb1c515c40502daa968d17d0bb4bfad8769214e5a3fa5e0e905f32a83a881":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6e8eb1c515c40502daa968d17d0bb4bfad8769214e5a3fa5e0e905f32a83a881","unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/container/anyOf/1"]},
"group#3dc407e89e4aa511c6ce3c76c32a8cfdcf361889675b83845c8f4f820dbbc273":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1553","chunk_sha256":"b3738b9a7fa1e86044f4c20187efeb9f05bac47392486a8b7e39949e6b85eece","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"3dc407e89e4aa511c6ce3c76c32a8cfdcf361889675b83845c8f4f820dbbc273","unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/deleted"]},
"group#ed340326faf8fed17b04cf94869271db6dfeac43e02412975d3084e286deeeee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ed340326faf8fed17b04cf94869271db6dfeac43e02412975d3084e286deeeee","unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/name"]},
"group#7fc9b76cd62de7b9c462571a57941579fe7db9900fa7cd47cc4a5ba9d451273b":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_7127fcfe0d0b9496b42ee8b3_structured-v3_2","chunk_sha256":"064226132a8430b7708a2b6c3dbcebcf5396c71b5a914465a0ecc1faf5bd66d5","source_sha256":"23d00efbc83013aa12c2df1a8660f879a341fcc30c91deafbf77d20f529d0f7a","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/out-vap/assessment-results.json","version_id":"ver_7127fcfe0d0b9496b42ee8b3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":530,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"7fc9b76cd62de7b9c462571a57941579fe7db9900fa7cd47cc4a5ba9d451273b","unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/operation"]},
"group#60b82ce9b94e30db8cb16a4d47b6dee3d4bfc4e7733cdc0b885dae3d147db0eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[70,940],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"60b82ce9b94e30db8cb16a4d47b6dee3d4bfc4e7733cdc0b885dae3d147db0eb","unstructured":"unresolved","targets":["method_input:start#/methods/start/args"]},
"group#ae43af432b5f5b30bbca858cacd20336e4a32e9b44e9f002e5fafc3777f95960":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[50,950],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae43af432b5f5b30bbca858cacd20336e4a32e9b44e9f002e5fafc3777f95960","unstructured":"no","targets":["method_input:start#/methods/start/args/additionalProperties"]},
"group#ac4ed5de510c50fd9c5db97ae435529096eb718eafc1d084a590df7a2b961ed7":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_205","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ac4ed5de510c50fd9c5db97ae435529096eb718eafc1d084a590df7a2b961ed7","unstructured":"yes","targets":["method_input:start#/methods/start/args/properties/name"]},
"group#4e3bb5ac22118305a0cccbf1ce4a8ecc1844b7dac60ffce9bee1802edf46c95a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[30,970],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e3bb5ac22118305a0cccbf1ce4a8ecc1844b7dac60ffce9bee1802edf46c95a","unstructured":"unresolved","targets":["method_result:start#/methods/start/returns"]},
"group#72a5a50429a5c8a7988201d553d1a8e4569924fc560f08ec83b029508cd85679":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72a5a50429a5c8a7988201d553d1a8e4569924fc560f08ec83b029508cd85679","unstructured":"no","targets":["method_result:start#/methods/start/returns/additionalProperties"]},
"group#787b91b28d5e36e0309baa730fc106e6c9fab1c6a33817207ba8ddc4d59901c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"787b91b28d5e36e0309baa730fc106e6c9fab1c6a33817207ba8ddc4d59901c2","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/changed"]},
"group#bf4646ff1be48a18b0d5ae3fa55b0c611e7a8df3287f3feca07bce3e75f5e96d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf4646ff1be48a18b0d5ae3fa55b0c611e7a8df3287f3feca07bce3e75f5e96d","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/container"]},
"group#c1244d7e16df84f1605b81931c3293573dd591dc1f2438f152f978dbc48ab98f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1244d7e16df84f1605b81931c3293573dd591dc1f2438f152f978dbc48ab98f","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/container/anyOf/0"]},
"group#ecb1b0659220219c8a54136b2eb2811de372ee839c1cd76f51f2637b48dfe805":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ecb1b0659220219c8a54136b2eb2811de372ee839c1cd76f51f2637b48dfe805","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/container/anyOf/1"]},
"group#fcfe5fdcb5c96a96642980ed2c9ea6c2bc5ad9741baf5659015c5e4ddb2747f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fcfe5fdcb5c96a96642980ed2c9ea6c2bc5ad9741baf5659015c5e4ddb2747f1","unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/deleted"]},
"group#f32aedeb7ae9d470bc68ca91f19fb208e085a15f3a5ffeb44381f8948a3bd583":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[30,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f32aedeb7ae9d470bc68ca91f19fb208e085a15f3a5ffeb44381f8948a3bd583","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/name"]},
"group#2ae5e43460f7cbcc04c58964b5ce009933371988c2d86af0ba1a559d8bef70cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"2ae5e43460f7cbcc04c58964b5ce009933371988c2d86af0ba1a559d8bef70cb","unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/operation"]},
"group#7a023e6c1e81a00e83b2ba256d8d1001fcb55105931515aa031e678cd6790af7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[50,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7a023e6c1e81a00e83b2ba256d8d1001fcb55105931515aa031e678cd6790af7","unstructured":"unresolved","targets":["method_input:state#/methods/state/args"]},
"group#09dcdf7152f4719dd687bcabee178c3ab74067313cd37fe56faea3b3e9686ad4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"09dcdf7152f4719dd687bcabee178c3ab74067313cd37fe56faea3b3e9686ad4","unstructured":"no","targets":["method_input:state#/methods/state/args/additionalProperties"]},
"group#2495de18b3cae7b02033634bd44d95c668adcec5aba27d6ba96f3f64e1602c28":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_205","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"2495de18b3cae7b02033634bd44d95c668adcec5aba27d6ba96f3f64e1602c28","unstructured":"yes","targets":["method_input:state#/methods/state/args/properties/name"]},
"group#2d1d7408a30989caabeb9ba160cc386a43a78b7d35f4fce076782998b5c8fc98":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[20,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d1d7408a30989caabeb9ba160cc386a43a78b7d35f4fce076782998b5c8fc98","unstructured":"unresolved","targets":["method_result:state#/methods/state/returns"]},
"group#6878666625ce4d940124954d638d8611419b104b43387e21fa02013b3b1451ab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6878666625ce4d940124954d638d8611419b104b43387e21fa02013b3b1451ab","unstructured":"no","targets":["method_result:state#/methods/state/returns/additionalProperties"]},
"group#c002c2b180eda429ceb7156531d6a6f783418996995c742814119f82e1b63f02":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c002c2b180eda429ceb7156531d6a6f783418996995c742814119f82e1b63f02","unstructured":"no","targets":["method_result:state#/methods/state/returns/properties/ephemeral"]},
"group#e7ce5a7fbb5fa3aef195472fc01c1f08af8fe50184ca7eb1364e3f9e2f3f1497":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"e7ce5a7fbb5fa3aef195472fc01c1f08af8fe50184ca7eb1364e3f9e2f3f1497","unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/image_fingerprint"]},
"group#17b59f4f97a7f5fe7f053c9f6bee507cca95908b6268bd632092917e8e6b076c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"17b59f4f97a7f5fe7f053c9f6bee507cca95908b6268bd632092917e8e6b076c","unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/instance_type"]},
"group#1499dba9b828098f2c2d7ea9f05d79a126ab23be261a57c4edfb070787128aea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1499dba9b828098f2c2d7ea9f05d79a126ab23be261a57c4edfb070787128aea","unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/name"]},
"group#fd5eaad4678b1f63e37c3411712d9e5aea0d6c363e0da0fe8d50bd4232502164":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd5eaad4678b1f63e37c3411712d9e5aea0d6c363e0da0fe8d50bd4232502164","unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/status"]},
"group#8a3a94206ad88ecd8a67689f2b4a21070c5efd584c0d3160eeca74357ec44d73":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8a3a94206ad88ecd8a67689f2b4a21070c5efd584c0d3160eeca74357ec44d73","unstructured":"no","targets":["method_result:state#/methods/state/returns/properties/status_code"]}
}"####,
    }
}
// End source-owned Jev field context.

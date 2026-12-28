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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"51d417234b3a324affb2f4c1ebc7131867a98efa8c3f7e4f96b60aef5521ce8c","st":[71,1000,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// HTTPS OCI registry endpoint, for example `https://docker.io`.
    pub registry: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[50,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2986c3209ac18c18e2a436c3d61ec3c1d85de52b40c5ab884321094c87050592","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// OCI repository reference accepted by the registry, for example `library/alpine:3.22`.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1824e12c0503ffc011e4b2536d6541a0871c7445907584e74183a84d64c52e61","st":[57,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d5e0e2457fdcf45bd7ace048912b2b9bd1c0002c723bbb54fcf8f7a14913aed","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"972ebff0ad4659dabb06fb54e2079d3d859efc15730f40b0be1f865313176612","st":[30,730,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub status_code: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bc204e60baf0f8162ad5b10255b2a67006a4323ee7081a8a6474b6e43af300f","st":[19,300,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04aea3362bacdd6e3a9e1d05b0f2ef0e3aacc8e27d3d1128d497d9831d54923d","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub ephemeral: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"909594c458311515c052cdb91ce3f33212e989c7123c2fa8c6178e8c2f3a7dcf","st":[26,960,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub image_fingerprint: Option<String>,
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
"group#51d417234b3a324affb2f4c1ebc7131867a98efa8c3f7e4f96b60aef5521ce8c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"51d417234b3a324affb2f4c1ebc7131867a98efa8c3f7e4f96b60aef5521ce8c","st":[71,1000,3],"unstructured":"yes","targets":["method_input:pull_image#/methods/pull_image/args/properties/registry"]},
"group#2986c3209ac18c18e2a436c3d61ec3c1d85de52b40c5ab884321094c87050592":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[50,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2986c3209ac18c18e2a436c3d61ec3c1d85de52b40c5ab884321094c87050592","st":[57,900,3],"unstructured":"yes","targets":["method_input:pull_image#/methods/pull_image/args/properties/image"]},
"group#1824e12c0503ffc011e4b2536d6541a0871c7445907584e74183a84d64c52e61":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1824e12c0503ffc011e4b2536d6541a0871c7445907584e74183a84d64c52e61","st":[57,620,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/name","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/name","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/name","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/name"]},
"group#9d5e0e2457fdcf45bd7ace048912b2b9bd1c0002c723bbb54fcf8f7a14913aed":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d5e0e2457fdcf45bd7ace048912b2b9bd1c0002c723bbb54fcf8f7a14913aed","st":[64,960,1],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/status","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/status","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/status","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/status"]},
"group#972ebff0ad4659dabb06fb54e2079d3d859efc15730f40b0be1f865313176612":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"972ebff0ad4659dabb06fb54e2079d3d859efc15730f40b0be1f865313176612","st":[30,730,3],"unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/status_code","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/status_code","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/status_code","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/status_code"]},
"group#5bc204e60baf0f8162ad5b10255b2a67006a4323ee7081a8a6474b6e43af300f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5bc204e60baf0f8162ad5b10255b2a67006a4323ee7081a8a6474b6e43af300f","st":[19,300,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/instance_type"]},
"group#04aea3362bacdd6e3a9e1d05b0f2ef0e3aacc8e27d3d1128d497d9831d54923d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04aea3362bacdd6e3a9e1d05b0f2ef0e3aacc8e27d3d1128d497d9831d54923d","st":[1,1000,3],"unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/ephemeral"]},
"group#909594c458311515c052cdb91ce3f33212e989c7123c2fa8c6178e8c2f3a7dcf":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"909594c458311515c052cdb91ce3f33212e989c7123c2fa8c6178e8c2f3a7dcf","st":[26,960,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/image_fingerprint"]},
"group#b1a09758f0dab51d8dbcbc19c09eff269e952a3d01bd83a690e4f3b833004b26":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b1a09758f0dab51d8dbcbc19c09eff269e952a3d01bd83a690e4f3b833004b26","st":[66,350,3],"unstructured":"yes","targets":["state#/fields/instance_type"]},
"group#65f6bc212675fd4c63b34ebebd8b15109b8d41244ea4a81ce0e581941d9f8f17":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"65f6bc212675fd4c63b34ebebd8b15109b8d41244ea4a81ce0e581941d9f8f17","st":[70,360,3],"unstructured":"yes","targets":["state#/fields/provider"]},
"group#6e19b62fd7145a14f17b443777f27ab4417febb383d31d2d7dd03ff67bdf86d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[60,940],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6e19b62fd7145a14f17b443777f27ab4417febb383d31d2d7dd03ff67bdf86d2","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:create#/methods/create/args"]},
"group#ca1ca3d0e05c37d1fb5a24edf50ccd15764a2069a597c9f5563fa6c8dbd4f32b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca1ca3d0e05c37d1fb5a24edf50ccd15764a2069a597c9f5563fa6c8dbd4f32b","st":[58,1000,2],"unstructured":"no","targets":["method_input:create#/methods/create/args/additionalProperties"]},
"group#72b9fb99250e052f57fd7b78e7d510a2fa546d27ca6a0b45c13a7a095376d78d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[100,900],"pii":[430,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"72b9fb99250e052f57fd7b78e7d510a2fa546d27ca6a0b45c13a7a095376d78d","st":[35,950,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/env"]},
"group#b2aef6726d0d074d7eeb5cf7b96e2011368cc511352adee6b25bcf8432e739f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[80,920],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b2aef6726d0d074d7eeb5cf7b96e2011368cc511352adee6b25bcf8432e739f1","st":[66,700,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/env/additionalProperties"]},
"group#068fcbc4ef46a0fb58ee77fbfccb6edfdc63f92d5da8b0a82185b091f560074d":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_6503692f3df5e35bc13b229a_structured-v3_108","chunk_sha256":"19ca0a08a99e4056c3c2050d5986e758cefc447692c0b78e11e1b8552a99ad82","source_sha256":"1f15e846363c402a1d8bb231ad35e146cd7e7377cff4e17ed47ccedb2d56b3ba","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/yaml/NIST_SP800-172_rev3_catalog.yaml","version_id":"ver_6503692f3df5e35bc13b229a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"068fcbc4ef46a0fb58ee77fbfccb6edfdc63f92d5da8b0a82185b091f560074d","st":[1,1000,3],"unstructured":"no","targets":["method_input:create#/methods/create/args/properties/ephemeral"]},
"group#57935477115124af73943ba619217b3cee4f8eb9425592b4533e19a91e432ef9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_86","chunk_sha256":"6b922567d32465d40eef072430d4ce147fbc0e9a5771c81508ad1294b596af14","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":400,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"57935477115124af73943ba619217b3cee4f8eb9425592b4533e19a91e432ef9","st":[57,530,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/image"]},
"group#c7d1b2f72d615b37beacce91410f926fa26263b65813b14e059a649e0f665c77":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"c7d1b2f72d615b37beacce91410f926fa26263b65813b14e059a649e0f665c77","st":[57,900,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/name"]},
"group#fe7439069ee05b9adcb1c068fa91426a6cf3075dd13518a2892d080f38612bee":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"fe7439069ee05b9adcb1c068fa91426a6cf3075dd13518a2892d080f38612bee","st":[1,1000,3],"unstructured":"no","targets":["method_input:create#/methods/create/args/properties/privileged"]},
"group#de88b79940d8d6258d30b81732b55e5e34bc3a9bcae44ed97f44402d96b33d88":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_67d8d521f1c42022a51ebf05_structured-v3_4","chunk_sha256":"c8a301c90ec5c7fc720890a2a88e54b06552bcfa3eaa0675a75edde8e7ed049b","source_sha256":"f97d12f914f4be1a9de33251105a2367dc2c27e65393202a8e6039e151b97799","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/component-definitions/kubecon-storefront/component-definition.json","version_id":"ver_67d8d521f1c42022a51ebf05"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":520,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"de88b79940d8d6258d30b81732b55e5e34bc3a9bcae44ed97f44402d96b33d88","st":[16,320,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/registry"]},
"group#fa1b791957aeff4ec2ec81146449f59c5c6480ca8a3965bba91893104b256555":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa1b791957aeff4ec2ec81146449f59c5c6480ca8a3965bba91893104b256555","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create#/methods/create/returns"]},
"group#52a2a2b69a372d687cd9a3dffb8c9482ea31d97c4df3cc0332fde6b0cfd6b028":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"52a2a2b69a372d687cd9a3dffb8c9482ea31d97c4df3cc0332fde6b0cfd6b028","st":[65,840,3],"unstructured":"unresolved","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput","method_result:start#/methods/start/returns/$defs/ContainerStateOutput"]},
"group#2712e91b5c54c5d662fed03b5ed5eb9611ccdc5c1054fd19134a8b467cd7202b":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"2712e91b5c54c5d662fed03b5ed5eb9611ccdc5c1054fd19134a8b467cd7202b","st":[58,1000,2],"unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/additionalProperties","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/additionalProperties","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/additionalProperties","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/additionalProperties"]},
"group#cdebf137bb3e69e7f5ea33f50171b65b26c79911de54debd555f2a927a11242d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdebf137bb3e69e7f5ea33f50171b65b26c79911de54debd555f2a927a11242d","st":[58,1000,2],"unstructured":"no","targets":["method_result:create#/methods/create/returns/additionalProperties"]},
"group#20288f1b63ba5b381641d9ec315189491cfa41da47fdb5ed12ed11bf4501f7ca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"20288f1b63ba5b381641d9ec315189491cfa41da47fdb5ed12ed11bf4501f7ca","st":[1,1000,3],"unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/changed"]},
"group#468d34851607717de34ebbff71fc7a01ab741e3a90f393557ea50def39545697":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"468d34851607717de34ebbff71fc7a01ab741e3a90f393557ea50def39545697","st":[65,920,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/container"]},
"group#166c76688ca71c2655e70f9521e9d4ee029a30c5ed84b3990a1d34aa7d68ab1a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"166c76688ca71c2655e70f9521e9d4ee029a30c5ed84b3990a1d34aa7d68ab1a","st":[59,1000,2],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/container/anyOf/0"]},
"group#e3103805a6bd3401ad6c955b7edb1b505e74e4b61d6d4c64de926027d5e839f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e3103805a6bd3401ad6c955b7edb1b505e74e4b61d6d4c64de926027d5e839f4","st":[40,1000,2],"unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/container/anyOf/1"]},
"group#6bdcf876534509b6319d7ac0b390f0a0327ffd09fcc3a9618f7660c6d068d3f7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"6bdcf876534509b6319d7ac0b390f0a0327ffd09fcc3a9618f7660c6d068d3f7","st":[1,1000,3],"unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/deleted"]},
"group#8b7f3d9978ed7552224972113e798ad2f36908035fc98bd30842f7cd9502bcbe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8b7f3d9978ed7552224972113e798ad2f36908035fc98bd30842f7cd9502bcbe","st":[57,820,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/name"]},
"group#9bd9a9d7d98c30e869b4b7a7ef0106a3c8a4c6141ea290ae3be912164ea36a41":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"9bd9a9d7d98c30e869b4b7a7ef0106a3c8a4c6141ea290ae3be912164ea36a41","st":[66,420,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/operation"]},
"group#c8ffe4463fe3f2f107cb21d4d1f04bc44918a8e9d1ed9a0643a54b7786223fac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8ffe4463fe3f2f107cb21d4d1f04bc44918a8e9d1ed9a0643a54b7786223fac","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete#/methods/delete/args"]},
"group#7c2cb8f478917f98b789102270b6c320910dd2b4021961f444da74201d9173a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c2cb8f478917f98b789102270b6c320910dd2b4021961f444da74201d9173a3","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete#/methods/delete/args/additionalProperties"]},
"group#8275ba146e85b398cfe2158ae2a37ac87f3ca221c71dad2b4162c67220132b18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8275ba146e85b398cfe2158ae2a37ac87f3ca221c71dad2b4162c67220132b18","st":[57,570,3],"unstructured":"yes","targets":["method_input:delete#/methods/delete/args/properties/name"]},
"group#747ab1d85cd4df4ee7f69202c9ff1fb662879ae31a74a71f581084e21ab4963f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"747ab1d85cd4df4ee7f69202c9ff1fb662879ae31a74a71f581084e21ab4963f","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete#/methods/delete/returns"]},
"group#3587b5ffce3384b72a91739b6cd2c491dd11c322410f2343b18b504107216c06":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3587b5ffce3384b72a91739b6cd2c491dd11c322410f2343b18b504107216c06","st":[58,1000,2],"unstructured":"no","targets":["method_result:delete#/methods/delete/returns/additionalProperties"]},
"group#2dac9ed59d352ba9ddc5f1791e26e25235518e063a2ee41c1f528b04f0bf062c":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3501","chunk_sha256":"7aa003fcac804fcf4891db66bc87a9f43aa9d0b4466bf997ac7ade332d711ae0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"2dac9ed59d352ba9ddc5f1791e26e25235518e063a2ee41c1f528b04f0bf062c","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete#/methods/delete/returns/properties/deleted"]},
"group#ce315013f024389b2705846b689b25de6fad92b4b34fd238861d9cca652099e7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"ce315013f024389b2705846b689b25de6fad92b4b34fd238861d9cca652099e7","st":[57,710,3],"unstructured":"yes","targets":["method_result:delete#/methods/delete/returns/properties/name"]},
"group#da2a5b9f623c89fc4ce791503075ae288337ada0810c0934fc21e98d5e3dd37d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"da2a5b9f623c89fc4ce791503075ae288337ada0810c0934fc21e98d5e3dd37d","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:kill#/methods/kill/args"]},
"group#294ebc2c962855fd507ebca80fc0419985774b377e75a158c610e423f9f1dd0c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"294ebc2c962855fd507ebca80fc0419985774b377e75a158c610e423f9f1dd0c","st":[70,350,3],"unstructured":"yes","targets":["method_input:kill#/methods/kill/args/$defs/KillSignal"]},
"group#e87411d541fd158ef5706990c5d9f9cc1eb52de77daae62fc3d4c62062186b50":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e87411d541fd158ef5706990c5d9f9cc1eb52de77daae62fc3d4c62062186b50","st":[58,1000,2],"unstructured":"no","targets":["method_input:kill#/methods/kill/args/additionalProperties"]},
"group#5944fb81e08895b708f557aa7ec32ddc7a1a422dc124350f6b9100f5693f8434":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5944fb81e08895b708f557aa7ec32ddc7a1a422dc124350f6b9100f5693f8434","st":[57,900,3],"unstructured":"yes","targets":["method_input:kill#/methods/kill/args/properties/name"]},
"group#a51c65206462e2e29095378f95dce778a5a4284f6f16241a84e8bb2c0e34e02f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a51c65206462e2e29095378f95dce778a5a4284f6f16241a84e8bb2c0e34e02f","st":[70,500,3],"unstructured":"no","targets":["method_input:kill#/methods/kill/args/properties/signal"]},
"group#c8901562f173fd32a7114be0772c608e9f633282da279190f355f977d54506b0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8901562f173fd32a7114be0772c608e9f633282da279190f355f977d54506b0","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:kill#/methods/kill/args/properties/signal/anyOf/0"]},
"group#4201071c0068009604d72b9c4c2f4e30f8b58d02ea3f31b87c7b4b4dced23f48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4201071c0068009604d72b9c4c2f4e30f8b58d02ea3f31b87c7b4b4dced23f48","st":[40,1000,2],"unstructured":"no","targets":["method_input:kill#/methods/kill/args/properties/signal/anyOf/1"]},
"group#64f5cbb274d16b090695fa10df46b926859b2d7a044ed520d81331342fba0059":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"64f5cbb274d16b090695fa10df46b926859b2d7a044ed520d81331342fba0059","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns"]},
"group#f4deb01f4edde4f24b3e1efbfe580c0217d6828534f1818f1e245017da8dad15":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f4deb01f4edde4f24b3e1efbfe580c0217d6828534f1818f1e245017da8dad15","st":[58,1000,2],"unstructured":"no","targets":["method_result:kill#/methods/kill/returns/additionalProperties"]},
"group#26e3da4ce9d1b80d65d999496b0701a9b2ab56f3e1f469f32447e98d7e710223":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"26e3da4ce9d1b80d65d999496b0701a9b2ab56f3e1f469f32447e98d7e710223","st":[1,1000,3],"unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/changed"]},
"group#30f9947e1fc334455d7eb6a254870dc62a159e66d388a03c1ef0070c107aea33":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"30f9947e1fc334455d7eb6a254870dc62a159e66d388a03c1ef0070c107aea33","st":[65,670,3],"unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns/properties/container"]},
"group#7463cfe598031e8b96a190fddcc0a1da7b9d74915cc1bf46e8bcfd3a99db091b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7463cfe598031e8b96a190fddcc0a1da7b9d74915cc1bf46e8bcfd3a99db091b","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns/properties/container/anyOf/0"]},
"group#12baa6346027786f9fcdf5dbc634b0851f9f62cabe87ff42bdd634000c7e865e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12baa6346027786f9fcdf5dbc634b0851f9f62cabe87ff42bdd634000c7e865e","st":[40,1000,2],"unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/container/anyOf/1"]},
"group#2a5a66d8a3bed035085fbc2e40e219405cfa0834266bdd2084c2b7be5ed1d7ac":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1553","chunk_sha256":"b3738b9a7fa1e86044f4c20187efeb9f05bac47392486a8b7e39949e6b85eece","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":270,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"2a5a66d8a3bed035085fbc2e40e219405cfa0834266bdd2084c2b7be5ed1d7ac","st":[1,1000,3],"unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/deleted"]},
"group#ec20d2da30c70b751a8104bde928e2af7de2249716811ec2f95586fd716e5c22":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[20,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec20d2da30c70b751a8104bde928e2af7de2249716811ec2f95586fd716e5c22","st":[57,890,3],"unstructured":"yes","targets":["method_result:kill#/methods/kill/returns/properties/name"]},
"group#f2442619a5a6c66724d546c63f7b944a48490a27396c12f441bbc5b5ce042f4c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"f2442619a5a6c66724d546c63f7b944a48490a27396c12f441bbc5b5ce042f4c","st":[4,280,3],"unstructured":"yes","targets":["method_result:kill#/methods/kill/returns/properties/operation"]},
"group#60157bb1a8dcdc108aa9db20a38b99efce869714736553a51f85aaa69a6aa1e8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"60157bb1a8dcdc108aa9db20a38b99efce869714736553a51f85aaa69a6aa1e8","st":[65,1000,2],"unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args"]},
"group#b081f04a4749511ed0dbdbb81832b39c5d71c67a6078756d634bc509f1b3c0b5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b081f04a4749511ed0dbdbb81832b39c5d71c67a6078756d634bc509f1b3c0b5","st":[58,1000,2],"unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args/additionalProperties"]},
"group#7794a1cc2e8ec52e388858f78a12b073f2042bd3787138126671fe2577d23ce7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7794a1cc2e8ec52e388858f78a12b073f2042bd3787138126671fe2577d23ce7","st":[1,1000,3],"unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args/properties/auto_update"]},
"group#e1a819d8b8a5f65fedcfb5f79f42228aa368b4254103b17b23b90eb73b393f94":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e1a819d8b8a5f65fedcfb5f79f42228aa368b4254103b17b23b90eb73b393f94","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:pull_image#/methods/pull_image/returns"]},
"group#6272a9ac79f33d61c9f7ca06d205211145d10e5bf30d47744f5ec8f367f797bb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6272a9ac79f33d61c9f7ca06d205211145d10e5bf30d47744f5ec8f367f797bb","st":[58,1000,2],"unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/additionalProperties"]},
"group#67ce4cf1aa12b5c0768d3921c89a3da419a0e070e57985c588ca49ee52dcc3ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"67ce4cf1aa12b5c0768d3921c89a3da419a0e070e57985c588ca49ee52dcc3ee","st":[1,1000,3],"unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/properties/auto_update"]},
"group#45c3b8adde3a0beff83bd3a26ca9fd4120a0b31a627796854699ee5a6e31415b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45c3b8adde3a0beff83bd3a26ca9fd4120a0b31a627796854699ee5a6e31415b","st":[1,1000,3],"unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/properties/cached"]},
"group#f31b7741ee4d24e1789a0856cb097a88bdbdd169b80da40f438947ff9fdde5ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"f31b7741ee4d24e1789a0856cb097a88bdbdd169b80da40f438947ff9fdde5ae","st":[26,900,3],"unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/fingerprint"]},
"group#ba0ea2a30f0a1d029fea42965d31a255a62bbcef4425e908829b8612c78b6222":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[70,940],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba0ea2a30f0a1d029fea42965d31a255a62bbcef4425e908829b8612c78b6222","st":[57,490,3],"unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/image"]},
"group#e735bc4bf47adf97773d9d24906aa8f853c4587eee0be74eacc491bcbfb42304":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e735bc4bf47adf97773d9d24906aa8f853c4587eee0be74eacc491bcbfb42304","st":[16,410,3],"unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/registry"]},
"group#c8d04736af86621987027b20f22826bcf4c0eb5c5f94cdf5940ca5f4697d372c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[50,950],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c8d04736af86621987027b20f22826bcf4c0eb5c5f94cdf5940ca5f4697d372c","st":[65,1000,2],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args"]},
"group#618959bf2f89c18a2ed9d92ec971f45fb768ed12dcc710676fd4b5d0916e30bd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[30,970],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"618959bf2f89c18a2ed9d92ec971f45fb768ed12dcc710676fd4b5d0916e30bd","st":[58,1000,2],"unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/additionalProperties"]},
"group#9a565380a7f75d6c59eef2803df4ccea085a7ab79dc9f53729e2c3ef4ed1b3d2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[80,920],"pii":[480,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9a565380a7f75d6c59eef2803df4ccea085a7ab79dc9f53729e2c3ef4ed1b3d2","st":[35,970,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/env"]},
"group#aec87f191e36f7790f698eba35d725c019f9b24637b752c56acfed618c54322b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[50,950],"pii":[510,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"aec87f191e36f7790f698eba35d725c019f9b24637b752c56acfed618c54322b","st":[66,750,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/env/additionalProperties"]},
"group#9cd6f90e4200a12e476dd5dfa9f4d27bdee23b253a245d9a11e56e00eaf57d3c":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1684","chunk_sha256":"e54b4a62514cf9d281154912982a0d6ee7dbf549eeabbc01f97ef31b7f29cc0b","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"9cd6f90e4200a12e476dd5dfa9f4d27bdee23b253a245d9a11e56e00eaf57d3c","st":[1,1000,3],"unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/properties/ephemeral"]},
"group#ea3be609ae02824c79d83a331d46f2ef116a5d9e22139fe69621d60eba77c21e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea3be609ae02824c79d83a331d46f2ef116a5d9e22139fe69621d60eba77c21e","st":[57,570,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/image"]},
"group#97226d085da845c7d0f92ee3d34d86754ef3667d244e374de94be4c5fb7040ae":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"97226d085da845c7d0f92ee3d34d86754ef3667d244e374de94be4c5fb7040ae","st":[57,860,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/name"]},
"group#ad6b4b7484f0b310c5895bc4298a40088a563efa74c0b3eb3c010dc30b10d9fb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad6b4b7484f0b310c5895bc4298a40088a563efa74c0b3eb3c010dc30b10d9fb","st":[1,1000,3],"unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/properties/privileged"]},
"group#0bc49bfd981161b0ebb6d0bf6cb269e8c850f9a2f6bcfcd21f7410c557699d7c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"0bc49bfd981161b0ebb6d0bf6cb269e8c850f9a2f6bcfcd21f7410c557699d7c","st":[16,360,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/registry"]},
"group#b4ccb1174412bc12dc80e033bb7294b8f41634fc4459d3ce01d67c94021d12c1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4ccb1174412bc12dc80e033bb7294b8f41634fc4459d3ce01d67c94021d12c1","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:run_container#/methods/run_container/returns"]},
"group#483b48681acbeebac00814c8129cb8ce127a47e359cc0c81bf086184d910d18b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"483b48681acbeebac00814c8129cb8ce127a47e359cc0c81bf086184d910d18b","st":[58,1000,2],"unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/additionalProperties"]},
"group#58502018fc1ab7b62ab068fca64944af967f6484870667dc4f04785355c7adf1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58502018fc1ab7b62ab068fca64944af967f6484870667dc4f04785355c7adf1","st":[1,1000,3],"unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/changed"]},
"group#ee4a72ae62cab26f248831949054b786f75a187e68c9d9f8a0ae293ce94f97d7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee4a72ae62cab26f248831949054b786f75a187e68c9d9f8a0ae293ce94f97d7","st":[65,810,3],"unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/container"]},
"group#03bae98ea4e3fb985886456d2c582abe2b6596bdf41a23cb949921c056bc79fa":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03bae98ea4e3fb985886456d2c582abe2b6596bdf41a23cb949921c056bc79fa","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:run_container#/methods/run_container/returns/properties/container/anyOf/0"]},
"group#1984769a47491cf7a8b17bb5bb8b6348b8925197a2f46ca11e96198806f76589":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1984769a47491cf7a8b17bb5bb8b6348b8925197a2f46ca11e96198806f76589","st":[40,1000,2],"unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/container/anyOf/1"]},
"group#55201cdbe9b6cf7f85ba2016970921488c5e85996a57f29d7c6be70efffc06b7":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1553","chunk_sha256":"b3738b9a7fa1e86044f4c20187efeb9f05bac47392486a8b7e39949e6b85eece","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"55201cdbe9b6cf7f85ba2016970921488c5e85996a57f29d7c6be70efffc06b7","st":[1,1000,3],"unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/deleted"]},
"group#9bc3a1565f3e135ac4b5e87bbd0cc5bd144b2760165cfac524dec6f082245169":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9bc3a1565f3e135ac4b5e87bbd0cc5bd144b2760165cfac524dec6f082245169","st":[57,550,3],"unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/name"]},
"group#ed98dd2ab1f4359ceafedb224b3ee6c06f9f09e6645bedf2308c72ba807cf203":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_7127fcfe0d0b9496b42ee8b3_structured-v3_2","chunk_sha256":"064226132a8430b7708a2b6c3dbcebcf5396c71b5a914465a0ecc1faf5bd66d5","source_sha256":"23d00efbc83013aa12c2df1a8660f879a341fcc30c91deafbf77d20f529d0f7a","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/out-vap/assessment-results.json","version_id":"ver_7127fcfe0d0b9496b42ee8b3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":530,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"ed98dd2ab1f4359ceafedb224b3ee6c06f9f09e6645bedf2308c72ba807cf203","st":[70,400,3],"unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/operation"]},
"group#b1500c5675202287fdb642f169011c1b5be672c68bb9e8276214090be0fa5a24":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[70,940],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b1500c5675202287fdb642f169011c1b5be672c68bb9e8276214090be0fa5a24","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:start#/methods/start/args"]},
"group#a07acd3025a726808edbec4a25e65594bf296295654ddaf261a7556e19e190b2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[50,950],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a07acd3025a726808edbec4a25e65594bf296295654ddaf261a7556e19e190b2","st":[58,1000,2],"unstructured":"no","targets":["method_input:start#/methods/start/args/additionalProperties"]},
"group#e597b860a36c5248db939e2e563e96f05b747b52b33f084cd954774e11f96151":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_205","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e597b860a36c5248db939e2e563e96f05b747b52b33f084cd954774e11f96151","st":[57,440,3],"unstructured":"yes","targets":["method_input:start#/methods/start/args/properties/name"]},
"group#99321a9dfcaf367893c7850924591ad0ab7fd1d866ea55bd672fa90b27f27126":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[30,970],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"99321a9dfcaf367893c7850924591ad0ab7fd1d866ea55bd672fa90b27f27126","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:start#/methods/start/returns"]},
"group#10322f3f5642287bbd110ad13029ee0edd1d5a7e53399121c3bcde2ea150ca36":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10322f3f5642287bbd110ad13029ee0edd1d5a7e53399121c3bcde2ea150ca36","st":[58,1000,2],"unstructured":"no","targets":["method_result:start#/methods/start/returns/additionalProperties"]},
"group#eb7d9885a474c5358e2fdb39cbb35f84fcb69d7007f955d224f1f6efd41bd9ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"eb7d9885a474c5358e2fdb39cbb35f84fcb69d7007f955d224f1f6efd41bd9ff","st":[1,1000,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/changed"]},
"group#3b2eb363d8a6a8febc34030b083202576a50d34e078d3ca79af3e23ed092c80d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b2eb363d8a6a8febc34030b083202576a50d34e078d3ca79af3e23ed092c80d","st":[65,740,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/container"]},
"group#59a7f3f2cb816b911e741688a4c5e586602f22b1e259a40a9c6cc0662f603f91":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59a7f3f2cb816b911e741688a4c5e586602f22b1e259a40a9c6cc0662f603f91","st":[59,1000,2],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/container/anyOf/0"]},
"group#1d75157b6a60f3f616ac26b109d6f7fc1714ff29d117bb2af0c2d71274fbc536":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d75157b6a60f3f616ac26b109d6f7fc1714ff29d117bb2af0c2d71274fbc536","st":[40,1000,2],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/container/anyOf/1"]},
"group#c5941dd971832e9986de1040c6c93dd2a3b00c4f7d2eb59a7787dd77cbf193dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5941dd971832e9986de1040c6c93dd2a3b00c4f7d2eb59a7787dd77cbf193dc","st":[1,1000,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/deleted"]},
"group#c372575794176f39a89b4152407af9ca88b57fdf147d490f8e5e60a78f9fd852":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[30,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c372575794176f39a89b4152407af9ca88b57fdf147d490f8e5e60a78f9fd852","st":[57,580,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/name"]},
"group#b6b1c235f3bb8dc16353dd8c772c696e845e9633134b6b021c5c894cd8c49e18":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b6b1c235f3bb8dc16353dd8c772c696e845e9633134b6b021c5c894cd8c49e18","st":[66,440,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/operation"]},
"group#34dce9b07d2a50a1617997de295e456c717dea9273e43e73ddd04540647d7aa0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[50,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"34dce9b07d2a50a1617997de295e456c717dea9273e43e73ddd04540647d7aa0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:state#/methods/state/args"]},
"group#d3c9180ba074e3dbef5c0e4167ffcd335d9f2c13cf7965ea5226098a6901f1fc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d3c9180ba074e3dbef5c0e4167ffcd335d9f2c13cf7965ea5226098a6901f1fc","st":[58,1000,2],"unstructured":"no","targets":["method_input:state#/methods/state/args/additionalProperties"]},
"group#3df90cbf9d734b8ffc186c24c881aa2d2fb8c655da8654cebf2822f9168a8189":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_205","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"3df90cbf9d734b8ffc186c24c881aa2d2fb8c655da8654cebf2822f9168a8189","st":[57,570,3],"unstructured":"yes","targets":["method_input:state#/methods/state/args/properties/name"]},
"group#971a3446524f9b84fd17c36832135d61f120b15e2b2f4cb66b0343ed0186f9c0":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[20,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"971a3446524f9b84fd17c36832135d61f120b15e2b2f4cb66b0343ed0186f9c0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:state#/methods/state/returns"]},
"group#6982e77ec4e858cb66fedaa562d83b3789b8a37163067a044d0d65ac1700c2bd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6982e77ec4e858cb66fedaa562d83b3789b8a37163067a044d0d65ac1700c2bd","st":[58,1000,2],"unstructured":"no","targets":["method_result:state#/methods/state/returns/additionalProperties"]},
"group#cd878519fd6d8b3e3ea5ab5b8aa1049f88274d9a51331b2c6a93dcc4d06e6f4d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cd878519fd6d8b3e3ea5ab5b8aa1049f88274d9a51331b2c6a93dcc4d06e6f4d","st":[1,1000,3],"unstructured":"no","targets":["method_result:state#/methods/state/returns/properties/ephemeral"]},
"group#469b4ee5df2522dffed20d26af8fcfe25e1a6590feae6f6691f2025c510bf96c":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"469b4ee5df2522dffed20d26af8fcfe25e1a6590feae6f6691f2025c510bf96c","st":[26,940,3],"unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/image_fingerprint"]},
"group#5fdd00d31fe260cc5e8d47becf9610c75225a1ea25e98f3a93e9832504bd3413":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"5fdd00d31fe260cc5e8d47becf9610c75225a1ea25e98f3a93e9832504bd3413","st":[66,400,3],"unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/instance_type"]},
"group#faa70aacb5a4058bc3bf4a48c49d2139770e495eba644773e6d7e0f1610e70a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"faa70aacb5a4058bc3bf4a48c49d2139770e495eba644773e6d7e0f1610e70a1","st":[57,560,3],"unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/name"]},
"group#b4bd6606b4b6025b6853b1a6cb00130031ac0174bfcfbb0982202c8377e0845c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b4bd6606b4b6025b6853b1a6cb00130031ac0174bfcfbb0982202c8377e0845c","st":[64,960,1],"unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/status"]},
"group#7c13c5c99d7abfe79b9cdb15b630d2b264e16912e48a22e458048d7df844b2ce":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7c13c5c99d7abfe79b9cdb15b630d2b264e16912e48a22e458048d7df844b2ce","st":[30,770,3],"unstructured":"no","targets":["method_result:state#/methods/state/returns/properties/status_code"]}
}"####,
    }
}
// End source-owned Jev field context.

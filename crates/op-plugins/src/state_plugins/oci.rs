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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"17ed9c9850f686e0bb72f72e6ce034432f9db742038d9cf0b298a8853259e6d7","st":[71,1000,3],"unstructured":"yes","semantic_type_hint":"uri"} */ /// HTTPS OCI registry endpoint, for example `https://docker.io`.
    pub registry: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[50,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"361d56246e03d2bb74efb89aac5b2494f5de3395da7c6901bd0a62886c3d8b10","st":[57,900,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// OCI repository reference accepted by the registry, for example `library/alpine:3.22`.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bdfa2db521b17bae2bb2049da33db96b49c63b428ec9c00cbad3be3c8e267399","st":[57,620,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub name: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b00ad53084fa32ddad6a8c9508739c0a4e935b51194308630ec1513916f87b2","st":[64,960,1],"unstructured":"yes","semantic_type_hint":"status"} */ pub status: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13e394d8d738a76661b72bf3d05efd2479995f91961c970f7b46896af7ad3fe1","st":[30,730,3],"unstructured":"no","semantic_type_hint":"integer"} */ pub status_code: i64,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6e88d35c59f11c3b8c43ae6ef356a9faf3469f301d7e7f7a24ccd9690d30377","st":[19,300,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub instance_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e23023e2e30f3c587a2889d4e4c87119e4f601cc7bc94744ba1d41f2518917a3","st":[1,1000,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub ephemeral: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6be80b402d476c464fbcf60702805aacccd4a2578ff2673e575d1cf0fe206ec","st":[26,960,3],"unstructured":"yes","semantic_type_hint":"hash_digest"} */ pub image_fingerprint: Option<String>,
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
"group#17ed9c9850f686e0bb72f72e6ce034432f9db742038d9cf0b298a8853259e6d7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[20,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"17ed9c9850f686e0bb72f72e6ce034432f9db742038d9cf0b298a8853259e6d7","st":[71,1000,3],"unstructured":"yes","targets":["method_input:pull_image#/methods/pull_image/args/properties/registry"]},
"group#361d56246e03d2bb74efb89aac5b2494f5de3395da7c6901bd0a62886c3d8b10":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":820,"context":"infrastructure","ip":[50,950],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"361d56246e03d2bb74efb89aac5b2494f5de3395da7c6901bd0a62886c3d8b10","st":[57,900,3],"unstructured":"yes","targets":["method_input:pull_image#/methods/pull_image/args/properties/image"]},
"group#bdfa2db521b17bae2bb2049da33db96b49c63b428ec9c00cbad3be3c8e267399":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"infrastructure","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bdfa2db521b17bae2bb2049da33db96b49c63b428ec9c00cbad3be3c8e267399","st":[57,620,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/name","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/name","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/name","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/name"]},
"group#4b00ad53084fa32ddad6a8c9508739c0a4e935b51194308630ec1513916f87b2":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b00ad53084fa32ddad6a8c9508739c0a4e935b51194308630ec1513916f87b2","st":[64,960,1],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/status","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/status","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/status","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/status"]},
"group#13e394d8d738a76661b72bf3d05efd2479995f91961c970f7b46896af7ad3fe1":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[0,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13e394d8d738a76661b72bf3d05efd2479995f91961c970f7b46896af7ad3fe1","st":[30,730,3],"unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/status_code","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/status_code","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/status_code","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/status_code"]},
"group#e6e88d35c59f11c3b8c43ae6ef356a9faf3469f301d7e7f7a24ccd9690d30377":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[10,1000],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e6e88d35c59f11c3b8c43ae6ef356a9faf3469f301d7e7f7a24ccd9690d30377","st":[19,300,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/instance_type","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/instance_type"]},
"group#e23023e2e30f3c587a2889d4e4c87119e4f601cc7bc94744ba1d41f2518917a3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e23023e2e30f3c587a2889d4e4c87119e4f601cc7bc94744ba1d41f2518917a3","st":[1,1000,3],"unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/ephemeral","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/ephemeral"]},
"group#b6be80b402d476c464fbcf60702805aacccd4a2578ff2673e575d1cf0fe206ec":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"infrastructure","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6be80b402d476c464fbcf60702805aacccd4a2578ff2673e575d1cf0fe206ec","st":[26,960,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/properties/image_fingerprint","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/properties/image_fingerprint"]},
"group#1eff23994cb39da1c426fdffecb0536fc5b6be54b4d0b3b4aa83f041973998df":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1eff23994cb39da1c426fdffecb0536fc5b6be54b4d0b3b4aa83f041973998df","st":[66,350,3],"unstructured":"yes","targets":["state#/fields/instance_type"]},
"group#d602f13e2860299934199da9fe3c410e8a816ac89e5aadb2f08fc6368783fc83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"infrastructure","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d602f13e2860299934199da9fe3c410e8a816ac89e5aadb2f08fc6368783fc83","st":[70,360,3],"unstructured":"yes","targets":["state#/fields/provider"]},
"group#9b33e656b492141369e84b87ef6ce6c7a23dee00df99d1a6d57e8cdc17fb6c64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[60,940],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9b33e656b492141369e84b87ef6ce6c7a23dee00df99d1a6d57e8cdc17fb6c64","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:create#/methods/create/args"]},
"group#6831fe41767813afc54a97fa9403a10ed74b9a95464b9630fbb161939d6e86f2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6831fe41767813afc54a97fa9403a10ed74b9a95464b9630fbb161939d6e86f2","st":[58,1000,2],"unstructured":"no","targets":["method_input:create#/methods/create/args/additionalProperties"]},
"group#18046ec5621012d24509b3e405f1f32bcfbeb71cdc4a8490a06eeda807fe2e84":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[100,900],"pii":[430,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18046ec5621012d24509b3e405f1f32bcfbeb71cdc4a8490a06eeda807fe2e84","st":[35,950,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/env"]},
"group#c0c0f7b06eb83a120861cd450dbbb41c37a5b7189c8e0d29ed62f9bb842dc59b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"application_component","ip":[80,920],"pii":[420,580]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"c0c0f7b06eb83a120861cd450dbbb41c37a5b7189c8e0d29ed62f9bb842dc59b","st":[66,700,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/env/additionalProperties"]},
"group#c254a4af85c5868b0640a2a3384fddd6fd2244386f4726b0e3a0b9cc7266b17f":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_6503692f3df5e35bc13b229a_structured-v3_108","chunk_sha256":"19ca0a08a99e4056c3c2050d5986e758cefc447692c0b78e11e1b8552a99ad82","source_sha256":"1f15e846363c402a1d8bb231ad35e146cd7e7377cff4e17ed47ccedb2d56b3ba","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/yaml/NIST_SP800-172_rev3_catalog.yaml","version_id":"ver_6503692f3df5e35bc13b229a"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"c254a4af85c5868b0640a2a3384fddd6fd2244386f4726b0e3a0b9cc7266b17f","st":[1,1000,3],"unstructured":"no","targets":["method_input:create#/methods/create/args/properties/ephemeral"]},
"group#e10f7bb935c3b94e050d972a69040c358b3d069570edee245f029addd15895ae":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_ba951e7c040341878bafd2e3_structured-v3_86","chunk_sha256":"6b922567d32465d40eef072430d4ce147fbc0e9a5771c81508ad1294b596af14","source_sha256":"a13b8f7216312407c1532a0133ad003590377b907a570bf9a62b40a2011659e9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/catalogs/nist_800_53_resolved/catalog.json","version_id":"ver_ba951e7c040341878bafd2e3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":400,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e10f7bb935c3b94e050d972a69040c358b3d069570edee245f029addd15895ae","st":[57,530,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/image"]},
"group#7c7a61f477f64c6c308123a5162fd198c7b87bfe7d23e89a819c5cb3350d5d3e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[30,970],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7c7a61f477f64c6c308123a5162fd198c7b87bfe7d23e89a819c5cb3350d5d3e","st":[57,900,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/name"]},
"group#7638c7fe4fee74fa5722aff225fc5e10c3e4051ad5ee3b6a4b60134ed751cb88":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"7638c7fe4fee74fa5722aff225fc5e10c3e4051ad5ee3b6a4b60134ed751cb88","st":[1,1000,3],"unstructured":"no","targets":["method_input:create#/methods/create/args/properties/privileged"]},
"group#c480f6e5336d728a89f8ca71d68ca29015784cbe6de7470b379fe8023b0bc168":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_67d8d521f1c42022a51ebf05_structured-v3_4","chunk_sha256":"c8a301c90ec5c7fc720890a2a88e54b06552bcfa3eaa0675a75edde8e7ed049b","source_sha256":"f97d12f914f4be1a9de33251105a2367dc2c27e65393202a8e6039e151b97799","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/oscal/component-definitions/kubecon-storefront/component-definition.json","version_id":"ver_67d8d521f1c42022a51ebf05"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":520,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"c480f6e5336d728a89f8ca71d68ca29015784cbe6de7470b379fe8023b0bc168","st":[16,320,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/registry"]},
"group#ca773dac4cf4a166a50d81176ac277717b79b22b2b24b5481b0d727fad82dab3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[20,980],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ca773dac4cf4a166a50d81176ac277717b79b22b2b24b5481b0d727fad82dab3","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create#/methods/create/returns"]},
"group#18a5c36899da246b377936a648f11dc418726940ea14910aabe559332c6b195b":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"18a5c36899da246b377936a648f11dc418726940ea14910aabe559332c6b195b","st":[65,840,3],"unstructured":"unresolved","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput","method_result:start#/methods/start/returns/$defs/ContainerStateOutput"]},
"group#45d9ba1db21e8ce887870bc7c78a82abb8b094dc5f977a131329dbebc1b2b8f9":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_50","chunk_sha256":"f4a385bb790a0f1aeaea9e02c625dc3c5e754699b65fc0b0b495e71855a05a35","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"45d9ba1db21e8ce887870bc7c78a82abb8b094dc5f977a131329dbebc1b2b8f9","st":[58,1000,2],"unstructured":"no","targets":["method_result:create#/methods/create/returns/$defs/ContainerStateOutput/additionalProperties","method_result:kill#/methods/kill/returns/$defs/ContainerStateOutput/additionalProperties","method_result:run_container#/methods/run_container/returns/$defs/ContainerStateOutput/additionalProperties","method_result:start#/methods/start/returns/$defs/ContainerStateOutput/additionalProperties"]},
"group#cb3bcb987d3d11ce31572a0954441ef075422707b16ef826f5f142ea52d43e14":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cb3bcb987d3d11ce31572a0954441ef075422707b16ef826f5f142ea52d43e14","st":[58,1000,2],"unstructured":"no","targets":["method_result:create#/methods/create/returns/additionalProperties"]},
"group#4413ac4a46407c0b49938a158f43730828ccf35799224f492be3228f038a203a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4413ac4a46407c0b49938a158f43730828ccf35799224f492be3228f038a203a","st":[1,1000,3],"unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/changed"]},
"group#59c1f1a268d9e79cfff6950395be2b482120a7d1023efc0bf7a6adf7f30d9ed7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[30,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"59c1f1a268d9e79cfff6950395be2b482120a7d1023efc0bf7a6adf7f30d9ed7","st":[65,920,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/container"]},
"group#0c26f506a5c63a4fd8f44ff703f43778b7aff22032d78ea430dbf8433dab2098":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"infrastructure","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c26f506a5c63a4fd8f44ff703f43778b7aff22032d78ea430dbf8433dab2098","st":[59,1000,2],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/container/anyOf/0"]},
"group#9ebe058b04af64f5a4e69be69abb9874ced6cf03a5f6c4c7c93845cf925df887":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ebe058b04af64f5a4e69be69abb9874ced6cf03a5f6c4c7c93845cf925df887","st":[40,1000,2],"unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/container/anyOf/1"]},
"group#bae6676aa736513f77097913ac24e0e01b42199b91253d82e0379e35d4d7a65b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"bae6676aa736513f77097913ac24e0e01b42199b91253d82e0379e35d4d7a65b","st":[1,1000,3],"unstructured":"no","targets":["method_result:create#/methods/create/returns/properties/deleted"]},
"group#6b43a624ad2cd7cb81ff42b8fab152755195eb23db89d741af832caf858b5c50":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[20,980],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"6b43a624ad2cd7cb81ff42b8fab152755195eb23db89d741af832caf858b5c50","st":[57,820,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/name"]},
"group#30ae171ebe5c09480c782c4fb0b0659fbacc62a6118077cba07e1ed4a6f76c3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"30ae171ebe5c09480c782c4fb0b0659fbacc62a6118077cba07e1ed4a6f76c3c","st":[66,420,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/operation"]},
"group#43e7a20897a56a29a570facac7a4bfe3b3dd7a8580eaf4d1cf0a9bed4e2f08c2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43e7a20897a56a29a570facac7a4bfe3b3dd7a8580eaf4d1cf0a9bed4e2f08c2","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:delete#/methods/delete/args"]},
"group#b8070571e1e78907513670daac0c97fb2d8fbbf4fbb635225f21ddcfe2ff0569":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b8070571e1e78907513670daac0c97fb2d8fbbf4fbb635225f21ddcfe2ff0569","st":[58,1000,2],"unstructured":"no","targets":["method_input:delete#/methods/delete/args/additionalProperties"]},
"group#2a3701ea17935f4699eccfd4829ecad3c1a76cb7e72565dab6ab395b7d2aacb4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a3701ea17935f4699eccfd4829ecad3c1a76cb7e72565dab6ab395b7d2aacb4","st":[57,570,3],"unstructured":"yes","targets":["method_input:delete#/methods/delete/args/properties/name"]},
"group#61af83603e4b7fcaf07239b4a174aeeeda788042ac2aa72154e6df13dd0259f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"code_schema","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"61af83603e4b7fcaf07239b4a174aeeeda788042ac2aa72154e6df13dd0259f9","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:delete#/methods/delete/returns"]},
"group#0e122f6e0c846456dbdf80e7350da4c81e85fa78ca537898a56bf80774b59afa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e122f6e0c846456dbdf80e7350da4c81e85fa78ca537898a56bf80774b59afa","st":[58,1000,2],"unstructured":"no","targets":["method_result:delete#/methods/delete/returns/additionalProperties"]},
"group#ea0e100724e8dd0ba9febb4c4b6c172e77e00f2aef4da0a05fd195bd67c11f67":{"direct_pii":"no","domain":"storage","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_3501","chunk_sha256":"7aa003fcac804fcf4891db66bc87a9f43aa9d0b4466bf997ac7ade332d711ae0","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"ea0e100724e8dd0ba9febb4c4b6c172e77e00f2aef4da0a05fd195bd67c11f67","st":[1,1000,3],"unstructured":"no","targets":["method_result:delete#/methods/delete/returns/properties/deleted"]},
"group#9bd08734c247ead76b3ecb8988eb0c1827c2c9001db6fda352733508b954739f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9bd08734c247ead76b3ecb8988eb0c1827c2c9001db6fda352733508b954739f","st":[57,710,3],"unstructured":"yes","targets":["method_result:delete#/methods/delete/returns/properties/name"]},
"group#3ac682d21c2b5d5a760e17c27d830b32598a60a4ad19764e8290b15b8e5f4354":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"infrastructure","ip":[10,990],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3ac682d21c2b5d5a760e17c27d830b32598a60a4ad19764e8290b15b8e5f4354","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:kill#/methods/kill/args"]},
"group#f28d828276e4aa28b7d1c9436b7804875fa8a99d77f33fca8b2f5694c6311a8d":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f28d828276e4aa28b7d1c9436b7804875fa8a99d77f33fca8b2f5694c6311a8d","st":[70,350,3],"unstructured":"yes","targets":["method_input:kill#/methods/kill/args/$defs/KillSignal"]},
"group#205be69f8c620a0777a016b6b0a95048fb8cb9ccbd256e2e47e91b0cecf618e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"205be69f8c620a0777a016b6b0a95048fb8cb9ccbd256e2e47e91b0cecf618e1","st":[58,1000,2],"unstructured":"no","targets":["method_input:kill#/methods/kill/args/additionalProperties"]},
"group#31e554db31b20f1e806159ca696895f4330b6f02ec6172e05b8db54360b1fe20":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"infrastructure","ip":[10,990],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31e554db31b20f1e806159ca696895f4330b6f02ec6172e05b8db54360b1fe20","st":[57,900,3],"unstructured":"yes","targets":["method_input:kill#/methods/kill/args/properties/name"]},
"group#4d63c74236e666f725283317a64806e24fb102d739925969da5ff0c4d0f42786":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"infrastructure","ip":[10,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d63c74236e666f725283317a64806e24fb102d739925969da5ff0c4d0f42786","st":[70,500,3],"unstructured":"no","targets":["method_input:kill#/methods/kill/args/properties/signal"]},
"group#e82675a272adf029af1e3a54694a55bcdc2385be044b022a8c33be52598985e8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e82675a272adf029af1e3a54694a55bcdc2385be044b022a8c33be52598985e8","st":[59,1000,2],"unstructured":"unresolved","targets":["method_input:kill#/methods/kill/args/properties/signal/anyOf/0"]},
"group#365b3645c9f50f9f6efad9c430199ef64f7cc7fb57d5d932a53ac8bab387e43e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"365b3645c9f50f9f6efad9c430199ef64f7cc7fb57d5d932a53ac8bab387e43e","st":[40,1000,2],"unstructured":"no","targets":["method_input:kill#/methods/kill/args/properties/signal/anyOf/1"]},
"group#a371b167e8b34685b5907a801fa984c9e2a7b5f95edc1feebb6aed76be8d65c4":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[10,990],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a371b167e8b34685b5907a801fa984c9e2a7b5f95edc1feebb6aed76be8d65c4","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns"]},
"group#9534e90f59a75b937bb809e6a443aa0f0d4828311b4579f19afdeb468973c83c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9534e90f59a75b937bb809e6a443aa0f0d4828311b4579f19afdeb468973c83c","st":[58,1000,2],"unstructured":"no","targets":["method_result:kill#/methods/kill/returns/additionalProperties"]},
"group#12b95430f0352c153f0025a1933789135e6bc6ddcafe6f12e4f1aad0e20f065d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"12b95430f0352c153f0025a1933789135e6bc6ddcafe6f12e4f1aad0e20f065d","st":[1,1000,3],"unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/changed"]},
"group#11b058396aec0095ef0a559ff68439eb0fb168f0518ee58625ce6d9754b34e7e":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"infrastructure","ip":[10,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11b058396aec0095ef0a559ff68439eb0fb168f0518ee58625ce6d9754b34e7e","st":[65,670,3],"unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns/properties/container"]},
"group#904a0b84644aaec3f42b41fb258d47996b694c0d14b1c771d4f17ba49b0dca91":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,990],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"904a0b84644aaec3f42b41fb258d47996b694c0d14b1c771d4f17ba49b0dca91","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:kill#/methods/kill/returns/properties/container/anyOf/0"]},
"group#bf4a89224b468e9faf308b87c544ebee4d7d8b26974b59097dafbcc548ae62cb":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf4a89224b468e9faf308b87c544ebee4d7d8b26974b59097dafbcc548ae62cb","st":[40,1000,2],"unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/container/anyOf/1"]},
"group#33b29d87047429304112dcfc89ac7d2c27f8fd037d46bb8707e2f2f6e3aaf630":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1553","chunk_sha256":"b3738b9a7fa1e86044f4c20187efeb9f05bac47392486a8b7e39949e6b85eece","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":270,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"33b29d87047429304112dcfc89ac7d2c27f8fd037d46bb8707e2f2f6e3aaf630","st":[1,1000,3],"unstructured":"no","targets":["method_result:kill#/methods/kill/returns/properties/deleted"]},
"group#e4cd9c2b40506ebd424bbb230b36c20494150790eba1ef17b61757868d55c536":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"infrastructure","ip":[20,990],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4cd9c2b40506ebd424bbb230b36c20494150790eba1ef17b61757868d55c536","st":[57,890,3],"unstructured":"yes","targets":["method_result:kill#/methods/kill/returns/properties/name"]},
"group#e13f76ef5f138c4fd268145ed57609d88817a7e86cfeb8dd2177967bbdae14ac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"workflow_operation","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e13f76ef5f138c4fd268145ed57609d88817a7e86cfeb8dd2177967bbdae14ac","st":[4,280,3],"unstructured":"yes","targets":["method_result:kill#/methods/kill/returns/properties/operation"]},
"group#098f59c3a96e8b8928c4d5d744e3f709fa225bdb0891554f8d8d1923d217f897":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[30,970],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"098f59c3a96e8b8928c4d5d744e3f709fa225bdb0891554f8d8d1923d217f897","st":[65,1000,2],"unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args"]},
"group#7344e4ed31331384053b99758514b199ae0de3bcb6e413f1441183cbe84bcc73":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7344e4ed31331384053b99758514b199ae0de3bcb6e413f1441183cbe84bcc73","st":[58,1000,2],"unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args/additionalProperties"]},
"group#1d38807db5197d022c75a861231c53c53b041c5d22e2015b5ccfe5700d8587f1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"1d38807db5197d022c75a861231c53c53b041c5d22e2015b5ccfe5700d8587f1","st":[1,1000,3],"unstructured":"no","targets":["method_input:pull_image#/methods/pull_image/args/properties/auto_update"]},
"group#785c57baf504015e90394ef66419794bde26e3b76a0eb71f6b7532d7b3187ff8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"785c57baf504015e90394ef66419794bde26e3b76a0eb71f6b7532d7b3187ff8","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:pull_image#/methods/pull_image/returns"]},
"group#0ecec78c7b27d59adc213850af4568563f885c8f3c5b1ee4e086af2519cee2e1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0ecec78c7b27d59adc213850af4568563f885c8f3c5b1ee4e086af2519cee2e1","st":[58,1000,2],"unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/additionalProperties"]},
"group#d5b65314420d85cd2f9225751ae35da416653246d29a21a67b6850286b22b892":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5b65314420d85cd2f9225751ae35da416653246d29a21a67b6850286b22b892","st":[1,1000,3],"unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/properties/auto_update"]},
"group#d933689ed9c4c01ddb97c5e66bd61d10ab0307b84027101336c96f05fab93167":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"infrastructure","ip":[10,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d933689ed9c4c01ddb97c5e66bd61d10ab0307b84027101336c96f05fab93167","st":[1,1000,3],"unstructured":"no","targets":["method_result:pull_image#/methods/pull_image/returns/properties/cached"]},
"group#fc230f4fc7637f1452c779ad0fa3d180aa8d494ba4650fec1b2d0b4c615f1ba9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[30,980],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"fc230f4fc7637f1452c779ad0fa3d180aa8d494ba4650fec1b2d0b4c615f1ba9","st":[26,900,3],"unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/fingerprint"]},
"group#0621b8b458f79b6616ea3a675d80bef61e4b17088b58e15d42e2751d44c6f8c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[70,940],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0621b8b458f79b6616ea3a675d80bef61e4b17088b58e15d42e2751d44c6f8c6","st":[57,490,3],"unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/image"]},
"group#f99c3a177d4bdd321e6b56893e9842d95f98504a3f7eb88768a4bc565294ca7b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[20,980],"pii":[40,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f99c3a177d4bdd321e6b56893e9842d95f98504a3f7eb88768a4bc565294ca7b","st":[16,410,3],"unstructured":"yes","targets":["method_result:pull_image#/methods/pull_image/returns/properties/registry"]},
"group#99a7809ad3109a14918b9144c2059fd24797373dfcd4227e72729799bc0c8930":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"infrastructure","ip":[50,950],"pii":[300,700]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"99a7809ad3109a14918b9144c2059fd24797373dfcd4227e72729799bc0c8930","st":[65,1000,2],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args"]},
"group#c5380ef20f8438138065c183200d8ca5a11643ae8634258d10fb4fa331fb8432":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[30,970],"pii":[170,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c5380ef20f8438138065c183200d8ca5a11643ae8634258d10fb4fa331fb8432","st":[58,1000,2],"unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/additionalProperties"]},
"group#eb5a86bc84563356646e5d9016168ac2b75e28beb8bba917c3d62c3ee3499030":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[80,920],"pii":[480,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"eb5a86bc84563356646e5d9016168ac2b75e28beb8bba917c3d62c3ee3499030","st":[35,970,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/env"]},
"group#10efe8c5ac2a797e01f203a24fff16e10b45e32722207228ffbbb8aadc70a4fe":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[50,950],"pii":[510,510]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"10efe8c5ac2a797e01f203a24fff16e10b45e32722207228ffbbb8aadc70a4fe","st":[66,750,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/env/additionalProperties"]},
"group#45dc5f584d62d414c14ab82e608295495b7ab6bc6de6a4f38f019ab18b78fb2a":{"direct_pii":"no","domain":"compute","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1684","chunk_sha256":"e54b4a62514cf9d281154912982a0d6ee7dbf549eeabbc01f97ef31b7f29cc0b","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"45dc5f584d62d414c14ab82e608295495b7ab6bc6de6a4f38f019ab18b78fb2a","st":[1,1000,3],"unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/properties/ephemeral"]},
"group#db398f5ed20ca807b818ad74af1a27ae42d8a36daf013f8aeed18d57d7bfa7a7":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[40,960],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db398f5ed20ca807b818ad74af1a27ae42d8a36daf013f8aeed18d57d7bfa7a7","st":[57,570,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/image"]},
"group#c79d7dbe5d823c0359c70d8185a1cc92d47ca794e11de236d926ce25119bc5ad":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"infrastructure","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c79d7dbe5d823c0359c70d8185a1cc92d47ca794e11de236d926ce25119bc5ad","st":[57,860,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/name"]},
"group#074136f635bd606e086411c86280b87cb3ef2655e29ae7b213427b514bb24c7f":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"074136f635bd606e086411c86280b87cb3ef2655e29ae7b213427b514bb24c7f","st":[1,1000,3],"unstructured":"no","targets":["method_input:run_container#/methods/run_container/args/properties/privileged"]},
"group#9f2bc35cc7d634a92fc4ec2de2ef614b11cd13d62711c84aa60df07f0e82f68e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"infrastructure","ip":[30,970],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"9f2bc35cc7d634a92fc4ec2de2ef614b11cd13d62711c84aa60df07f0e82f68e","st":[16,360,3],"unstructured":"yes","targets":["method_input:run_container#/methods/run_container/args/properties/registry"]},
"group#ef90b392550b3df0b0404562eec544f8c181a5861b5327bd5a12cb5aa3f5e0a8":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"infrastructure","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef90b392550b3df0b0404562eec544f8c181a5861b5327bd5a12cb5aa3f5e0a8","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:run_container#/methods/run_container/returns"]},
"group#440064e28fba23287b454ff62004cd4b4a3b4487bce861cc87e23bccffab2a8f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"440064e28fba23287b454ff62004cd4b4a3b4487bce861cc87e23bccffab2a8f","st":[58,1000,2],"unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/additionalProperties"]},
"group#c4fba4061e4754dd13a3e2efeecf564dbe8964b0f4249ba5cc0ce6799e54777c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4fba4061e4754dd13a3e2efeecf564dbe8964b0f4249ba5cc0ce6799e54777c","st":[1,1000,3],"unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/changed"]},
"group#8649b306ff562ebc1b40fd74f1351f89b5e68ae4431e20606cce92b5a9bb1d0a":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"infrastructure","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8649b306ff562ebc1b40fd74f1351f89b5e68ae4431e20606cce92b5a9bb1d0a","st":[65,810,3],"unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/container"]},
"group#750891f4b77be946e26b3e894ab42a8805b65f3d5defef66d9fc45cbbaef3450":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"infrastructure","ip":[10,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"750891f4b77be946e26b3e894ab42a8805b65f3d5defef66d9fc45cbbaef3450","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:run_container#/methods/run_container/returns/properties/container/anyOf/0"]},
"group#269f28869acab97988d96e7994641f6a95ac5d1916d01a45078e0b91e21678b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"269f28869acab97988d96e7994641f6a95ac5d1916d01a45078e0b91e21678b7","st":[40,1000,2],"unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/container/anyOf/1"]},
"group#45d611a2d621f2a9c6bffcc606d115c0c041313d6ab9844abe2d32042c546ad5":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_da610c8e1689cfaee8c9e933_structured-v3_1553","chunk_sha256":"b3738b9a7fa1e86044f4c20187efeb9f05bac47392486a8b7e39949e6b85eece","source_sha256":"694a5a3ea7bf1f78af112f5634af33fca9c22f6044c2bc824565876e5126e893","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/nist.gov/SP800-172/rev3/json/NIST_SP800-172_rev3_catalog.json","version_id":"ver_da610c8e1689cfaee8c9e933"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":360,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"45d611a2d621f2a9c6bffcc606d115c0c041313d6ab9844abe2d32042c546ad5","st":[1,1000,3],"unstructured":"no","targets":["method_result:run_container#/methods/run_container/returns/properties/deleted"]},
"group#5f00d7eeeb4e06494b12a2e760b14e07b8321d4097f15b525dda4d981c23bc1d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"infrastructure","ip":[20,980],"pii":[130,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f00d7eeeb4e06494b12a2e760b14e07b8321d4097f15b525dda4d981c23bc1d","st":[57,550,3],"unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/name"]},
"group#0c3e3cc5f69ad516b6f5830fb7d21c3ab1157e4f208b7c36da3f59bd0eff7e2e":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_7127fcfe0d0b9496b42ee8b3_structured-v3_2","chunk_sha256":"064226132a8430b7708a2b6c3dbcebcf5396c71b5a914465a0ecc1faf5bd66d5","source_sha256":"23d00efbc83013aa12c2df1a8660f879a341fcc30c91deafbf77d20f529d0f7a","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-to-policy/3b29242c6313395278dc521426e5ed301a3a12c8/docs/end-to-end/out-vap/assessment-results.json","version_id":"ver_7127fcfe0d0b9496b42ee8b3"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":530,"context":"workflow_operation"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"0c3e3cc5f69ad516b6f5830fb7d21c3ab1157e4f208b7c36da3f59bd0eff7e2e","st":[70,400,3],"unstructured":"yes","targets":["method_result:run_container#/methods/run_container/returns/properties/operation"]},
"group#e55922c7765c6d8401d2a90f705c02c0e59852ef47f1a4af72aa4c21d4cb62b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[70,940],"pii":[140,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e55922c7765c6d8401d2a90f705c02c0e59852ef47f1a4af72aa4c21d4cb62b1","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:start#/methods/start/args"]},
"group#b0276dccce4781d62b9ee5ba0f36acb82e6b3900606251b97ee80a9e0717605f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[50,950],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0276dccce4781d62b9ee5ba0f36acb82e6b3900606251b97ee80a9e0717605f","st":[58,1000,2],"unstructured":"no","targets":["method_input:start#/methods/start/args/additionalProperties"]},
"group#f40f0202de8bba78ef4f18ef9fe0e8c93cf82790b827cc79618945dea1ff2389":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_205","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":580,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"f40f0202de8bba78ef4f18ef9fe0e8c93cf82790b827cc79618945dea1ff2389","st":[57,440,3],"unstructured":"yes","targets":["method_input:start#/methods/start/args/properties/name"]},
"group#958a977085f615beb323e8f93983b1848a0ff5b7197c42c27eab1a3b2f9cb74c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"code_schema","ip":[30,970],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"958a977085f615beb323e8f93983b1848a0ff5b7197c42c27eab1a3b2f9cb74c","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:start#/methods/start/returns"]},
"group#f238e8485d278530ffa9d3813bc02f9327c3c25b23f16bed6b4c1ac9a35e67d2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f238e8485d278530ffa9d3813bc02f9327c3c25b23f16bed6b4c1ac9a35e67d2","st":[58,1000,2],"unstructured":"no","targets":["method_result:start#/methods/start/returns/additionalProperties"]},
"group#be47f90921a55a59a92342fc87e948c6995a7a93c811cee2128070b363ece868":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"be47f90921a55a59a92342fc87e948c6995a7a93c811cee2128070b363ece868","st":[1,1000,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/changed"]},
"group#4975a74fe375ceed9db79ff065a3e1b0aa25eed7d1835594615b0d7e39443f15":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"infrastructure","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4975a74fe375ceed9db79ff065a3e1b0aa25eed7d1835594615b0d7e39443f15","st":[65,740,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/container"]},
"group#e5457be05f08a2f8fcda36f7b2bb987aa5d9d77f2bfa1c7d6c651dfbd780bc0b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[20,990],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e5457be05f08a2f8fcda36f7b2bb987aa5d9d77f2bfa1c7d6c651dfbd780bc0b","st":[59,1000,2],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/container/anyOf/0"]},
"group#50f27c6e874c9e190b6da2e920db0f8af8cbbc61b9c04ed689dc8668d490e3d2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50f27c6e874c9e190b6da2e920db0f8af8cbbc61b9c04ed689dc8668d490e3d2","st":[40,1000,2],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/container/anyOf/1"]},
"group#9b4c29e289d584a2b5a26c8a13b44ff7b8de3120d91ba33e2f546432f6e86c88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b4c29e289d584a2b5a26c8a13b44ff7b8de3120d91ba33e2f546432f6e86c88","st":[1,1000,3],"unstructured":"no","targets":["method_result:start#/methods/start/returns/properties/deleted"]},
"group#bab13bd571ffefc97a12d4917627878a9ac4efa01e88f929274e06b3ec3f3f48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"infrastructure","ip":[30,970],"pii":[250,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bab13bd571ffefc97a12d4917627878a9ac4efa01e88f929274e06b3ec3f3f48","st":[57,580,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/name"]},
"group#18aa7321994b22574a6aec83257674554045398c2280d69f59291c29d71a1d2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"workflow_operation","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"18aa7321994b22574a6aec83257674554045398c2280d69f59291c29d71a1d2d","st":[66,440,3],"unstructured":"yes","targets":["method_result:start#/methods/start/returns/properties/operation"]},
"group#23437c757323260adc3229f799998b2c86171b5d01754376b322e20c8ae794aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[50,950],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"23437c757323260adc3229f799998b2c86171b5d01754376b322e20c8ae794aa","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:state#/methods/state/args"]},
"group#0b1653880b9ddeddd3f3424e18a4b376893a05ff69650513cc13c085893f02b4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0b1653880b9ddeddd3f3424e18a4b376893a05ff69650513cc13c085893f02b4","st":[58,1000,2],"unstructured":"no","targets":["method_input:state#/methods/state/args/additionalProperties"]},
"group#4fc28e5e9a2811ecb62b6daf149473b51f26b13fcb93b3b0355373f6a0718974":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_205","chunk_sha256":"1299269ea94776efcdfb12941fbc444a687e582262e03760569ec1d192d19217","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":870,"context":"infrastructure"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"4fc28e5e9a2811ecb62b6daf149473b51f26b13fcb93b3b0355373f6a0718974","st":[57,570,3],"unstructured":"yes","targets":["method_input:state#/methods/state/args/properties/name"]},
"group#0942c629d9b63b8295027c6ada9b6add84c803f8304020fe665885364f3457e5":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"infrastructure","ip":[20,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0942c629d9b63b8295027c6ada9b6add84c803f8304020fe665885364f3457e5","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:state#/methods/state/returns"]},
"group#1ac31307d84b425f8051d93910bd79ee4dfb764c2d86457342561c5d5244850a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1ac31307d84b425f8051d93910bd79ee4dfb764c2d86457342561c5d5244850a","st":[58,1000,2],"unstructured":"no","targets":["method_result:state#/methods/state/returns/additionalProperties"]},
"group#e7aff5ae6736ff3c9d218527ffc8c20abb4357b31b348c887adc931e5c68e850":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"e7aff5ae6736ff3c9d218527ffc8c20abb4357b31b348c887adc931e5c68e850","st":[1,1000,3],"unstructured":"no","targets":["method_result:state#/methods/state/returns/properties/ephemeral"]},
"group#ea6b5ee9cea8565eb84128bf486fa248a7dc5f081dd07684693b5ef6221bed45":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"infrastructure","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"ea6b5ee9cea8565eb84128bf486fa248a7dc5f081dd07684693b5ef6221bed45","st":[26,940,3],"unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/image_fingerprint"]},
"group#cc6e2c9ed34765f1aa6beb68e2bf84471ef57a7364a64f02ab2f3f3ad3fcb5b3":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":870,"context":"infrastructure","ip":[10,990],"pii":[40,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"cc6e2c9ed34765f1aa6beb68e2bf84471ef57a7364a64f02ab2f3f3ad3fcb5b3","st":[66,400,3],"unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/instance_type"]},
"group#acab408b9c3b2f1eb26cdcb99201ad42affc5d5c468bce8fea7bf249aa47bb01":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"infrastructure","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acab408b9c3b2f1eb26cdcb99201ad42affc5d5c468bce8fea7bf249aa47bb01","st":[57,560,3],"unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/name"]},
"group#6506c0f8433e3466f4b11fd37475bb5d9bf3de362ad90a2d44f059242315637d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":830,"context":"infrastructure","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6506c0f8433e3466f4b11fd37475bb5d9bf3de362ad90a2d44f059242315637d","st":[64,960,1],"unstructured":"yes","targets":["method_result:state#/methods/state/returns/properties/status"]},
"group#639496d38a14ff9f10109f9ea14479e2d2b76e7e7ad6fe772369ff216cd5c452":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"infrastructure","ip":[0,1000],"pii":[10,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"639496d38a14ff9f10109f9ea14479e2d2b76e7e7ad6fe772369ff216cd5c452","st":[30,770,3],"unstructured":"no","targets":["method_result:state#/methods/state/returns/properties/status_code"]}
}"####,
    }
}
// End source-owned Jev field context.

//! The sealed contract for native media players on the owner's Linux
//! desktop (design §8). These declarations are the whole surface: six
//! typed operations, closed references and a closed error code. Nothing a
//! player exposes on its bus becomes a method, and no streamed-desktop
//! grant qualifies for any of them.

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::Result;
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue as Value;

pub const PLUGIN: &str = "media_player";
/// Inspection of the owner's native players.
pub const READ: &str = "cap.desktop.native.read@v1";
/// Effects on them. Never sufficient alone: an effect also needs [`READ`].
pub const CONTROL: &str = "cap.desktop.native.control@v1";
/// The most choices `list` returns. More is refused, never truncated.
pub const MAX_CHOICES: usize = 64;
/// Trusted label bounds, in UTF-8 bytes.
pub const MAX_LABEL_BYTES: usize = 128;

/// Every capability an operation needs, its declared one first. Discovery,
/// admission and egress all check this same list.
pub fn required_capabilities(method: &str) -> Option<&'static [&'static str]> {
    match method {
        "list" | "status" => Some(&[READ]),
        "pause" | "play" | "raise" | "launch" => Some(&[CONTROL, READ]),
        _ => None,
    }
}

/// Whether `granted` holds every capability a method declaring `primary`
/// needs. A native effect never passes on control alone, and no other
/// grant, a streamed desktop's included, stands in for either. Discovery,
/// admission and egress all ask this.
pub fn grants_admit(primary: &str, granted: impl Fn(&str) -> bool) -> bool {
    granted(primary) && (primary != CONTROL || granted(READ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LaunchKind {
    Launch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum InstanceKind {
    Instance,
}

/// An installed application that may be launched. Per association only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LaunchRef {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5de5ebd77f112cf97bded8a9829e37dc1dbb3292dc4e759ac595317056580d81","st":[19,900,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ pub kind: LaunchKind,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"82b8649bfa10ed0e994228988bb2a23560daca3224804f8338306280d77707f1","st":[24,750,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ #[serde(deserialize_with = "canonical_uuid")]
    #[schemars(with = "String", regex(pattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))]
    pub id: uuid::Uuid,
}

/// One running player instance. Per association only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstanceRef {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"65bd13e9797864d1e23bd8682218dc54b4389313426f4d22e5d1ef2eeb3a80c0","st":[19,900,3],"unstructured":"no","semantic_type_hint":"enum_discriminator"} */ pub kind: InstanceKind,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0d0eb1046dd05c7a743b5b08d1e09efe3ab3d5a92083aeedf6c2e52175976279","st":[24,750,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ #[serde(deserialize_with = "canonical_uuid")]
    #[schemars(with = "String", regex(pattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))]
    pub id: uuid::Uuid,
}

/// Canonical lowercase hyphenated UUIDs only.
fn canonical_uuid<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<uuid::Uuid, D::Error> {
    let text = String::deserialize(deserializer)?;
    let id = uuid::Uuid::parse_str(&text).map_err(serde::de::Error::custom)?;
    if id.to_string() != text {
        return Err(serde::de::Error::custom("reference is not a canonical UUID"));
    }
    Ok(id)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum Target {
    Launch(LaunchRef),
    Instance(InstanceRef),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Launch,
    Status,
    Pause,
    Play,
    Raise,
}

/// One permitted thing the user may pick, with only the actions it allows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Choice {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"7e4dc937ccf955302217379abadb1686cfe0bebced24e6f86617e0ce02577612","st":[66,800,3],"unstructured":"unresolved","semantic_type_hint":"text"} */ #[schemars(length(min = 1, max = 128))]
    pub label: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"aba972edd59bf0824bd9b5546dc2621eef7304c0ae89a5d53d8f6ed187aac9b2","st":[59,750,3],"unstructured":"no","semantic_type_hint":"schema_reference"} */ pub target: Target,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b26f3cf4d16cdd98bba8ba1ba9dae327e68d1ca2d6d03fbd4d650ff42f80f57d","st":[3,900,3],"unstructured":"no","semantic_type_hint":"collection"} */ #[schemars(length(min = 1, max = 4), extend("uniqueItems" = true))]
    pub actions: Vec<Action>,
}

impl Choice {
    pub fn validate(&self) -> Result<(), PlayerErrorCode> {
        let label_ok = !self.label.is_empty()
            && self.label.len() <= MAX_LABEL_BYTES
            && !self.label.chars().any(char::is_control);
        let mut seen = std::collections::HashSet::new();
        let distinct = self.actions.iter().all(|action| seen.insert(*action));
        let fits = match &self.target {
            Target::Launch(_) => self.actions == [Action::Launch],
            Target::Instance(_) => self
                .actions
                .iter()
                .all(|action| matches!(action, Action::Status | Action::Pause | Action::Play | Action::Raise)),
        };
        if label_ok && distinct && fits && !self.actions.is_empty() {
            Ok(())
        } else {
            Err(PlayerErrorCode::InvalidInput)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Playback {
    Playing,
    Paused,
    Stopped,
    Unknown,
}

/// What was observed. Flags reflect effective permission and peer support;
/// missing evidence never enables an action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlayerState {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"fdbe976cdd22e90d7e970c2deb7f5cd64125f013a3a25453e84db30630c27d70","st":[59,800,3],"unstructured":"no","semantic_type_hint":"schema_reference"} */ pub instance: InstanceRef,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e2eb74a67c7027f41d7a7cb5075df78b7f1179e5538401ca2cf2f7b5ce53fce2","st":[59,800,3],"unstructured":"no","semantic_type_hint":"schema_reference"} */ pub playback: Playback,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"51aab94245d5573efacec0f9af4d55ee3a0fa2c24b26b579f331e9f6029ec2af","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub can_control: bool,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"82063550f3484dc83c9778c324cc49c92bd6be35f1688ba21e12b903e67039e1","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub can_play: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a7c71895fb1caa803618243afbb621b575ef444f959eff5088e9f1330e0d5294","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub can_pause: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2d1fb4bc6a869deeb80371c10884a260cc7efd55159f322182793622e8a6cd61","st":[1,950,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub can_raise: bool,
}

impl PlayerState {
    /// No effect flag may be set without control.
    pub fn validate(&self) -> Result<(), PlayerErrorCode> {
        if !self.can_control && (self.can_play || self.can_pause || self.can_raise) {
            return Err(PlayerErrorCode::InvalidInput);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum PlayerErrorCode {
    #[error("invalid input")]
    InvalidInput,
    #[error("denied")]
    Denied,
    #[error("the desktop is unavailable")]
    DesktopUnavailable,
    #[error("another player operation is in progress")]
    Busy,
    #[error("unsupported")]
    Unsupported,
    #[error("no player is running")]
    NoActiveInstance,
    #[error("more than one player matches")]
    AmbiguousTarget,
    #[error("that player reference is no longer current")]
    StaleTarget,
    #[error("too many choices")]
    TooManyChoices,
    #[error("the player refused")]
    ProviderRejected,
    #[error("the outcome is unknown")]
    OutcomeUnknown,
}

/// No bus diagnostics or private arguments; correlation is the envelope's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlayerError {
    pub code: PlayerErrorCode,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListInput {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstanceInput {
    pub instance: InstanceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LaunchInput {
    pub application: LaunchRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListOutput {
    #[schemars(length(max = 64))]
    pub choices: Vec<Choice>,
}

impl ListOutput {
    /// Overflow is refused rather than masked; every choice must be valid
    /// and no reference may be offered twice.
    pub fn validate(&self) -> Result<(), PlayerErrorCode> {
        if self.choices.len() > MAX_CHOICES {
            return Err(PlayerErrorCode::TooManyChoices);
        }
        let mut targets = std::collections::HashSet::new();
        for choice in &self.choices {
            choice.validate()?;
            let id = match &choice.target {
                Target::Launch(reference) => reference.id,
                Target::Instance(reference) => reference.id,
            };
            if !targets.insert(id) {
                return Err(PlayerErrorCode::InvalidInput);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PlaybackDisposition {
    AlreadyRequestedState,
    Accepted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlaybackOutput {
    pub disposition: PlaybackDisposition,
    pub observed: PlayerState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AcceptedDisposition {
    Accepted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Activation {
    Observed,
    Unconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RaiseOutput {
    pub instance: InstanceRef,
    pub disposition: AcceptedDisposition,
    pub activation: Activation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LaunchedDisposition {
    Launched,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LaunchOutput {
    pub instance: InstanceRef,
    pub disposition: LaunchedDisposition,
}

/// Method-only plugin: no durable player state is kept anywhere.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MediaPlayerState {}

pub struct MediaPlayerPlugin;

pub fn media_player_schema() -> PluginSchema {
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        PLUGIN,
        "1.0.0",
        "Native media players on the owner's Linux desktop",
        &serde_json::to_value(schemars::schema_for!(MediaPlayerState)).unwrap(),
    );
    super::schemars_adapter::apply_state_defaults(
        &mut schema,
        &simd_json::serde::to_owned_value(&MediaPlayerState::default()).unwrap(),
    );
    let read = |name: &str, decl: op_state_store::MethodDecl| (name.to_string(), decl);
    for (name, decl) in [
        read("list", method_decl_from_schemars_with_output::<ListInput, ListOutput>(
            "list", SideEffect::Read, true, READ, "obs.software.native.player.list@v1")),
        read("status", method_decl_from_schemars_with_output::<InstanceInput, PlayerState>(
            "status", SideEffect::Read, true, READ, "obs.software.native.player.status@v1")),
        read("pause", method_decl_from_schemars_with_output::<InstanceInput, PlaybackOutput>(
            "pause", SideEffect::Mutation, true, CONTROL, "mut.software.native.player.pause@v1")),
        read("play", method_decl_from_schemars_with_output::<InstanceInput, PlaybackOutput>(
            "play", SideEffect::Mutation, true, CONTROL, "mut.software.native.player.play@v1")),
        read("raise", method_decl_from_schemars_with_output::<InstanceInput, RaiseOutput>(
            "raise", SideEffect::Mutation, false, CONTROL, "mut.software.native.player.raise@v1")),
        read("launch", method_decl_from_schemars_with_output::<LaunchInput, LaunchOutput>(
            "launch", SideEffect::Mutation, false, CONTROL, "mut.software.native.player.launch@v1")),
    ] {
        schema.methods.insert(name, decl);
    }
    for (id, description) in [
        (READ, "Grants: inspection of the owner's native players."),
        (CONTROL, "Grants: native player effects, together with inspection."),
    ] {
        schema.capabilities.insert(
            id.to_string(),
            CapabilityDecl { id: id.to_string(), description: description.to_string() },
        );
    }
    schema
}

#[async_trait]
impl StatePlugin for MediaPlayerPlugin {
    fn name(&self) -> &str {
        PLUGIN
    }

    fn version(&self) -> &str {
        "1.0.0"
    }

    fn schema(&self) -> Option<PluginSchema> {
        Some(media_player_schema())
    }

    async fn calculate_diff(&self, _current: &Value, _desired: &Value) -> Result<StateDiff> {
        anyhow::bail!("media players keep no durable state")
    }

    async fn apply_state(&self, _diff: &StateDiff) -> Result<ApplyResult> {
        anyhow::bail!("media players are reached only through their typed operations")
    }

    async fn verify_state(&self, _desired: &Value) -> Result<bool> {
        anyhow::bail!("media players keep no durable state to verify")
    }

    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        anyhow::bail!("media players have no checkpoint surface")
    }

    async fn rollback(&self, _checkpoint: &Checkpoint) -> Result<()> {
        anyhow::bail!("media players have no rollback surface")
    }

    fn capabilities(&self) -> PluginCapabilities {
        PluginCapabilities {
            supports_rollback: false,
            supports_checkpoints: false,
            supports_verification: false,
            atomic_operations: false,
        }
    }
}

inventory::submit! {
    crate::default_registry::PluginReg::new(PLUGIN, |_ctx| std::sync::Arc::new(MediaPlayerPlugin))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn instance() -> InstanceRef {
        InstanceRef { kind: InstanceKind::Instance, id: uuid::Uuid::new_v4() }
    }

    #[test]
    fn exactly_six_operations_with_both_grants_for_effects() {
        let schema = media_player_schema();
        let mut methods: Vec<_> = schema.methods.keys().cloned().collect();
        methods.sort();
        assert_eq!(methods, ["launch", "list", "pause", "play", "raise", "status"]);
        for (name, decl) in &schema.methods {
            let required = required_capabilities(name).unwrap();
            assert_eq!(decl.required_capability.as_deref(), Some(required[0]));
            if decl.side_effect == SideEffect::Mutation {
                assert_eq!(required, [CONTROL, READ]);
            } else {
                assert_eq!(required, [READ]);
            }
            assert!(!required.iter().any(|capability| capability.contains("browser_desktop")));
        }
        assert!(required_capabilities("open_uri").is_none());
    }

    #[test]
    fn an_effect_needs_both_grants_and_nothing_stands_in() {
        let both = |capability: &str| capability == READ || capability == CONTROL;
        assert!(grants_admit(CONTROL, both));
        assert!(grants_admit(READ, both));
        // Control without read, and read alone for an effect.
        assert!(!grants_admit(CONTROL, |capability| capability == CONTROL));
        assert!(!grants_admit(CONTROL, |capability| capability == READ));
        // A streamed desktop's grants never qualify.
        let streamed = |capability: &str| capability.starts_with("cap.desktop.stream") || capability.starts_with("cap.browser");
        assert!(!grants_admit(READ, streamed));
        assert!(!grants_admit(CONTROL, streamed));
    }

    #[test]
    fn references_and_inputs_are_closed() {
        let id = uuid::Uuid::new_v4();
        let launch: LaunchRef = serde_json::from_value(json!({"kind": "launch", "id": id})).unwrap();
        assert_eq!(launch.id, id);
        for bad in [
            json!({"kind": "instance", "id": id}),
            json!({"kind": "launch", "id": "not-a-uuid"}),
            json!({"kind": "launch", "id": id.to_string().to_uppercase()}),
            json!({"kind": "launch", "id": id, "path": "/usr/bin/x"}),
        ] {
            assert!(serde_json::from_value::<LaunchRef>(bad).is_err());
        }
        assert!(serde_json::from_value::<LaunchInput>(json!({"application": {"kind": "instance", "id": id}})).is_err());
        assert!(serde_json::from_value::<InstanceInput>(json!({"instance": {"kind": "instance", "id": id}, "command": "x"})).is_err());
        assert!(serde_json::from_value::<ListInput>(json!({"filter": "x"})).is_err());
        assert!(serde_json::from_value::<PlayerError>(json!({"code": "dbus_error"})).is_err());
    }

    #[test]
    fn choices_are_bounded_and_honest() {
        let choice = |label: &str, target: Target, actions: Vec<Action>| Choice { label: label.into(), target, actions };
        let launch = Target::Launch(LaunchRef { kind: LaunchKind::Launch, id: uuid::Uuid::new_v4() });
        assert!(choice("Player", launch.clone(), vec![Action::Launch]).validate().is_ok());
        assert!(choice("Player", launch.clone(), vec![Action::Play]).validate().is_err());
        assert!(choice("", launch.clone(), vec![Action::Launch]).validate().is_err());
        assert!(choice(&"a".repeat(129), launch.clone(), vec![Action::Launch]).validate().is_err());
        assert!(choice("bad\nlabel", launch, vec![Action::Launch]).validate().is_err());
        let running = Target::Instance(instance());
        assert!(choice("Player", running.clone(), vec![Action::Play, Action::Play]).validate().is_err());
        assert!(choice("Player", running.clone(), vec![Action::Launch]).validate().is_err());
        assert!(choice("Player", running, vec![Action::Status, Action::Pause]).validate().is_ok());
        let many = |count: usize| ListOutput {
            choices: (0..count)
                .map(|_| choice("Player", Target::Instance(instance()), vec![Action::Status]))
                .collect(),
        };
        assert!(many(MAX_CHOICES).validate().is_ok());
        assert_eq!(many(MAX_CHOICES + 1).validate(), Err(PlayerErrorCode::TooManyChoices));
        let state = PlayerState {
            instance: instance(), playback: Playback::Unknown,
            can_control: false, can_play: true, can_pause: false, can_raise: false,
        };
        assert!(state.validate().is_err());
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "media_player",
        contract_sha256: "a637231b18bb108a6d0b2d91c2fd0ea370b2c69628e7284318586062e5646c39",
        annotations_json: r####"{
"group#5de5ebd77f112cf97bded8a9829e37dc1dbb3292dc4e759ac595317056580d81":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5de5ebd77f112cf97bded8a9829e37dc1dbb3292dc4e759ac595317056580d81","st":[19,900,3],"unstructured":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/kind","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/kind"]},
"group#82b8649bfa10ed0e994228988bb2a23560daca3224804f8338306280d77707f1":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"82b8649bfa10ed0e994228988bb2a23560daca3224804f8338306280d77707f1","st":[24,750,3],"unstructured":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/id","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/id"]},
"group#65bd13e9797864d1e23bd8682218dc54b4389313426f4d22e5d1ef2eeb3a80c0":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"65bd13e9797864d1e23bd8682218dc54b4389313426f4d22e5d1ef2eeb3a80c0","st":[19,900,3],"unstructured":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/kind","method_input:play#/methods/play/args/$defs/InstanceRef/properties/kind","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/kind","method_input:status#/methods/status/args/$defs/InstanceRef/properties/kind","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/kind","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/kind","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/kind","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/kind","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/kind","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/kind"]},
"group#0d0eb1046dd05c7a743b5b08d1e09efe3ab3d5a92083aeedf6c2e52175976279":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"0d0eb1046dd05c7a743b5b08d1e09efe3ab3d5a92083aeedf6c2e52175976279","st":[24,750,3],"unstructured":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/id","method_input:play#/methods/play/args/$defs/InstanceRef/properties/id","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/id","method_input:status#/methods/status/args/$defs/InstanceRef/properties/id","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/id","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/id","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/id","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/id","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/id","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/id"]},
"group#7e4dc937ccf955302217379abadb1686cfe0bebced24e6f86617e0ce02577612":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"7e4dc937ccf955302217379abadb1686cfe0bebced24e6f86617e0ce02577612","st":[66,800,3],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/label"]},
"group#aba972edd59bf0824bd9b5546dc2621eef7304c0ae89a5d53d8f6ed187aac9b2":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"aba972edd59bf0824bd9b5546dc2621eef7304c0ae89a5d53d8f6ed187aac9b2","st":[59,750,3],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/target"]},
"group#b26f3cf4d16cdd98bba8ba1ba9dae327e68d1ca2d6d03fbd4d650ff42f80f57d":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"b26f3cf4d16cdd98bba8ba1ba9dae327e68d1ca2d6d03fbd4d650ff42f80f57d","st":[3,900,3],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions"]},
"group#fdbe976cdd22e90d7e970c2deb7f5cd64125f013a3a25453e84db30630c27d70":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"fdbe976cdd22e90d7e970c2deb7f5cd64125f013a3a25453e84db30630c27d70","st":[59,800,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/instance","method_result:play#/methods/play/returns/$defs/PlayerState/properties/instance"]},
"group#e2eb74a67c7027f41d7a7cb5075df78b7f1179e5538401ca2cf2f7b5ce53fce2":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"e2eb74a67c7027f41d7a7cb5075df78b7f1179e5538401ca2cf2f7b5ce53fce2","st":[59,800,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/playback","method_result:play#/methods/play/returns/$defs/PlayerState/properties/playback"]},
"group#51aab94245d5573efacec0f9af4d55ee3a0fa2c24b26b579f331e9f6029ec2af":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"51aab94245d5573efacec0f9af4d55ee3a0fa2c24b26b579f331e9f6029ec2af","st":[1,950,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_control","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_control"]},
"group#82063550f3484dc83c9778c324cc49c92bd6be35f1688ba21e12b903e67039e1":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"82063550f3484dc83c9778c324cc49c92bd6be35f1688ba21e12b903e67039e1","st":[1,950,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_play","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_play"]},
"group#a7c71895fb1caa803618243afbb621b575ef444f959eff5088e9f1330e0d5294":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"a7c71895fb1caa803618243afbb621b575ef444f959eff5088e9f1330e0d5294","st":[1,950,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_pause","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_pause"]},
"group#2d1fb4bc6a869deeb80371c10884a260cc7efd55159f322182793622e8a6cd61":{"direct_pii":"unresolved","domain":"compute","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2d1fb4bc6a869deeb80371c10884a260cc7efd55159f322182793622e8a6cd61","st":[1,950,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_raise","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_raise"]},
"group#eb991a5099c36b71a4a7e54f0ae237db4326d7a0227010c8cb6812a64651661e":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eb991a5099c36b71a4a7e54f0ae237db4326d7a0227010c8cb6812a64651661e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:launch#/methods/launch/args"]},
"group#3df1c8baa233ed73ff00f4ef762577994e45574aaf6bd4f460cf93bfe0aa2ec8":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"3df1c8baa233ed73ff00f4ef762577994e45574aaf6bd4f460cf93bfe0aa2ec8","st":[19,850,3],"unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/$defs/LaunchKind","method_result:list#/methods/list/returns/$defs/LaunchKind"]},
"group#4182fe7d2755337b44494348fab3094e0cdc8facd357ad859672651088a447d5":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"4182fe7d2755337b44494348fab3094e0cdc8facd357ad859672651088a447d5","st":[65,800,3],"unstructured":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef","method_result:list#/methods/list/returns/$defs/LaunchRef"]},
"group#7273de0366821645dbbf9ee7486ab46ae6679fdd4985821d55cb193ed2c8088e":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"7273de0366821645dbbf9ee7486ab46ae6679fdd4985821d55cb193ed2c8088e","st":[58,1000,2],"unstructured":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/additionalProperties","method_result:list#/methods/list/returns/$defs/LaunchRef/additionalProperties"]},
"group#c1d43a9634cbd4f4ab03c714ebca62b121988bda22166997f971a6aba888ef18":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"c1d43a9634cbd4f4ab03c714ebca62b121988bda22166997f971a6aba888ef18","st":[58,1000,2],"unstructured":"no","targets":["method_input:launch#/methods/launch/args/additionalProperties"]},
"group#b00a7a5b324a5babcf44981a6e17d0dbb5709d611417418e562689749bff8517":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b00a7a5b324a5babcf44981a6e17d0dbb5709d611417418e562689749bff8517","st":[65,750,3],"unstructured":"no","targets":["method_input:launch#/methods/launch/args/properties/application"]},
"group#134a969aa51e0b865bccc6335dd113f58fe467905f12c19bbcb2d58ff20dc037":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"134a969aa51e0b865bccc6335dd113f58fe467905f12c19bbcb2d58ff20dc037","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:launch#/methods/launch/returns"]},
"group#e7bbea2915d0daadab5300aaf36538ef3d2d47c971426357b4d885cafece382c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e7bbea2915d0daadab5300aaf36538ef3d2d47c971426357b4d885cafece382c","st":[19,800,3],"unstructured":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceKind","method_input:play#/methods/play/args/$defs/InstanceKind","method_input:raise#/methods/raise/args/$defs/InstanceKind","method_input:status#/methods/status/args/$defs/InstanceKind","method_result:launch#/methods/launch/returns/$defs/InstanceKind","method_result:list#/methods/list/returns/$defs/InstanceKind","method_result:pause#/methods/pause/returns/$defs/InstanceKind","method_result:play#/methods/play/returns/$defs/InstanceKind","method_result:raise#/methods/raise/returns/$defs/InstanceKind","method_result:status#/methods/status/returns/$defs/InstanceKind"]},
"group#88a592aa6198842ae5a273acd55d1c24a1236d5c9d0a435d64ae38bd32d04086":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"88a592aa6198842ae5a273acd55d1c24a1236d5c9d0a435d64ae38bd32d04086","st":[65,800,3],"unstructured":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef","method_input:play#/methods/play/args/$defs/InstanceRef","method_input:raise#/methods/raise/args/$defs/InstanceRef","method_input:status#/methods/status/args/$defs/InstanceRef","method_result:launch#/methods/launch/returns/$defs/InstanceRef","method_result:list#/methods/list/returns/$defs/InstanceRef","method_result:pause#/methods/pause/returns/$defs/InstanceRef","method_result:play#/methods/play/returns/$defs/InstanceRef","method_result:raise#/methods/raise/returns/$defs/InstanceRef","method_result:status#/methods/status/returns/$defs/InstanceRef"]},
"group#bd57cf824a39c1d444d23d05d8be2619dc51f209f29fed5d6570b9b949524e23":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bd57cf824a39c1d444d23d05d8be2619dc51f209f29fed5d6570b9b949524e23","st":[58,1000,2],"unstructured":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/additionalProperties","method_input:play#/methods/play/args/$defs/InstanceRef/additionalProperties","method_input:raise#/methods/raise/args/$defs/InstanceRef/additionalProperties","method_input:status#/methods/status/args/$defs/InstanceRef/additionalProperties","method_result:launch#/methods/launch/returns/$defs/InstanceRef/additionalProperties","method_result:list#/methods/list/returns/$defs/InstanceRef/additionalProperties","method_result:pause#/methods/pause/returns/$defs/InstanceRef/additionalProperties","method_result:play#/methods/play/returns/$defs/InstanceRef/additionalProperties","method_result:raise#/methods/raise/returns/$defs/InstanceRef/additionalProperties","method_result:status#/methods/status/returns/$defs/InstanceRef/additionalProperties"]},
"group#4880d23e89ce1cde42f21a2ca6ba4d1ca0528b918d5953a5a61193992163eeea":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4880d23e89ce1cde42f21a2ca6ba4d1ca0528b918d5953a5a61193992163eeea","st":[64,850,3],"unstructured":"no","targets":["method_result:launch#/methods/launch/returns/$defs/LaunchedDisposition"]},
"group#b7d162226bfe73bb9e2ad6e7766916ba445fa5e5593d6177e3946d4d4b574429":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b7d162226bfe73bb9e2ad6e7766916ba445fa5e5593d6177e3946d4d4b574429","st":[58,1000,2],"unstructured":"no","targets":["method_result:launch#/methods/launch/returns/additionalProperties"]},
"group#cd547c7f475035b2ca1116b6e6e6dfad1964f42ba9062276a24e7c3f72619cb1":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cd547c7f475035b2ca1116b6e6e6dfad1964f42ba9062276a24e7c3f72619cb1","st":[64,850,3],"unstructured":"no","targets":["method_result:launch#/methods/launch/returns/properties/disposition"]},
"group#cdb1364e9bbff78c55bff4e4bf327d059e8ad20e60724f3063aa7882b69e9f22":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"cdb1364e9bbff78c55bff4e4bf327d059e8ad20e60724f3063aa7882b69e9f22","st":[65,800,3],"unstructured":"no","targets":["method_result:launch#/methods/launch/returns/properties/instance"]},
"group#ff0c85fb1b104411a1f427b202779f2a8d1602be30bfd1f0b3e35ab0c1507cba":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ff0c85fb1b104411a1f427b202779f2a8d1602be30bfd1f0b3e35ab0c1507cba","st":[65,1000,2],"unstructured":"no","targets":["method_input:list#/methods/list/args"]},
"group#ee4e869b56ae859f81c758ada4b2868c82d2101a065ee3ba10a9876844a32b56":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ee4e869b56ae859f81c758ada4b2868c82d2101a065ee3ba10a9876844a32b56","st":[58,1000,2],"unstructured":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
"group#8595bb367dc1454e2566c6627713af019c9846dfcedd413b434cb96819919841":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8595bb367dc1454e2566c6627713af019c9846dfcedd413b434cb96819919841","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns"]},
"group#0bd2bd67c22ef7cc8abb7f0f7f672222ead1df4199920fd12974a323330bd11e":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"0bd2bd67c22ef7cc8abb7f0f7f672222ead1df4199920fd12974a323330bd11e","st":[19,850,3],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Action"]},
"group#27d207da26d233cbd940f71fef9bb4dd451ccbfc8e28b8038d444292c2252d6f":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"27d207da26d233cbd940f71fef9bb4dd451ccbfc8e28b8038d444292c2252d6f","st":[65,800,3],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice"]},
"group#a4ee642c51ee96b85e048aa2e6379d21915a425bb22d88b2f7f6039097facd33":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"a4ee642c51ee96b85e048aa2e6379d21915a425bb22d88b2f7f6039097facd33","st":[58,1000,2],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/additionalProperties"]},
"group#b4f09db51cba41be5d92d4428b1ea399eab69adebea429e872ba9c05c9441ab6":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"b4f09db51cba41be5d92d4428b1ea399eab69adebea429e872ba9c05c9441ab6","st":[59,1000,2],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions/items"]},
"group#1549efaa48c135d839c0e6591b185acf86471a823122aa6827230ca8755b4047":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1549efaa48c135d839c0e6591b185acf86471a823122aa6827230ca8755b4047","st":[58,800,3],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Target"]},
"group#fa96e1bea059760541580a03215ea3aa65c366280c7f8da9727c4818fd019333":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa96e1bea059760541580a03215ea3aa65c366280c7f8da9727c4818fd019333","st":[59,1000,2],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/0"]},
"group#2c73f758bc3d168956d5e70b0323b68c057e17b0d6674317373f4244b8839ff6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c73f758bc3d168956d5e70b0323b68c057e17b0d6674317373f4244b8839ff6","st":[59,1000,2],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/1"]},
"group#15cd7863143a385c99867cd6ca509d768567e92b19b5f33708a1fc385dc95ce3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15cd7863143a385c99867cd6ca509d768567e92b19b5f33708a1fc385dc95ce3","st":[58,1000,2],"unstructured":"no","targets":["method_result:list#/methods/list/returns/additionalProperties"]},
"group#7c89b723db2fc3bcf8f85fd5f3df6c7b993e3cc51fab83743443adb9259459fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c89b723db2fc3bcf8f85fd5f3df6c7b993e3cc51fab83743443adb9259459fd","st":[3,900,3],"unstructured":"no","targets":["method_result:list#/methods/list/returns/properties/choices"]},
"group#e8c4be9674c2e747680f8a9445fdd1044d5d73dfd66c47562abe5d4964141776":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e8c4be9674c2e747680f8a9445fdd1044d5d73dfd66c47562abe5d4964141776","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/properties/choices/items"]},
"group#41dfd09b2cc1ab692db529416133f0f05a2ef0080564b41f9dc3d3fbd372d122":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"41dfd09b2cc1ab692db529416133f0f05a2ef0080564b41f9dc3d3fbd372d122","st":[65,1000,2],"unstructured":"no","targets":["method_input:pause#/methods/pause/args"]},
"group#645e9f032145e9e5bbe5aed311c093f29f1e0bd4181ef28df14838cce45dcaa0":{"direct_pii":"no","domain":"other","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"645e9f032145e9e5bbe5aed311c093f29f1e0bd4181ef28df14838cce45dcaa0","st":[58,1000,2],"unstructured":"no","targets":["method_input:pause#/methods/pause/args/additionalProperties"]},
"group#255d84bdb16eb90400a449085d3033e77e4618dd230163cb6e4dba1c8cb7c9cd":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"255d84bdb16eb90400a449085d3033e77e4618dd230163cb6e4dba1c8cb7c9cd","st":[65,800,3],"unstructured":"no","targets":["method_input:pause#/methods/pause/args/properties/instance"]},
"group#a25c9d6bc6b540e6de629412f8d87623804f719083471cd0e7f5fea56b78d95e":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a25c9d6bc6b540e6de629412f8d87623804f719083471cd0e7f5fea56b78d95e","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns"]},
"group#27f45c12657b2b34fbae4f6daa2030e909e552e1c6ff21a777f29b42acd76d45":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"27f45c12657b2b34fbae4f6daa2030e909e552e1c6ff21a777f29b42acd76d45","st":[64,850,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/Playback","method_result:play#/methods/play/returns/$defs/Playback","method_result:status#/methods/status/returns/$defs/Playback"]},
"group#e4d91053b878e2818ef6ca796f4635c85a98122977483c26e8d5287d042e9b26":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4d91053b878e2818ef6ca796f4635c85a98122977483c26e8d5287d042e9b26","st":[64,850,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlaybackDisposition","method_result:play#/methods/play/returns/$defs/PlaybackDisposition"]},
"group#8e4d5d94e1cf82a588c39bc518385067e6d4be430cfcf8963c9bc748327b130d":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"8e4d5d94e1cf82a588c39bc518385067e6d4be430cfcf8963c9bc748327b130d","st":[65,800,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState","method_result:play#/methods/play/returns/$defs/PlayerState"]},
"group#964248819b7ea834b32a71a3883d31f327273408bef3282c9c5c579789046981":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"964248819b7ea834b32a71a3883d31f327273408bef3282c9c5c579789046981","st":[58,1000,2],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/additionalProperties","method_result:play#/methods/play/returns/$defs/PlayerState/additionalProperties"]},
"group#f7ea7fbe2d9b3880a8973bb9f47abacf0c84319f2cd0f8b9d16300d4deee0593":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"f7ea7fbe2d9b3880a8973bb9f47abacf0c84319f2cd0f8b9d16300d4deee0593","st":[58,1000,2],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/additionalProperties"]},
"group#9b212afb5fe3a04da862c0364f5927135e395253619a0702d71922599b9d550d":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9b212afb5fe3a04da862c0364f5927135e395253619a0702d71922599b9d550d","st":[64,850,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/properties/disposition"]},
"group#0997b2fa3e4601aac2830a96d4793d42d0f5377877e308c96a3ed7fe1a745fa5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0997b2fa3e4601aac2830a96d4793d42d0f5377877e308c96a3ed7fe1a745fa5","st":[65,800,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/properties/observed"]},
"group#d5dce4df67450255714acc99ff98a4e87ee093d2ac29f13999f45fca9fb407af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d5dce4df67450255714acc99ff98a4e87ee093d2ac29f13999f45fca9fb407af","st":[65,1000,2],"unstructured":"no","targets":["method_input:play#/methods/play/args"]},
"group#092a7689a3d25dc31961edd220a98f03490f51fa693f1a127b9694712cef6364":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"092a7689a3d25dc31961edd220a98f03490f51fa693f1a127b9694712cef6364","st":[58,1000,2],"unstructured":"no","targets":["method_input:play#/methods/play/args/additionalProperties"]},
"group#ea5197b32eed743b7cfbe6c9302de106aefeb943c5672b9f1526a09d3455a64c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"ea5197b32eed743b7cfbe6c9302de106aefeb943c5672b9f1526a09d3455a64c","st":[65,800,3],"unstructured":"no","targets":["method_input:play#/methods/play/args/properties/instance"]},
"group#70e0a72f04cc88c62ac329bb67c2ddb9b29da9cf6e19756916392cabc3cb1ead":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"70e0a72f04cc88c62ac329bb67c2ddb9b29da9cf6e19756916392cabc3cb1ead","st":[65,1000,2],"unstructured":"no","targets":["method_result:play#/methods/play/returns"]},
"group#03b984f12edf35d0cb239b0844b8075a97f0109f1c3eaaa01a0c7599c915d6e4":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"03b984f12edf35d0cb239b0844b8075a97f0109f1c3eaaa01a0c7599c915d6e4","st":[58,1000,2],"unstructured":"no","targets":["method_result:play#/methods/play/returns/additionalProperties"]},
"group#64f96b2e592c8400167d1975d5447600099ef261abb67143e919eb4b5d64d53d":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"outcome","source_fingerprint":"64f96b2e592c8400167d1975d5447600099ef261abb67143e919eb4b5d64d53d","st":[64,750,3],"unstructured":"no","targets":["method_result:play#/methods/play/returns/properties/disposition"]},
"group#18e1d437d566f0b3ddba0c65f8d44ec00aae5898f91d35995779d73fe000e0c2":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"18e1d437d566f0b3ddba0c65f8d44ec00aae5898f91d35995779d73fe000e0c2","st":[65,700,3],"unstructured":"no","targets":["method_result:play#/methods/play/returns/properties/observed"]},
"group#fd335b58bbb4df5a3a9b0e4af571154339da6a665ec7a98284eabf9e127fd017":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fd335b58bbb4df5a3a9b0e4af571154339da6a665ec7a98284eabf9e127fd017","st":[65,1000,2],"unstructured":"no","targets":["method_input:raise#/methods/raise/args"]},
"group#e084c374606d9c7411c98f6d0c6a6b72d8264211003cd94fb2a0c849f486b4bf":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_234957b91528e9e80d561836_structured-v3_3","chunk_sha256":"dc6846c0ae591127a15997888a555b768a40924b189e904e906857f161a6840a","source_sha256":"dee0eb55c0ebab7d00dd39a38557ae335f1f2e3745497f5cf3b6a9d46227f7e4","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/ra/ra-2.md","version_id":"ver_234957b91528e9e80d561836"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"e084c374606d9c7411c98f6d0c6a6b72d8264211003cd94fb2a0c849f486b4bf","st":[58,1000,2],"unstructured":"no","targets":["method_input:raise#/methods/raise/args/additionalProperties"]},
"group#f89c0331916c5d9df01ba7e562c019ec2d674ba077d654f92e3ec543566d9c55":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"f89c0331916c5d9df01ba7e562c019ec2d674ba077d654f92e3ec543566d9c55","st":[57,650,3],"unstructured":"no","targets":["method_input:raise#/methods/raise/args/properties/instance"]},
"group#647100e8f1c82b58a2e3c46daee63d22f3a947baf9b5ca954e31fe636eeb4719":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"647100e8f1c82b58a2e3c46daee63d22f3a947baf9b5ca954e31fe636eeb4719","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns"]},
"group#bd999dc4a93f69502798ed43dcb3f7858ac1d917ce2a01eba2a93f4b70faba9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd999dc4a93f69502798ed43dcb3f7858ac1d917ce2a01eba2a93f4b70faba9e","st":[64,700,3],"unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/$defs/AcceptedDisposition"]},
"group#e281fb9a643daaaccc64e833d6290def28ac3f67f35bee6e98dc2fa45a1be92e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e281fb9a643daaaccc64e833d6290def28ac3f67f35bee6e98dc2fa45a1be92e","st":[64,650,3],"unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/$defs/Activation"]},
"group#449feb1cc367cae5d0f9d8b87088250c0e68a4b08ffdf0cf4814278d2ad4fa37":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"449feb1cc367cae5d0f9d8b87088250c0e68a4b08ffdf0cf4814278d2ad4fa37","st":[58,1000,2],"unstructured":"no","targets":["method_result:raise#/methods/raise/returns/additionalProperties"]},
"group#fef4cb27b04fbd67e28558c66d9cfaf15bb82539504749ac4be8dd20054ae6d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fef4cb27b04fbd67e28558c66d9cfaf15bb82539504749ac4be8dd20054ae6d3","st":[64,650,3],"unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/activation"]},
"group#c67ab62cf18a5761d6c182be89686614b8761ee68fc32adca62d5fc3b8be1d93":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"c67ab62cf18a5761d6c182be89686614b8761ee68fc32adca62d5fc3b8be1d93","st":[64,750,3],"unstructured":"no","targets":["method_result:raise#/methods/raise/returns/properties/disposition"]},
"group#be5560764178ec7d570a36b1ec8929169825dde68a67bc57751292549d1a2b66":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"be5560764178ec7d570a36b1ec8929169825dde68a67bc57751292549d1a2b66","st":[57,650,3],"unstructured":"no","targets":["method_result:raise#/methods/raise/returns/properties/instance"]},
"group#9b8a54b899b2f60c48b9f31070460ae0ef97acf76eb22199f65dfc23fbe1be12":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9b8a54b899b2f60c48b9f31070460ae0ef97acf76eb22199f65dfc23fbe1be12","st":[65,1000,2],"unstructured":"no","targets":["method_input:status#/methods/status/args"]},
"group#399fee64286679b36a20f937939851781c2d0e317b52bcdbe71d0ec34e1d2139":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"399fee64286679b36a20f937939851781c2d0e317b52bcdbe71d0ec34e1d2139","st":[58,1000,2],"unstructured":"no","targets":["method_input:status#/methods/status/args/additionalProperties"]},
"group#33a70b5ba16cd562427807abe1c2eb9b659d2a385bd53d5fdf2d93631f805cf6":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"33a70b5ba16cd562427807abe1c2eb9b659d2a385bd53d5fdf2d93631f805cf6","st":[57,650,3],"unstructured":"no","targets":["method_input:status#/methods/status/args/properties/instance"]},
"group#fa68d3eefe5653933d77c38b13e455212d06f5b10190811b13b07527c57c15d7":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"fa68d3eefe5653933d77c38b13e455212d06f5b10190811b13b07527c57c15d7","st":[65,1000,2],"unstructured":"no","targets":["method_result:status#/methods/status/returns"]},
"group#5a770c3991e8fb0fe57e5d7a29bfb4893431c3268a88edf396d526516cd41411":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5a770c3991e8fb0fe57e5d7a29bfb4893431c3268a88edf396d526516cd41411","st":[58,1000,2],"unstructured":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
"group#5083953fe0ef5830defac454f733af40b8a9a0975d3bedb7d83fb7b77cb09c2d":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5083953fe0ef5830defac454f733af40b8a9a0975d3bedb7d83fb7b77cb09c2d","st":[1,950,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_control"]},
"group#4ab8f8eec92aba99b102b4667172dabd8ea77734e25ec5b5939cd57738dae600":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"4ab8f8eec92aba99b102b4667172dabd8ea77734e25ec5b5939cd57738dae600","st":[1,950,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_pause"]},
"group#0122a928a10356bc68e662d44749f42c87cd2c836d6e69c25552cb9fdf0bd9d8":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"0122a928a10356bc68e662d44749f42c87cd2c836d6e69c25552cb9fdf0bd9d8","st":[1,950,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_play"]},
"group#ce79b472be27159663a5ae1968a1900380362df95b1e0ff9eb0fe4d91eff2c59":{"direct_pii":"no","domain":"application","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"observed_state","source_fingerprint":"ce79b472be27159663a5ae1968a1900380362df95b1e0ff9eb0fe4d91eff2c59","st":[1,950,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_raise"]},
"group#70a818e4c5888520299ba4e4b278aa2bf55ecac91306d3d88d7a180e6eb6bde6":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"70a818e4c5888520299ba4e4b278aa2bf55ecac91306d3d88d7a180e6eb6bde6","st":[57,650,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/instance"]},
"group#d5f6dd6be9ee1804feb7899fdb5138fc753dd23ef9618a71d0b93e32c0242bcf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d5f6dd6be9ee1804feb7899fdb5138fc753dd23ef9618a71d0b93e32c0242bcf","st":[65,700,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/playback"]}
}"####,
    }
}
// End source-owned Jev field context.

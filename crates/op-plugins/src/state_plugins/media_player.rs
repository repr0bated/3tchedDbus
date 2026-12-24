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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9525c99b9a84529e836b379bbff3ade6be336c0eca42082f5cc71b92e96143db","st":[19,490,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub kind: LaunchKind,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fb166e744406f1b7e86b5a21c8f29230d46e18792e0cc89907e70c4304b852a","st":[57,690,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(deserialize_with = "canonical_uuid")]
    #[schemars(with = "String", regex(pattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))]
    pub id: uuid::Uuid,
}

/// One running player instance. Per association only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstanceRef {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57099b5425e0648cd277c40d71f814052e67bd861bb05669bd70c515babdf4a3","st":[19,570,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub kind: InstanceKind,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_357","chunk_sha256":"728e4e3cd277ddfc724556d35c04bfe533f50d7f474657f455f8445cac486446","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":560,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4ad9138d5bd724291736c1659ab97da381a14918481058c49dfa63064248febd","st":[57,880,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ #[serde(deserialize_with = "canonical_uuid")]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[20,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74860020f8f99fba2c4a5ef7e5ad72296fd3cda5b94bbad322c3a2cab39c3328","st":[66,840,3],"unstructured":"yes","semantic_type_hint":"text"} */ #[schemars(length(min = 1, max = 128))]
    pub label: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[30,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"dc163f728aaac589a0c2db3cb8601cbcaff1d89025fd7ec7533d39372ad8a365","st":[65,510,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub target: Target,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_151","chunk_sha256":"6aa597cdb8ea9cab1aadf2db2d6ad3babd2d589d22d8375d2d662ac92b26bd9c","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":390,"context":"application_component","pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"98e195c9447e65dc0fe96959a702bd87d00672bc2c95d6f4f4192c38c9e79fd3","st":[3,980,3],"unstructured":"yes","semantic_type_hint":"collection"} */ #[schemars(length(min = 1, max = 4), extend("uniqueItems" = true))]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"caadd2e02448f5be0906c1bc0168d47f38d3582a7ff4a7effc6fc2aa4d9c5696","st":[65,570,3],"unstructured":"unresolved","semantic_type_hint":"unknown"} */ pub instance: InstanceRef,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ce01fa1998d8a2c5d029c79aad01f372e6085fa055a6fbf5829ca05e84670f1","st":[59,730,3],"unstructured":"unresolved","semantic_type_hint":"schema_reference"} */ pub playback: Playback,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[10,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"db1297629effbcf19198c79f2e49617cd9b92aa67d551aeef4fe32793c6adb1d","st":[1,980,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub can_control: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d87354c25c62c5d611cd4464b6575b9167042fc3ed7082538119fb43cbef2cb0","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub can_play: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7ea27dbf1e25370232872dc9b0f235feb95100998f24a05adc2f30b9fcf9b3b9","st":[1,980,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub can_pause: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1cf952f01bf54826b58c04ebf3ab792c2a2b271ba488c3d3c50567f5955da50","st":[1,990,3],"unstructured":"no","semantic_type_hint":"boolean_flag"} */ pub can_raise: bool,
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
"group#9525c99b9a84529e836b379bbff3ade6be336c0eca42082f5cc71b92e96143db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9525c99b9a84529e836b379bbff3ade6be336c0eca42082f5cc71b92e96143db","st":[19,490,3],"unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/kind","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/kind"]},
"group#2fb166e744406f1b7e86b5a21c8f29230d46e18792e0cc89907e70c4304b852a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fb166e744406f1b7e86b5a21c8f29230d46e18792e0cc89907e70c4304b852a","st":[57,690,3],"unstructured":"yes","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/id","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/id"]},
"group#57099b5425e0648cd277c40d71f814052e67bd861bb05669bd70c515babdf4a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57099b5425e0648cd277c40d71f814052e67bd861bb05669bd70c515babdf4a3","st":[19,570,3],"unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/kind","method_input:play#/methods/play/args/$defs/InstanceRef/properties/kind","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/kind","method_input:status#/methods/status/args/$defs/InstanceRef/properties/kind","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/kind","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/kind","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/kind","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/kind","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/kind","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/kind"]},
"group#4ad9138d5bd724291736c1659ab97da381a14918481058c49dfa63064248febd":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_357","chunk_sha256":"728e4e3cd277ddfc724556d35c04bfe533f50d7f474657f455f8445cac486446","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":560,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4ad9138d5bd724291736c1659ab97da381a14918481058c49dfa63064248febd","st":[57,880,3],"unstructured":"yes","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/id","method_input:play#/methods/play/args/$defs/InstanceRef/properties/id","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/id","method_input:status#/methods/status/args/$defs/InstanceRef/properties/id","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/id","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/id","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/id","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/id","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/id","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/id"]},
"group#74860020f8f99fba2c4a5ef7e5ad72296fd3cda5b94bbad322c3a2cab39c3328":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[20,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"74860020f8f99fba2c4a5ef7e5ad72296fd3cda5b94bbad322c3a2cab39c3328","st":[66,840,3],"unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/label"]},
"group#dc163f728aaac589a0c2db3cb8601cbcaff1d89025fd7ec7533d39372ad8a365":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[30,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"dc163f728aaac589a0c2db3cb8601cbcaff1d89025fd7ec7533d39372ad8a365","st":[65,510,3],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/target"]},
"group#98e195c9447e65dc0fe96959a702bd87d00672bc2c95d6f4f4192c38c9e79fd3":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_151","chunk_sha256":"6aa597cdb8ea9cab1aadf2db2d6ad3babd2d589d22d8375d2d662ac92b26bd9c","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":390,"context":"application_component","pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"98e195c9447e65dc0fe96959a702bd87d00672bc2c95d6f4f4192c38c9e79fd3","st":[3,980,3],"unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions"]},
"group#caadd2e02448f5be0906c1bc0168d47f38d3582a7ff4a7effc6fc2aa4d9c5696":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"caadd2e02448f5be0906c1bc0168d47f38d3582a7ff4a7effc6fc2aa4d9c5696","st":[65,570,3],"unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/instance","method_result:play#/methods/play/returns/$defs/PlayerState/properties/instance"]},
"group#2ce01fa1998d8a2c5d029c79aad01f372e6085fa055a6fbf5829ca05e84670f1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ce01fa1998d8a2c5d029c79aad01f372e6085fa055a6fbf5829ca05e84670f1","st":[59,730,3],"unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/playback","method_result:play#/methods/play/returns/$defs/PlayerState/properties/playback"]},
"group#db1297629effbcf19198c79f2e49617cd9b92aa67d551aeef4fe32793c6adb1d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[10,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"db1297629effbcf19198c79f2e49617cd9b92aa67d551aeef4fe32793c6adb1d","st":[1,980,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_control","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_control"]},
"group#d87354c25c62c5d611cd4464b6575b9167042fc3ed7082538119fb43cbef2cb0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d87354c25c62c5d611cd4464b6575b9167042fc3ed7082538119fb43cbef2cb0","st":[1,990,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_play","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_play"]},
"group#7ea27dbf1e25370232872dc9b0f235feb95100998f24a05adc2f30b9fcf9b3b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7ea27dbf1e25370232872dc9b0f235feb95100998f24a05adc2f30b9fcf9b3b9","st":[1,980,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_pause","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_pause"]},
"group#f1cf952f01bf54826b58c04ebf3ab792c2a2b271ba488c3d3c50567f5955da50":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f1cf952f01bf54826b58c04ebf3ab792c2a2b271ba488c3d3c50567f5955da50","st":[1,990,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_raise","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_raise"]},
"group#d35c7266b81bbf3cefc7fe3a0cb1611d1d621d782b30e3517c40d11366bcb8b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d35c7266b81bbf3cefc7fe3a0cb1611d1d621d782b30e3517c40d11366bcb8b4","st":[65,1000,2],"unstructured":"yes","targets":["method_input:launch#/methods/launch/args"]},
"group#2826df8e78a128e73092a03a5a7a19b2b58d5f269b8226cef568ef7f5d40b155":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2826df8e78a128e73092a03a5a7a19b2b58d5f269b8226cef568ef7f5d40b155","st":[19,620,3],"unstructured":"yes","targets":["method_input:launch#/methods/launch/args/$defs/LaunchKind","method_result:list#/methods/list/returns/$defs/LaunchKind"]},
"group#4f29a89c412b2d563c212abcb656ccc9a6f351a838d3107444214a453a891e9c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4f29a89c412b2d563c212abcb656ccc9a6f351a838d3107444214a453a891e9c","st":[65,910,3],"unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef","method_result:list#/methods/list/returns/$defs/LaunchRef"]},
"group#0c93c4e1d8992bd545f6422934236a54dfc8b6ee08f703f4cecd055cc4a20827":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c93c4e1d8992bd545f6422934236a54dfc8b6ee08f703f4cecd055cc4a20827","st":[58,1000,2],"unstructured":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/additionalProperties","method_result:list#/methods/list/returns/$defs/LaunchRef/additionalProperties"]},
"group#d875bd991d824252ec2aa50e7b2c668dbdf1ed9ff31534f9c7e640ec888aaee5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d875bd991d824252ec2aa50e7b2c668dbdf1ed9ff31534f9c7e640ec888aaee5","st":[58,1000,2],"unstructured":"no","targets":["method_input:launch#/methods/launch/args/additionalProperties"]},
"group#75be8a8fecd1494a12b96a3f605901c19add61c8c5f5339707482c567c525614":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"75be8a8fecd1494a12b96a3f605901c19add61c8c5f5339707482c567c525614","st":[65,710,3],"unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/properties/application"]},
"group#ed6864b3978f56457c9fa1e094663d7fd47ace27736887e49adac9ca7227e14d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ed6864b3978f56457c9fa1e094663d7fd47ace27736887e49adac9ca7227e14d","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:launch#/methods/launch/returns"]},
"group#b9cc4a24d0bfe8ee72d8cee4205309e4b97a8e82af78a3559fcdb2ddaadab38a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9cc4a24d0bfe8ee72d8cee4205309e4b97a8e82af78a3559fcdb2ddaadab38a","st":[19,550,3],"unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/$defs/InstanceKind","method_input:play#/methods/play/args/$defs/InstanceKind","method_input:raise#/methods/raise/args/$defs/InstanceKind","method_input:status#/methods/status/args/$defs/InstanceKind","method_result:launch#/methods/launch/returns/$defs/InstanceKind","method_result:list#/methods/list/returns/$defs/InstanceKind","method_result:pause#/methods/pause/returns/$defs/InstanceKind","method_result:play#/methods/play/returns/$defs/InstanceKind","method_result:raise#/methods/raise/returns/$defs/InstanceKind","method_result:status#/methods/status/returns/$defs/InstanceKind"]},
"group#2977bbd30f854fa561a43e333e88a1e7cfc6aa06a34ad36988ccccae435ae206":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2977bbd30f854fa561a43e333e88a1e7cfc6aa06a34ad36988ccccae435ae206","st":[65,910,3],"unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef","method_input:play#/methods/play/args/$defs/InstanceRef","method_input:raise#/methods/raise/args/$defs/InstanceRef","method_input:status#/methods/status/args/$defs/InstanceRef","method_result:launch#/methods/launch/returns/$defs/InstanceRef","method_result:list#/methods/list/returns/$defs/InstanceRef","method_result:pause#/methods/pause/returns/$defs/InstanceRef","method_result:play#/methods/play/returns/$defs/InstanceRef","method_result:raise#/methods/raise/returns/$defs/InstanceRef","method_result:status#/methods/status/returns/$defs/InstanceRef"]},
"group#e52b2119169d2f2fc9bcc8adb6a8e598db8c24ec78ff86ce6443d4af26939f91":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e52b2119169d2f2fc9bcc8adb6a8e598db8c24ec78ff86ce6443d4af26939f91","st":[58,1000,2],"unstructured":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/additionalProperties","method_input:play#/methods/play/args/$defs/InstanceRef/additionalProperties","method_input:raise#/methods/raise/args/$defs/InstanceRef/additionalProperties","method_input:status#/methods/status/args/$defs/InstanceRef/additionalProperties","method_result:launch#/methods/launch/returns/$defs/InstanceRef/additionalProperties","method_result:list#/methods/list/returns/$defs/InstanceRef/additionalProperties","method_result:pause#/methods/pause/returns/$defs/InstanceRef/additionalProperties","method_result:play#/methods/play/returns/$defs/InstanceRef/additionalProperties","method_result:raise#/methods/raise/returns/$defs/InstanceRef/additionalProperties","method_result:status#/methods/status/returns/$defs/InstanceRef/additionalProperties"]},
"group#4933835663591b1abe0ef743cca9e29daab128cf224820aefc743c162ab1e5a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"4933835663591b1abe0ef743cca9e29daab128cf224820aefc743c162ab1e5a0","st":[64,840,3],"unstructured":"yes","targets":["method_result:launch#/methods/launch/returns/$defs/LaunchedDisposition"]},
"group#0ffa5fedcc5e7b988fc75ed8bf401e21eb02246a7dc106c25647b182c002408a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0ffa5fedcc5e7b988fc75ed8bf401e21eb02246a7dc106c25647b182c002408a","st":[58,1000,2],"unstructured":"no","targets":["method_result:launch#/methods/launch/returns/additionalProperties"]},
"group#5297814506c68d8d7749e54b6fa6915d84685ebb2078389ea88f93edcf508e57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5297814506c68d8d7749e54b6fa6915d84685ebb2078389ea88f93edcf508e57","st":[64,490,3],"unstructured":"yes","targets":["method_result:launch#/methods/launch/returns/properties/disposition"]},
"group#765a0ea882fe3e68c2ec90268ab942f9af7a709afe942e86b64dfcac02a02445":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"application_component","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"765a0ea882fe3e68c2ec90268ab942f9af7a709afe942e86b64dfcac02a02445","st":[65,760,3],"unstructured":"unresolved","targets":["method_result:launch#/methods/launch/returns/properties/instance"]},
"group#858a8b6719c3d1f0132ceed5f356f1f223bdd26da1ce96e968dd8b9e36d9f325":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"858a8b6719c3d1f0132ceed5f356f1f223bdd26da1ce96e968dd8b9e36d9f325","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list#/methods/list/args"]},
"group#eee13172fe550334adf6ee3ee66f9cf786fdbcdf77f018f7ba16b62d7364104d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eee13172fe550334adf6ee3ee66f9cf786fdbcdf77f018f7ba16b62d7364104d","st":[58,1000,2],"unstructured":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
"group#0e544ff78173153125afba272c720d0394950728b14e0d1aa846e947df151b4b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[40,970],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0e544ff78173153125afba272c720d0394950728b14e0d1aa846e947df151b4b","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns"]},
"group#45d408b3783a7b93dbe422ba0c4d9804746743f45ed2f9b30241ae4488448887":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"45d408b3783a7b93dbe422ba0c4d9804746743f45ed2f9b30241ae4488448887","st":[4,350,3],"unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Action"]},
"group#7fa79877d2851d4387abebb352d5c0717c0807ffb6134c5ea879054e81ee9f4c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7fa79877d2851d4387abebb352d5c0717c0807ffb6134c5ea879054e81ee9f4c","st":[65,1000,3],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice"]},
"group#8f44b49ad3c10bcbd5ea718277ed75e1cbe6b8d8b8a1c994f01ac3c3b64b683f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f44b49ad3c10bcbd5ea718277ed75e1cbe6b8d8b8a1c994f01ac3c3b64b683f","st":[58,1000,2],"unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/additionalProperties"]},
"group#c5dd228c2208ce18343c4a4edcc54b92b831b720f5e0938af59709e98d459b20":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_151","chunk_sha256":"6aa597cdb8ea9cab1aadf2db2d6ad3babd2d589d22d8375d2d662ac92b26bd9c","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":340,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"c5dd228c2208ce18343c4a4edcc54b92b831b720f5e0938af59709e98d459b20","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions/items"]},
"group#720cc9915b136152cf011f5e1c014d59ae02ff5e033477295ad60898484ea3eb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"720cc9915b136152cf011f5e1c014d59ae02ff5e033477295ad60898484ea3eb","st":[58,370,3],"unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Target"]},
"group#054538af3367f7b2138b914dc630f56b59c4bdc86d51c4f3a5f79b7381bde513":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"054538af3367f7b2138b914dc630f56b59c4bdc86d51c4f3a5f79b7381bde513","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/0"]},
"group#a50932abfefdb42cc6451891916438ccdc3c22529134236b1c7dfbbe55318299":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"a50932abfefdb42cc6451891916438ccdc3c22529134236b1c7dfbbe55318299","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/1"]},
"group#2fe8430c2c474f491f4188b81221fa1973deb1fd2ed95be5806a93072b800e47":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fe8430c2c474f491f4188b81221fa1973deb1fd2ed95be5806a93072b800e47","st":[58,1000,2],"unstructured":"no","targets":["method_result:list#/methods/list/returns/additionalProperties"]},
"group#2d734b61cfcf8afa49ee8aeb4a50ae2618c186aa6902a7213d5e19cc87a6bc17":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d734b61cfcf8afa49ee8aeb4a50ae2618c186aa6902a7213d5e19cc87a6bc17","st":[3,1000,3],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/properties/choices"]},
"group#d648f968b07f75448ce31d001e8405fb14d3f29d51bb4554a1e297cca977555c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d648f968b07f75448ce31d001e8405fb14d3f29d51bb4554a1e297cca977555c","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/properties/choices/items"]},
"group#52a1a587039d271386d82dd256e5847d595b90f00e7e60be3f624e373073b15f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"52a1a587039d271386d82dd256e5847d595b90f00e7e60be3f624e373073b15f","st":[65,1000,2],"unstructured":"no","targets":["method_input:pause#/methods/pause/args"]},
"group#2aaec936fcf8be3d0c47b33de1bfdf49d7d9a113f3b5c20d99854214bac96e71":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2aaec936fcf8be3d0c47b33de1bfdf49d7d9a113f3b5c20d99854214bac96e71","st":[58,1000,2],"unstructured":"no","targets":["method_input:pause#/methods/pause/args/additionalProperties"]},
"group#7f9c63593827abb3c6d338cf8e1ef6dc0aaab3e78038531610761546fab8b52b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"7f9c63593827abb3c6d338cf8e1ef6dc0aaab3e78038531610761546fab8b52b","st":[65,590,3],"unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/properties/instance"]},
"group#041aedadc3d1d6d11edf067957e644fd0b4e1d006e262b102623b1c08d97b8c0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"041aedadc3d1d6d11edf067957e644fd0b4e1d006e262b102623b1c08d97b8c0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns"]},
"group#95002d03212ed26da2bdd05760d2ac11f755f813215040e9f2d63c18fe0cd23f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"95002d03212ed26da2bdd05760d2ac11f755f813215040e9f2d63c18fe0cd23f","st":[64,900,3],"unstructured":"yes","targets":["method_result:pause#/methods/pause/returns/$defs/Playback","method_result:play#/methods/play/returns/$defs/Playback","method_result:status#/methods/status/returns/$defs/Playback"]},
"group#ff7269574529a92666681545e2a60fb549e97153c8da9e00ece61ce382b7c8c5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ff7269574529a92666681545e2a60fb549e97153c8da9e00ece61ce382b7c8c5","st":[64,730,3],"unstructured":"yes","targets":["method_result:pause#/methods/pause/returns/$defs/PlaybackDisposition","method_result:play#/methods/play/returns/$defs/PlaybackDisposition"]},
"group#5c654b9a4a11a245984d0cf2e162c4fd6b426faaaa118bb5d740bc752f130667":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[20,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"5c654b9a4a11a245984d0cf2e162c4fd6b426faaaa118bb5d740bc752f130667","st":[65,970,3],"unstructured":"yes","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState","method_result:play#/methods/play/returns/$defs/PlayerState"]},
"group#79596a911b006b2fb49e11277a73642c72ba9a69bafbaeced398acd692784670":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79596a911b006b2fb49e11277a73642c72ba9a69bafbaeced398acd692784670","st":[58,1000,2],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/additionalProperties","method_result:play#/methods/play/returns/$defs/PlayerState/additionalProperties"]},
"group#98048496a980abfb2acd106a499a851f3c2065d539550bff202284e00c99b1ef":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"98048496a980abfb2acd106a499a851f3c2065d539550bff202284e00c99b1ef","st":[58,1000,2],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/additionalProperties"]},
"group#1ee9654f5344205849e44d30b79170a811a7b9be13de31defe26598442e0e1c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1ee9654f5344205849e44d30b79170a811a7b9be13de31defe26598442e0e1c0","st":[64,510,3],"unstructured":"no","targets":["method_result:pause#/methods/pause/returns/properties/disposition"]},
"group#bbb32f5a9474f294b2409de29fad51a7447516e7e2e0b0482c64071353585f6c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bbb32f5a9474f294b2409de29fad51a7447516e7e2e0b0482c64071353585f6c","st":[65,750,3],"unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns/properties/observed"]},
"group#1128f5ec40ff3a5c3fa663297fbd63d1eea1bd066de7d18bb123f1ba6a382233":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1128f5ec40ff3a5c3fa663297fbd63d1eea1bd066de7d18bb123f1ba6a382233","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:play#/methods/play/args"]},
"group#2a0a6f553b18273af1aa423f793358da580aa9f3e65f703bfe252282d15d6ad4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a0a6f553b18273af1aa423f793358da580aa9f3e65f703bfe252282d15d6ad4","st":[58,1000,2],"unstructured":"no","targets":["method_input:play#/methods/play/args/additionalProperties"]},
"group#677d5d9533383d8dbdb59b3c0583b8a9970fd613dc3d00e498784f0fb84733fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"677d5d9533383d8dbdb59b3c0583b8a9970fd613dc3d00e498784f0fb84733fe","st":[65,640,3],"unstructured":"unresolved","targets":["method_input:play#/methods/play/args/properties/instance"]},
"group#c35b5befc2e75ae6fe9d2feee30bffc675d807761d3c0b1a2838524e5d4d32e8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c35b5befc2e75ae6fe9d2feee30bffc675d807761d3c0b1a2838524e5d4d32e8","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:play#/methods/play/returns"]},
"group#ecf7aaf82a76e05e31696e81518f926657f38c91d39e53091b82ce5925b8a641":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ecf7aaf82a76e05e31696e81518f926657f38c91d39e53091b82ce5925b8a641","st":[58,1000,2],"unstructured":"no","targets":["method_result:play#/methods/play/returns/additionalProperties"]},
"group#5589e2c42592eb9a25f730c1f3b17d40a20e9606055ee1e761f58fd3beec3433":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"5589e2c42592eb9a25f730c1f3b17d40a20e9606055ee1e761f58fd3beec3433","st":[59,600,3],"unstructured":"unresolved","targets":["method_result:play#/methods/play/returns/properties/disposition"]},
"group#2412acfc36a8c61d026763cc68ecb7b56e3330b56af126711ed00080112aec3f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2412acfc36a8c61d026763cc68ecb7b56e3330b56af126711ed00080112aec3f","st":[65,680,3],"unstructured":"unresolved","targets":["method_result:play#/methods/play/returns/properties/observed"]},
"group#14e74cf689a19096e9bedfe02dd5a06190a647d172b3d014e8b5ea0ef60d4302":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[40,960],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"14e74cf689a19096e9bedfe02dd5a06190a647d172b3d014e8b5ea0ef60d4302","st":[65,1000,2],"unstructured":"yes","targets":["method_input:raise#/methods/raise/args"]},
"group#d7492ae998ba5968cffc5fc78dee2ddb746c70d6acc329de9f435a2844fbab6b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[40,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7492ae998ba5968cffc5fc78dee2ddb746c70d6acc329de9f435a2844fbab6b","st":[58,1000,2],"unstructured":"no","targets":["method_input:raise#/methods/raise/args/additionalProperties"]},
"group#1a5eb93c4074c3d7defa507bd34f64ab66f77985c5f8e5f7e7b0f4624afe9608":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"workflow_operation","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"1a5eb93c4074c3d7defa507bd34f64ab66f77985c5f8e5f7e7b0f4624afe9608","st":[65,590,3],"unstructured":"unresolved","targets":["method_input:raise#/methods/raise/args/properties/instance"]},
"group#4b7f09b0dd0ae3f1de3fb745fcb3febb5987f000cd24af21c72901a1aeab7011":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4b7f09b0dd0ae3f1de3fb745fcb3febb5987f000cd24af21c72901a1aeab7011","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns"]},
"group#1cd11d83984f7dd2ba8eb1db4c0bb3b512bd6f4bf57459de296e20293a5c6672":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1cd11d83984f7dd2ba8eb1db4c0bb3b512bd6f4bf57459de296e20293a5c6672","st":[64,860,3],"unstructured":"yes","targets":["method_result:raise#/methods/raise/returns/$defs/AcceptedDisposition"]},
"group#db8c61290404bf82b744c4a6ede6cce1dcc782b607fd2e97b0745f07ba8c6f2d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[30,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"db8c61290404bf82b744c4a6ede6cce1dcc782b607fd2e97b0745f07ba8c6f2d","st":[70,570,3],"unstructured":"yes","targets":["method_result:raise#/methods/raise/returns/$defs/Activation"]},
"group#f2730d5be1f02e2dd58bf925b18833065302a6003355be8562cafca130c0044a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[40,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f2730d5be1f02e2dd58bf925b18833065302a6003355be8562cafca130c0044a","st":[58,1000,2],"unstructured":"no","targets":["method_result:raise#/methods/raise/returns/additionalProperties"]},
"group#b91c22e10c2a780613120e50ec191f3edfccbdaa34100dfd63f9434242471294":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b91c22e10c2a780613120e50ec191f3edfccbdaa34100dfd63f9434242471294","st":[59,800,3],"unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/activation"]},
"group#cc8a08089fb62e7a96c8697b0ba32a99601b64fa02bd2fe58ac4c8c450f76d47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"cc8a08089fb62e7a96c8697b0ba32a99601b64fa02bd2fe58ac4c8c450f76d47","st":[65,640,3],"unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/disposition"]},
"group#94d8c619a645219713bd891096626eb28ba80f2249d84dc1e3fa709a6949bca3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[30,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"94d8c619a645219713bd891096626eb28ba80f2249d84dc1e3fa709a6949bca3","st":[65,510,3],"unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/instance"]},
"group#826bd9d7bef35ccedff4c9da353c119cf9675693ab0d7f21cca1c5aa46c87653":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"826bd9d7bef35ccedff4c9da353c119cf9675693ab0d7f21cca1c5aa46c87653","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:status#/methods/status/args"]},
"group#3eb709063bc52f54ad6abbe0dd499045b84959bd2fc69f7e794efa33d2dfb909":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3eb709063bc52f54ad6abbe0dd499045b84959bd2fc69f7e794efa33d2dfb909","st":[58,1000,2],"unstructured":"no","targets":["method_input:status#/methods/status/args/additionalProperties"]},
"group#01b567cb58b7125026135e273c6d9c70b948ca8780f250bdd78963f8d94b582d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"01b567cb58b7125026135e273c6d9c70b948ca8780f250bdd78963f8d94b582d","st":[59,480,3],"unstructured":"unresolved","targets":["method_input:status#/methods/status/args/properties/instance"]},
"group#f46426d88a8fbae548b11ba8b554a9a9b6e91599e305d333c253477884712abf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"application_component","ip":[40,960],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f46426d88a8fbae548b11ba8b554a9a9b6e91599e305d333c253477884712abf","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:status#/methods/status/returns"]},
"group#9d912ca604c3df3e1b974808b12693d814b02743719805e235033e04c9698872":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d912ca604c3df3e1b974808b12693d814b02743719805e235033e04c9698872","st":[58,1000,2],"unstructured":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
"group#901cd24e82696b95227622ed5d6dad6ec4a0c8ceb650a7ce000c300b02196a47":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"901cd24e82696b95227622ed5d6dad6ec4a0c8ceb650a7ce000c300b02196a47","st":[1,970,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_control"]},
"group#0d40bc278230584b083396130d120100fdb78e8458f77c7efdd5336a27cd75d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"0d40bc278230584b083396130d120100fdb78e8458f77c7efdd5336a27cd75d9","st":[1,980,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_pause"]},
"group#7bb58e4c806167c947054b6b3a040a6a53c5ee705be974faace9af705ce89a8a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"7bb58e4c806167c947054b6b3a040a6a53c5ee705be974faace9af705ce89a8a","st":[1,970,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_play"]},
"group#6ccbdf8b58de8de99cf224e2a9c587693e5730c894ce11c2e39d40f5b2c88f27":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6ccbdf8b58de8de99cf224e2a9c587693e5730c894ce11c2e39d40f5b2c88f27","st":[1,980,3],"unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_raise"]},
"group#b060ce6951068816502e4636c9384c96e0040de87ffb8e67976cab121d5d8b7f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b060ce6951068816502e4636c9384c96e0040de87ffb8e67976cab121d5d8b7f","st":[59,500,3],"unstructured":"unresolved","targets":["method_result:status#/methods/status/returns/properties/instance"]},
"group#ad1fd55fdf78cce05d03fc280d4fe2afa84a9ed0b32125f7e3175009509e210d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad1fd55fdf78cce05d03fc280d4fe2afa84a9ed0b32125f7e3175009509e210d","st":[65,670,3],"unstructured":"unresolved","targets":["method_result:status#/methods/status/returns/properties/playback"]}
}"####,
    }
}
// End source-owned Jev field context.

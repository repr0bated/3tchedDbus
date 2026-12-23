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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b87de591fcc3ac32110ee8c596ea4095f00ad9063ebcaacfe2c911552dd045e","unstructured":"unresolved"} */ pub kind: LaunchKind,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6353c1a6face2763a1ec79d35b2df774135f458f2e511e6b004acba120967ff7","unstructured":"yes"} */ #[serde(deserialize_with = "canonical_uuid")]
    #[schemars(with = "String", regex(pattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))]
    pub id: uuid::Uuid,
}

/// One running player instance. Per association only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstanceRef {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ce272447b7f9ceb9968711cdafd9f8beb23a57e7c72a780ec2567d2fb49b45b","unstructured":"unresolved"} */ pub kind: InstanceKind,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_357","chunk_sha256":"728e4e3cd277ddfc724556d35c04bfe533f50d7f474657f455f8445cac486446","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":560,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"447a35a320750157fa60a5bf749b4106d64c90117c9001f3773dca5fbc1cebbc","unstructured":"yes"} */ #[serde(deserialize_with = "canonical_uuid")]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[20,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46d760ec7ae527c5f2f31eec41465f608199f724cae0472c9271c4939f5e3ecc","unstructured":"yes"} */ #[schemars(length(min = 1, max = 128))]
    pub label: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[30,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"998e52948fc6953b7afdfe6c8ea32e9ddd12a1d412b411a55265b35460f38a21","unstructured":"unresolved"} */ pub target: Target,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_151","chunk_sha256":"6aa597cdb8ea9cab1aadf2db2d6ad3babd2d589d22d8375d2d662ac92b26bd9c","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":390,"context":"application_component","pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"e6ad2eae54a941c3ef2342ee5b0b39ad121377e57431d7a1af84bfeea8c6b791","unstructured":"yes"} */ #[schemars(length(min = 1, max = 4), extend("uniqueItems" = true))]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b6318c5f4ce75d5d017b7943a1d0e025f6db5f89fb38a5e4eb498d642cba8910","unstructured":"unresolved"} */ pub instance: InstanceRef,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e61e8213c24f1e44ba7a7f30ce0b407d1fab0cecda058197099030bd45ad1fd","unstructured":"unresolved"} */ pub playback: Playback,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[10,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"30310f38e7261ca5069a2f87fa96a29106c6481b33beb7ed34bf2515e50a5966","unstructured":"no"} */ pub can_control: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3fbbccf62b7d86c84fac6591accc776b44fa259c8be54f18a919d86514e0d0ef","unstructured":"no"} */ pub can_play: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d5c9700e714b3bc6b0a3bf7daa136ba4ec3b35e5710f0319b149fa8acb92c0fe","unstructured":"no"} */ pub can_pause: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d2693d390663259f6fe12613be89d10cd334fe5b940386eb5486041703dfe48","unstructured":"no"} */ pub can_raise: bool,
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
            "list", SideEffect::Read, true, READ, "obs.desktop.native.player.list@v1")),
        read("status", method_decl_from_schemars_with_output::<InstanceInput, PlayerState>(
            "status", SideEffect::Read, true, READ, "obs.desktop.native.player.status@v1")),
        read("pause", method_decl_from_schemars_with_output::<InstanceInput, PlaybackOutput>(
            "pause", SideEffect::Mutation, true, CONTROL, "mut.desktop.native.player.pause@v1")),
        read("play", method_decl_from_schemars_with_output::<InstanceInput, PlaybackOutput>(
            "play", SideEffect::Mutation, true, CONTROL, "mut.desktop.native.player.play@v1")),
        read("raise", method_decl_from_schemars_with_output::<InstanceInput, RaiseOutput>(
            "raise", SideEffect::Mutation, false, CONTROL, "mut.desktop.native.player.raise@v1")),
        read("launch", method_decl_from_schemars_with_output::<LaunchInput, LaunchOutput>(
            "launch", SideEffect::Mutation, false, CONTROL, "mut.desktop.native.player.launch@v1")),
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
        contract_sha256: "b1a14d38bc36f480c5be34c41c357509f816658f194acc66218f4bfee87ebf30",
        annotations_json: r####"{
"group#1b87de591fcc3ac32110ee8c596ea4095f00ad9063ebcaacfe2c911552dd045e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b87de591fcc3ac32110ee8c596ea4095f00ad9063ebcaacfe2c911552dd045e","unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/kind","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/kind"]},
"group#6353c1a6face2763a1ec79d35b2df774135f458f2e511e6b004acba120967ff7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6353c1a6face2763a1ec79d35b2df774135f458f2e511e6b004acba120967ff7","unstructured":"yes","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/id","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/id"]},
"group#3ce272447b7f9ceb9968711cdafd9f8beb23a57e7c72a780ec2567d2fb49b45b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ce272447b7f9ceb9968711cdafd9f8beb23a57e7c72a780ec2567d2fb49b45b","unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/kind","method_input:play#/methods/play/args/$defs/InstanceRef/properties/kind","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/kind","method_input:status#/methods/status/args/$defs/InstanceRef/properties/kind","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/kind","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/kind","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/kind","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/kind","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/kind","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/kind"]},
"group#447a35a320750157fa60a5bf749b4106d64c90117c9001f3773dca5fbc1cebbc":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_357","chunk_sha256":"728e4e3cd277ddfc724556d35c04bfe533f50d7f474657f455f8445cac486446","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":560,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"447a35a320750157fa60a5bf749b4106d64c90117c9001f3773dca5fbc1cebbc","unstructured":"yes","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/id","method_input:play#/methods/play/args/$defs/InstanceRef/properties/id","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/id","method_input:status#/methods/status/args/$defs/InstanceRef/properties/id","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/id","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/id","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/id","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/id","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/id","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/id"]},
"group#46d760ec7ae527c5f2f31eec41465f608199f724cae0472c9271c4939f5e3ecc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[20,980],"pii":[270,740]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46d760ec7ae527c5f2f31eec41465f608199f724cae0472c9271c4939f5e3ecc","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/label"]},
"group#998e52948fc6953b7afdfe6c8ea32e9ddd12a1d412b411a55265b35460f38a21":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[30,980],"pii":[170,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"998e52948fc6953b7afdfe6c8ea32e9ddd12a1d412b411a55265b35460f38a21","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/target"]},
"group#e6ad2eae54a941c3ef2342ee5b0b39ad121377e57431d7a1af84bfeea8c6b791":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_151","chunk_sha256":"6aa597cdb8ea9cab1aadf2db2d6ad3babd2d589d22d8375d2d662ac92b26bd9c","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":390,"context":"application_component","pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"e6ad2eae54a941c3ef2342ee5b0b39ad121377e57431d7a1af84bfeea8c6b791","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions"]},
"group#b6318c5f4ce75d5d017b7943a1d0e025f6db5f89fb38a5e4eb498d642cba8910":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b6318c5f4ce75d5d017b7943a1d0e025f6db5f89fb38a5e4eb498d642cba8910","unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/instance","method_result:play#/methods/play/returns/$defs/PlayerState/properties/instance"]},
"group#2e61e8213c24f1e44ba7a7f30ce0b407d1fab0cecda058197099030bd45ad1fd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"application_component","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2e61e8213c24f1e44ba7a7f30ce0b407d1fab0cecda058197099030bd45ad1fd","unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/playback","method_result:play#/methods/play/returns/$defs/PlayerState/properties/playback"]},
"group#30310f38e7261ca5069a2f87fa96a29106c6481b33beb7ed34bf2515e50a5966":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"application_component","ip":[10,1000],"pii":[30,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"30310f38e7261ca5069a2f87fa96a29106c6481b33beb7ed34bf2515e50a5966","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_control","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_control"]},
"group#3fbbccf62b7d86c84fac6591accc776b44fa259c8be54f18a919d86514e0d0ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"3fbbccf62b7d86c84fac6591accc776b44fa259c8be54f18a919d86514e0d0ef","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_play","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_play"]},
"group#d5c9700e714b3bc6b0a3bf7daa136ba4ec3b35e5710f0319b149fa8acb92c0fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"application_component","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"d5c9700e714b3bc6b0a3bf7daa136ba4ec3b35e5710f0319b149fa8acb92c0fe","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_pause","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_pause"]},
"group#2d2693d390663259f6fe12613be89d10cd334fe5b940386eb5486041703dfe48":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"application_component","ip":[0,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d2693d390663259f6fe12613be89d10cd334fe5b940386eb5486041703dfe48","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_raise","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_raise"]},
"group#bd126bf06844d7559f03c34d898e93629f099c3e25da4de205d02bd1b0f375d7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bd126bf06844d7559f03c34d898e93629f099c3e25da4de205d02bd1b0f375d7","unstructured":"yes","targets":["method_input:launch#/methods/launch/args"]},
"group#a4184c9395314cd5d9d908f9fa94bd66e1b1a69f0125feb744f4b8c58dff4d9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4184c9395314cd5d9d908f9fa94bd66e1b1a69f0125feb744f4b8c58dff4d9e","unstructured":"yes","targets":["method_input:launch#/methods/launch/args/$defs/LaunchKind","method_result:list#/methods/list/returns/$defs/LaunchKind"]},
"group#8ae65dd94008410f82a6ff22d280286b1d1ccecb44f4cda9fb4f0472bd007984":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[20,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8ae65dd94008410f82a6ff22d280286b1d1ccecb44f4cda9fb4f0472bd007984","unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef","method_result:list#/methods/list/returns/$defs/LaunchRef"]},
"group#0f416b981c699723255969f2ea055b889bf8eeffb8b3dc0160b7b907ab35b5d4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0f416b981c699723255969f2ea055b889bf8eeffb8b3dc0160b7b907ab35b5d4","unstructured":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/additionalProperties","method_result:list#/methods/list/returns/$defs/LaunchRef/additionalProperties"]},
"group#039bdab17a98453d73186b3159903c1afdb602a885ac083077d3308949d5b036":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"039bdab17a98453d73186b3159903c1afdb602a885ac083077d3308949d5b036","unstructured":"no","targets":["method_input:launch#/methods/launch/args/additionalProperties"]},
"group#ef52fe3e9de6316c7df9911c4b3e9d3eb333f30057fd920a76befb07003188b2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"application_component","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"ef52fe3e9de6316c7df9911c4b3e9d3eb333f30057fd920a76befb07003188b2","unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/properties/application"]},
"group#0bd272799cf32b14986a22f865a499c1ca5600205a295a0b51a05643c22cc804":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,980],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0bd272799cf32b14986a22f865a499c1ca5600205a295a0b51a05643c22cc804","unstructured":"unresolved","targets":["method_result:launch#/methods/launch/returns"]},
"group#0110b144a2fcadfe677e05d82aa6d0c193a59323e8ca90092ec64da9cbcd99b0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0110b144a2fcadfe677e05d82aa6d0c193a59323e8ca90092ec64da9cbcd99b0","unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/$defs/InstanceKind","method_input:play#/methods/play/args/$defs/InstanceKind","method_input:raise#/methods/raise/args/$defs/InstanceKind","method_input:status#/methods/status/args/$defs/InstanceKind","method_result:launch#/methods/launch/returns/$defs/InstanceKind","method_result:list#/methods/list/returns/$defs/InstanceKind","method_result:pause#/methods/pause/returns/$defs/InstanceKind","method_result:play#/methods/play/returns/$defs/InstanceKind","method_result:raise#/methods/raise/returns/$defs/InstanceKind","method_result:status#/methods/status/returns/$defs/InstanceKind"]},
"group#e604b410d739b3f6a8800fa46e57171bdbd740d1b528aa27460f3e5e53051810":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"code_schema","ip":[20,990],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e604b410d739b3f6a8800fa46e57171bdbd740d1b528aa27460f3e5e53051810","unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef","method_input:play#/methods/play/args/$defs/InstanceRef","method_input:raise#/methods/raise/args/$defs/InstanceRef","method_input:status#/methods/status/args/$defs/InstanceRef","method_result:launch#/methods/launch/returns/$defs/InstanceRef","method_result:list#/methods/list/returns/$defs/InstanceRef","method_result:pause#/methods/pause/returns/$defs/InstanceRef","method_result:play#/methods/play/returns/$defs/InstanceRef","method_result:raise#/methods/raise/returns/$defs/InstanceRef","method_result:status#/methods/status/returns/$defs/InstanceRef"]},
"group#c98f8b2268ae7e5f3a32de4822553a2131012e7d3f7e683425b64dcff638f86b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c98f8b2268ae7e5f3a32de4822553a2131012e7d3f7e683425b64dcff638f86b","unstructured":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/additionalProperties","method_input:play#/methods/play/args/$defs/InstanceRef/additionalProperties","method_input:raise#/methods/raise/args/$defs/InstanceRef/additionalProperties","method_input:status#/methods/status/args/$defs/InstanceRef/additionalProperties","method_result:launch#/methods/launch/returns/$defs/InstanceRef/additionalProperties","method_result:list#/methods/list/returns/$defs/InstanceRef/additionalProperties","method_result:pause#/methods/pause/returns/$defs/InstanceRef/additionalProperties","method_result:play#/methods/play/returns/$defs/InstanceRef/additionalProperties","method_result:raise#/methods/raise/returns/$defs/InstanceRef/additionalProperties","method_result:status#/methods/status/returns/$defs/InstanceRef/additionalProperties"]},
"group#ea1aa6a2cbdcb44c5f929e31135abf75a89f7c4721fe4502de69a595acbd267d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,1000],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ea1aa6a2cbdcb44c5f929e31135abf75a89f7c4721fe4502de69a595acbd267d","unstructured":"yes","targets":["method_result:launch#/methods/launch/returns/$defs/LaunchedDisposition"]},
"group#2674ba709ad42374924fbccd770ec2479c5e155d3d202dac2ec26a51271da813":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2674ba709ad42374924fbccd770ec2479c5e155d3d202dac2ec26a51271da813","unstructured":"no","targets":["method_result:launch#/methods/launch/returns/additionalProperties"]},
"group#1127e06db6a981fae2017252cfafba49fdb05dcb6759006dddd6db05f1dcda6c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"workflow_operation","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"1127e06db6a981fae2017252cfafba49fdb05dcb6759006dddd6db05f1dcda6c","unstructured":"yes","targets":["method_result:launch#/methods/launch/returns/properties/disposition"]},
"group#15401fbc14926a053b4eb7259c91b8b0b17ff056edc3c6f9ed4de72a2e523e00":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":240,"context":"application_component","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"15401fbc14926a053b4eb7259c91b8b0b17ff056edc3c6f9ed4de72a2e523e00","unstructured":"unresolved","targets":["method_result:launch#/methods/launch/returns/properties/instance"]},
"group#02232782ac5547a096ccccf0905222b329c5626cf66e1c76860e2f95756c33a3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"structural_metadata","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"02232782ac5547a096ccccf0905222b329c5626cf66e1c76860e2f95756c33a3","unstructured":"unresolved","targets":["method_input:list#/methods/list/args"]},
"group#1f31ffa667c3888336ea31dd011b8118ef41e8461e3d446dd42693d5097a3a94":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"code_schema","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f31ffa667c3888336ea31dd011b8118ef41e8461e3d446dd42693d5097a3a94","unstructured":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
"group#4e5a155ba3ef3599aac11f4d25412a520b4ba6386b1547d90c87c847f3bfcc9a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[40,970],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4e5a155ba3ef3599aac11f4d25412a520b4ba6386b1547d90c87c847f3bfcc9a","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns"]},
"group#e2def1932e28988b901c98fab639bbd0353464ff3f52eae5d5deca0ac301c059":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e2def1932e28988b901c98fab639bbd0353464ff3f52eae5d5deca0ac301c059","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Action"]},
"group#a9c50b64d002f081a12db08eea19eb69f7c196dc1251eb89c03ee98fbd6af04b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9c50b64d002f081a12db08eea19eb69f7c196dc1251eb89c03ee98fbd6af04b","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice"]},
"group#eee623baf8a34d0e49bd63a9ea08d0eba36b9f3cf3c74ca58b5d9d85bd73e9c4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,990],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eee623baf8a34d0e49bd63a9ea08d0eba36b9f3cf3c74ca58b5d9d85bd73e9c4","unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/additionalProperties"]},
"group#0d7653b2ebdce36703e3dc72ffd928a400614371735bdf902cd6810823cde7dc":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_151","chunk_sha256":"6aa597cdb8ea9cab1aadf2db2d6ad3babd2d589d22d8375d2d662ac92b26bd9c","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":340,"context":"code_schema"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"0d7653b2ebdce36703e3dc72ffd928a400614371735bdf902cd6810823cde7dc","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions/items"]},
"group#339fc5cf45a44b51518e6f774dba9b4d157d59108393beeaeccd5583ae510684":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"339fc5cf45a44b51518e6f774dba9b4d157d59108393beeaeccd5583ae510684","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Target"]},
"group#c2d8d1d09c65128e244f8d9b8a1e73291a0e2812b47b4ed4357c05735ededf1d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c2d8d1d09c65128e244f8d9b8a1e73291a0e2812b47b4ed4357c05735ededf1d","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/0"]},
"group#46fe1720bda67463456635d53ee20d149b560da72b771bd4eee789830abd276f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"46fe1720bda67463456635d53ee20d149b560da72b771bd4eee789830abd276f","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/1"]},
"group#14133490bfddde6e3f7964256f404e0a216fedfc453b6ec5896dbac7d8723e5a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":700,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"14133490bfddde6e3f7964256f404e0a216fedfc453b6ec5896dbac7d8723e5a","unstructured":"no","targets":["method_result:list#/methods/list/returns/additionalProperties"]},
"group#fe288bc5f5a30ed306fb6c757f2ce7715f3affe26f0773825a86b66ae136baf7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fe288bc5f5a30ed306fb6c757f2ce7715f3affe26f0773825a86b66ae136baf7","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/properties/choices"]},
"group#fd23d061cfaa4d97488986e49691a2f90c49b1c69e5ea1c5ac7a5eca5dbf6f1c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fd23d061cfaa4d97488986e49691a2f90c49b1c69e5ea1c5ac7a5eca5dbf6f1c","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/properties/choices/items"]},
"group#9959028641c48213babe6e4523e83066240bc2e16748cc0347bef2ec803ef8b8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[30,970],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9959028641c48213babe6e4523e83066240bc2e16748cc0347bef2ec803ef8b8","unstructured":"no","targets":["method_input:pause#/methods/pause/args"]},
"group#3d21e4794a7ccde12035b1e89171257c63b394d4b4ebe7246ef0e05f6ae379b5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d21e4794a7ccde12035b1e89171257c63b394d4b4ebe7246ef0e05f6ae379b5","unstructured":"no","targets":["method_input:pause#/methods/pause/args/additionalProperties"]},
"group#05845372956e80b920ecd12c4695b798a36553d96d9ee7dbef3c8fb6c7554f6b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"05845372956e80b920ecd12c4695b798a36553d96d9ee7dbef3c8fb6c7554f6b","unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/properties/instance"]},
"group#b05401b8e59d31fdd7e8fedb4239aaf5e54ca8f650e4c9591c63b8d41fa3e57d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[130,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b05401b8e59d31fdd7e8fedb4239aaf5e54ca8f650e4c9591c63b8d41fa3e57d","unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns"]},
"group#c7a746410af2406ce33c15a2809568de750dea75b7a6e011263e796a5c51799f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c7a746410af2406ce33c15a2809568de750dea75b7a6e011263e796a5c51799f","unstructured":"yes","targets":["method_result:pause#/methods/pause/returns/$defs/Playback","method_result:play#/methods/play/returns/$defs/Playback","method_result:status#/methods/status/returns/$defs/Playback"]},
"group#29c927f45df0cc312636c1640611866f3a9016b981f7dbb2539ac27a156d44ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29c927f45df0cc312636c1640611866f3a9016b981f7dbb2539ac27a156d44ab","unstructured":"yes","targets":["method_result:pause#/methods/pause/returns/$defs/PlaybackDisposition","method_result:play#/methods/play/returns/$defs/PlaybackDisposition"]},
"group#2eca8f80232d3d072717d9709e2e409f4a1e6e672190716655aa363ba4c6e0d9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"application_component","ip":[20,990],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2eca8f80232d3d072717d9709e2e409f4a1e6e672190716655aa363ba4c6e0d9","unstructured":"yes","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState","method_result:play#/methods/play/returns/$defs/PlayerState"]},
"group#15d4b7a58fffc412bf015760108fc584fdcfe622e8f5c680b45524c3cc0c15cb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,980],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15d4b7a58fffc412bf015760108fc584fdcfe622e8f5c680b45524c3cc0c15cb","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/additionalProperties","method_result:play#/methods/play/returns/$defs/PlayerState/additionalProperties"]},
"group#1bf0607edff4a1c0b7634717b2c13aedc7768062cda1d4d19dd166c493994bdf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1bf0607edff4a1c0b7634717b2c13aedc7768062cda1d4d19dd166c493994bdf","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/additionalProperties"]},
"group#a09f999eb77ffb28c03a69e3cbaf2120cbf2431a2f48377aa5945f5780757df7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"workflow_operation","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a09f999eb77ffb28c03a69e3cbaf2120cbf2431a2f48377aa5945f5780757df7","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/properties/disposition"]},
"group#bddea1694d33261c3e4a24eaa95a4323378777b9d7ca68f2cfd9393c0d554b57":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[10,990],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"bddea1694d33261c3e4a24eaa95a4323378777b9d7ca68f2cfd9393c0d554b57","unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns/properties/observed"]},
"group#57c3f43e00c5f85f2874b608b01a6970b9042d0aaefe565e68530659a12249fc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[20,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"57c3f43e00c5f85f2874b608b01a6970b9042d0aaefe565e68530659a12249fc","unstructured":"unresolved","targets":["method_input:play#/methods/play/args"]},
"group#28a6f0bce82e389af47c84932d540c63deae6d16e0b54f3de285327aca6e9da9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"code_schema","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28a6f0bce82e389af47c84932d540c63deae6d16e0b54f3de285327aca6e9da9","unstructured":"no","targets":["method_input:play#/methods/play/args/additionalProperties"]},
"group#49942f1e91a00452de7d597571f6f0f94ae5c9ed7942de62f7509685246d35a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"code_schema","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"49942f1e91a00452de7d597571f6f0f94ae5c9ed7942de62f7509685246d35a1","unstructured":"unresolved","targets":["method_input:play#/methods/play/args/properties/instance"]},
"group#1df48a0ac69e86f23bf569ca8abb9e9c730923357022f17419502569b4e35bb5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"code_schema","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1df48a0ac69e86f23bf569ca8abb9e9c730923357022f17419502569b4e35bb5","unstructured":"unresolved","targets":["method_result:play#/methods/play/returns"]},
"group#89834e45fb49440cb9e12ed5bc8e0685eee93c0148bcb3ae5352ce904f4abc85":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"89834e45fb49440cb9e12ed5bc8e0685eee93c0148bcb3ae5352ce904f4abc85","unstructured":"no","targets":["method_result:play#/methods/play/returns/additionalProperties"]},
"group#ddc91e6d893e880709ca30ff4a27a143e8bca48e2c762599180a35f768e3ed3d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"ddc91e6d893e880709ca30ff4a27a143e8bca48e2c762599180a35f768e3ed3d","unstructured":"unresolved","targets":["method_result:play#/methods/play/returns/properties/disposition"]},
"group#9f030df51ce4b1151997fb8fafa3a27d9c9df52f3e58144fecd79bcc200ded15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,980],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9f030df51ce4b1151997fb8fafa3a27d9c9df52f3e58144fecd79bcc200ded15","unstructured":"unresolved","targets":["method_result:play#/methods/play/returns/properties/observed"]},
"group#3431f78d5b8625ad3e956647a0d55da7506408bdb3fb7bac0944f486dcc50827":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[40,960],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3431f78d5b8625ad3e956647a0d55da7506408bdb3fb7bac0944f486dcc50827","unstructured":"yes","targets":["method_input:raise#/methods/raise/args"]},
"group#20230c95044eb33caef56f2435fc6647e0ac96479cfde2aeedbdd4697e24c6db":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[40,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20230c95044eb33caef56f2435fc6647e0ac96479cfde2aeedbdd4697e24c6db","unstructured":"no","targets":["method_input:raise#/methods/raise/args/additionalProperties"]},
"group#69fb41a18d2bea9ca951d54af47b2a4e0e72f8be8b123771ecfb5d8901580442":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"workflow_operation","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"69fb41a18d2bea9ca951d54af47b2a4e0e72f8be8b123771ecfb5d8901580442","unstructured":"unresolved","targets":["method_input:raise#/methods/raise/args/properties/instance"]},
"group#76c547d5c899451cdbd768172bb906f5d22f494192b56afbd849ea79cc47e888":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"76c547d5c899451cdbd768172bb906f5d22f494192b56afbd849ea79cc47e888","unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns"]},
"group#12b8ade3770d22c7d54e6bd09120166c844695523d75e4107c8028b246c7d1c4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"12b8ade3770d22c7d54e6bd09120166c844695523d75e4107c8028b246c7d1c4","unstructured":"yes","targets":["method_result:raise#/methods/raise/returns/$defs/AcceptedDisposition"]},
"group#3df69690c3d7ed39db105ff32ad0df5ad1f0913b06db6da72414ba28000827a8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[30,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3df69690c3d7ed39db105ff32ad0df5ad1f0913b06db6da72414ba28000827a8","unstructured":"yes","targets":["method_result:raise#/methods/raise/returns/$defs/Activation"]},
"group#a4314a266848902f5dae32767cc3da5e945e5c27ad19a6fb13a4c82906f5ec72":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"structural_metadata","ip":[40,970],"pii":[90,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a4314a266848902f5dae32767cc3da5e945e5c27ad19a6fb13a4c82906f5ec72","unstructured":"no","targets":["method_result:raise#/methods/raise/returns/additionalProperties"]},
"group#fe7d2d57aa6c4402a0d9a28f3a81fce10922246fd0ac86f080827baa6b5fabab":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe7d2d57aa6c4402a0d9a28f3a81fce10922246fd0ac86f080827baa6b5fabab","unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/activation"]},
"group#39b4c6c5319b376178e58ec7da26bbe2d994466d4c69792188dd7cdf6c1aeef2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"workflow_operation","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"39b4c6c5319b376178e58ec7da26bbe2d994466d4c69792188dd7cdf6c1aeef2","unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/disposition"]},
"group#b4c22aad13fc5fab47f91e31c129d639d43f8132e92e7b820df50f4e8cf9356e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[30,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b4c22aad13fc5fab47f91e31c129d639d43f8132e92e7b820df50f4e8cf9356e","unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/instance"]},
"group#6da508df5cfbc5d7a647561cf93ab743857d2e23e2f9ada70561658e8b292858":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[20,990],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6da508df5cfbc5d7a647561cf93ab743857d2e23e2f9ada70561658e8b292858","unstructured":"unresolved","targets":["method_input:status#/methods/status/args"]},
"group#338eba1f7865e01d8e9227efcb1daf430e9099a9e8c246f1d5b57f279bdcd370":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"338eba1f7865e01d8e9227efcb1daf430e9099a9e8c246f1d5b57f279bdcd370","unstructured":"no","targets":["method_input:status#/methods/status/args/additionalProperties"]},
"group#784d99a2cf602c4772e1d9382435f917352740575864287b709a92a711d88d76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[30,980],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"784d99a2cf602c4772e1d9382435f917352740575864287b709a92a711d88d76","unstructured":"unresolved","targets":["method_input:status#/methods/status/args/properties/instance"]},
"group#62c1abf64d8f224efe06fc69ed48fd6327a8b43809a3a3401171bbea2256e5a4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"application_component","ip":[40,960],"pii":[160,840]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"62c1abf64d8f224efe06fc69ed48fd6327a8b43809a3a3401171bbea2256e5a4","unstructured":"unresolved","targets":["method_result:status#/methods/status/returns"]},
"group#43ee4883f609525b38e35652aeee974cac806d8e6b9d4c4511c2f69d1f0db7ea":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":560,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"43ee4883f609525b38e35652aeee974cac806d8e6b9d4c4511c2f69d1f0db7ea","unstructured":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
"group#9fc718db34aa43199f85e31f0f05c23c79ad94ccc2af7d8a9aee813ea5db8180":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9fc718db34aa43199f85e31f0f05c23c79ad94ccc2af7d8a9aee813ea5db8180","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_control"]},
"group#1de3a807c87c890d936f4203e4f2331292dfc9ad177b9cf1fde2c6da8d2acab9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[10,1000],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"1de3a807c87c890d936f4203e4f2331292dfc9ad177b9cf1fde2c6da8d2acab9","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_pause"]},
"group#9c126b2a783178fbb72194a4a89ee406eb71915e6e69015397c4ec4ccc154907":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"9c126b2a783178fbb72194a4a89ee406eb71915e6e69015397c4ec4ccc154907","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_play"]},
"group#cc8495c41a59665c94c3f888fec99c115cef04e15eafe1e2c0aecbbbef5dc425":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"cc8495c41a59665c94c3f888fec99c115cef04e15eafe1e2c0aecbbbef5dc425","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_raise"]},
"group#df5287c31d3a6dd3aa0aec7a7fac49174fa37ea5da09a0bdaa201c45ea3b9e1a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"application_component","ip":[20,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"df5287c31d3a6dd3aa0aec7a7fac49174fa37ea5da09a0bdaa201c45ea3b9e1a","unstructured":"unresolved","targets":["method_result:status#/methods/status/returns/properties/instance"]},
"group#1f0f1c00ee831914b796b59dc0630825ab250fd9ff90ad58701494f7ee1eae6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"application_component","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1f0f1c00ee831914b796b59dc0630825ab250fd9ff90ad58701494f7ee1eae6a","unstructured":"unresolved","targets":["method_result:status#/methods/status/returns/properties/playback"]}
}"####,
    }
}
// End source-owned Jev field context.

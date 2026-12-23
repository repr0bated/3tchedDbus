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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0acf2b4bb86ee7afc3ddec146d9f7070c2c045294c1ec545db8600644de43bfb","unstructured":"unresolved"} */ pub kind: LaunchKind,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"974eba4a35caf9c174846eff6858dbdb48005c33b69707cc1ed9460bbd184fdd","unstructured":"yes"} */ #[serde(deserialize_with = "canonical_uuid")]
    #[schemars(with = "String", regex(pattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))]
    pub id: uuid::Uuid,
}

/// One running player instance. Per association only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstanceRef {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec3a810d5046db27fd6cb85501fb2a66c0bdc553c22ef621756c9abb65f98fa6","unstructured":"unresolved"} */ pub kind: InstanceKind,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_357","chunk_sha256":"728e4e3cd277ddfc724556d35c04bfe533f50d7f474657f455f8445cac486446","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"178cee213d2c32737f288d3696515aef0d4b37911d10b821dc2cc9218a91b8d2","unstructured":"yes"} */ #[serde(deserialize_with = "canonical_uuid")]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab6353a4b8ccea63d8212e20041846c0161b60bbae40c5a473892ca74830bcb2","unstructured":"yes"} */ #[schemars(length(min = 1, max = 128))]
    pub label: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4b5fcb8f3442f3e542122a4c89030d0b016b669e85df2af009083ec641211265","unstructured":"unresolved"} */ pub target: Target,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_151","chunk_sha256":"6aa597cdb8ea9cab1aadf2db2d6ad3babd2d589d22d8375d2d662ac92b26bd9c","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"3c91c8f7aab4b1a40b83287ba0d4fa93bb41f5e2c1fc665dc2616aedd21d53ea","unstructured":"yes"} */ #[schemars(length(min = 1, max = 4), extend("uniqueItems" = true))]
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"3891c670ca180975abab5866d213a3e2a82fe5cbf4c85644989ebb3785be4827","unstructured":"unresolved"} */ pub instance: InstanceRef,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"593c75f4c05682d0370d9c3c1fea1140c8ac38d86e8ef2ff865b150515b2eedc","unstructured":"unresolved"} */ pub playback: Playback,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"067972488b7d80ac777b0165d810958f7a659375d69654892ee511759c11cb83","unstructured":"no"} */ pub can_control: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"193a72d9ea1bc20f04046abb8608888bef554a1d33a666ef34303bf31ccecce7","unstructured":"no"} */ pub can_play: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8553aac08ea972ce8e5295b0ec2fcd8fe34d7e3c54648e74a6c67bc6f01d87af","unstructured":"no"} */ pub can_pause: bool,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4099c4f6a5bc61f5d2ecac028ea64205ad8bf021eeb4c98b1533f69169b5da12","unstructured":"no"} */ pub can_raise: bool,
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
"group#0acf2b4bb86ee7afc3ddec146d9f7070c2c045294c1ec545db8600644de43bfb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0acf2b4bb86ee7afc3ddec146d9f7070c2c045294c1ec545db8600644de43bfb","unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/kind","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/kind"]},
"group#974eba4a35caf9c174846eff6858dbdb48005c33b69707cc1ed9460bbd184fdd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"974eba4a35caf9c174846eff6858dbdb48005c33b69707cc1ed9460bbd184fdd","unstructured":"yes","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/id","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/id"]},
"group#ec3a810d5046db27fd6cb85501fb2a66c0bdc553c22ef621756c9abb65f98fa6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec3a810d5046db27fd6cb85501fb2a66c0bdc553c22ef621756c9abb65f98fa6","unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/kind","method_input:play#/methods/play/args/$defs/InstanceRef/properties/kind","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/kind","method_input:status#/methods/status/args/$defs/InstanceRef/properties/kind","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/kind","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/kind","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/kind","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/kind","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/kind","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/kind"]},
"group#178cee213d2c32737f288d3696515aef0d4b37911d10b821dc2cc9218a91b8d2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_357","chunk_sha256":"728e4e3cd277ddfc724556d35c04bfe533f50d7f474657f455f8445cac486446","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"178cee213d2c32737f288d3696515aef0d4b37911d10b821dc2cc9218a91b8d2","unstructured":"yes","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/id","method_input:play#/methods/play/args/$defs/InstanceRef/properties/id","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/id","method_input:status#/methods/status/args/$defs/InstanceRef/properties/id","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/id","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/id","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/id","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/id","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/id","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/id"]},
"group#ab6353a4b8ccea63d8212e20041846c0161b60bbae40c5a473892ca74830bcb2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ab6353a4b8ccea63d8212e20041846c0161b60bbae40c5a473892ca74830bcb2","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/label"]},
"group#4b5fcb8f3442f3e542122a4c89030d0b016b669e85df2af009083ec641211265":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4b5fcb8f3442f3e542122a4c89030d0b016b669e85df2af009083ec641211265","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/target"]},
"group#3c91c8f7aab4b1a40b83287ba0d4fa93bb41f5e2c1fc665dc2616aedd21d53ea":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_151","chunk_sha256":"6aa597cdb8ea9cab1aadf2db2d6ad3babd2d589d22d8375d2d662ac92b26bd9c","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"3c91c8f7aab4b1a40b83287ba0d4fa93bb41f5e2c1fc665dc2616aedd21d53ea","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions"]},
"group#3891c670ca180975abab5866d213a3e2a82fe5cbf4c85644989ebb3785be4827":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"3891c670ca180975abab5866d213a3e2a82fe5cbf4c85644989ebb3785be4827","unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/instance","method_result:play#/methods/play/returns/$defs/PlayerState/properties/instance"]},
"group#593c75f4c05682d0370d9c3c1fea1140c8ac38d86e8ef2ff865b150515b2eedc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"593c75f4c05682d0370d9c3c1fea1140c8ac38d86e8ef2ff865b150515b2eedc","unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/playback","method_result:play#/methods/play/returns/$defs/PlayerState/properties/playback"]},
"group#067972488b7d80ac777b0165d810958f7a659375d69654892ee511759c11cb83":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"067972488b7d80ac777b0165d810958f7a659375d69654892ee511759c11cb83","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_control","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_control"]},
"group#193a72d9ea1bc20f04046abb8608888bef554a1d33a666ef34303bf31ccecce7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"193a72d9ea1bc20f04046abb8608888bef554a1d33a666ef34303bf31ccecce7","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_play","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_play"]},
"group#8553aac08ea972ce8e5295b0ec2fcd8fe34d7e3c54648e74a6c67bc6f01d87af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"8553aac08ea972ce8e5295b0ec2fcd8fe34d7e3c54648e74a6c67bc6f01d87af","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_pause","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_pause"]},
"group#4099c4f6a5bc61f5d2ecac028ea64205ad8bf021eeb4c98b1533f69169b5da12":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4099c4f6a5bc61f5d2ecac028ea64205ad8bf021eeb4c98b1533f69169b5da12","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_raise","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_raise"]},
"group#3b46136fff9f04a335f2663c9f15532452e0db4d7450df78d9619ff9d31bc6d3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3b46136fff9f04a335f2663c9f15532452e0db4d7450df78d9619ff9d31bc6d3","unstructured":"yes","targets":["method_input:launch#/methods/launch/args"]},
"group#57122a4388f83cb4d108e4f91fe98d18a852eff85a0c09da1f0f9a08ec6ca7fe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57122a4388f83cb4d108e4f91fe98d18a852eff85a0c09da1f0f9a08ec6ca7fe","unstructured":"yes","targets":["method_input:launch#/methods/launch/args/$defs/LaunchKind","method_result:list#/methods/list/returns/$defs/LaunchKind"]},
"group#538ca1e83dc8996a647f5b39433cc24a4fec8a2d38ea56a19562df1e4a202d60":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"538ca1e83dc8996a647f5b39433cc24a4fec8a2d38ea56a19562df1e4a202d60","unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef","method_result:list#/methods/list/returns/$defs/LaunchRef"]},
"group#6583795b12e93b8c862589063739a9aeeccf14d9fe7ad7d5ea4f4617db235bf8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6583795b12e93b8c862589063739a9aeeccf14d9fe7ad7d5ea4f4617db235bf8","unstructured":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/additionalProperties","method_result:list#/methods/list/returns/$defs/LaunchRef/additionalProperties"]},
"group#f478ab4f4e523384bf13b4cfcebdd7c74f87c55b19d4444271b3d02272a0575a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f478ab4f4e523384bf13b4cfcebdd7c74f87c55b19d4444271b3d02272a0575a","unstructured":"no","targets":["method_input:launch#/methods/launch/args/additionalProperties"]},
"group#70a76f378d1e07af88f3088ee3eebf6b8935fa61ddba75b5d9e2ab7e5d306d40":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"70a76f378d1e07af88f3088ee3eebf6b8935fa61ddba75b5d9e2ab7e5d306d40","unstructured":"unresolved","targets":["method_input:launch#/methods/launch/args/properties/application"]},
"group#d9c3c960b085aac74adbcf853b89d7a2394cb178d2d9668c2087497550a03cc5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d9c3c960b085aac74adbcf853b89d7a2394cb178d2d9668c2087497550a03cc5","unstructured":"unresolved","targets":["method_result:launch#/methods/launch/returns"]},
"group#6cdaa3e58c7f269493381e09cee9792a333bfed8e7f5a7f25e148b0a235a887f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6cdaa3e58c7f269493381e09cee9792a333bfed8e7f5a7f25e148b0a235a887f","unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/$defs/InstanceKind","method_input:play#/methods/play/args/$defs/InstanceKind","method_input:raise#/methods/raise/args/$defs/InstanceKind","method_input:status#/methods/status/args/$defs/InstanceKind","method_result:launch#/methods/launch/returns/$defs/InstanceKind","method_result:list#/methods/list/returns/$defs/InstanceKind","method_result:pause#/methods/pause/returns/$defs/InstanceKind","method_result:play#/methods/play/returns/$defs/InstanceKind","method_result:raise#/methods/raise/returns/$defs/InstanceKind","method_result:status#/methods/status/returns/$defs/InstanceKind"]},
"group#3b71253ff57799bdffb687e91bf6fc8f9de1d6689890aec763c767a953d37ed2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b71253ff57799bdffb687e91bf6fc8f9de1d6689890aec763c767a953d37ed2","unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef","method_input:play#/methods/play/args/$defs/InstanceRef","method_input:raise#/methods/raise/args/$defs/InstanceRef","method_input:status#/methods/status/args/$defs/InstanceRef","method_result:launch#/methods/launch/returns/$defs/InstanceRef","method_result:list#/methods/list/returns/$defs/InstanceRef","method_result:pause#/methods/pause/returns/$defs/InstanceRef","method_result:play#/methods/play/returns/$defs/InstanceRef","method_result:raise#/methods/raise/returns/$defs/InstanceRef","method_result:status#/methods/status/returns/$defs/InstanceRef"]},
"group#8e37ab416dd08c80901db5998bb61b63feb8bba6805b24a14ac29919de3a3cb8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8e37ab416dd08c80901db5998bb61b63feb8bba6805b24a14ac29919de3a3cb8","unstructured":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/additionalProperties","method_input:play#/methods/play/args/$defs/InstanceRef/additionalProperties","method_input:raise#/methods/raise/args/$defs/InstanceRef/additionalProperties","method_input:status#/methods/status/args/$defs/InstanceRef/additionalProperties","method_result:launch#/methods/launch/returns/$defs/InstanceRef/additionalProperties","method_result:list#/methods/list/returns/$defs/InstanceRef/additionalProperties","method_result:pause#/methods/pause/returns/$defs/InstanceRef/additionalProperties","method_result:play#/methods/play/returns/$defs/InstanceRef/additionalProperties","method_result:raise#/methods/raise/returns/$defs/InstanceRef/additionalProperties","method_result:status#/methods/status/returns/$defs/InstanceRef/additionalProperties"]},
"group#f298167f133801ccc44271150f50059ae1622efdf3bb1915c5265f4a9c6d4ebf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"f298167f133801ccc44271150f50059ae1622efdf3bb1915c5265f4a9c6d4ebf","unstructured":"yes","targets":["method_result:launch#/methods/launch/returns/$defs/LaunchedDisposition"]},
"group#34e58bc97e645686fd8c7c22610e8b29dc5cc5152222dd7d1a5181b2ffd95900":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"34e58bc97e645686fd8c7c22610e8b29dc5cc5152222dd7d1a5181b2ffd95900","unstructured":"no","targets":["method_result:launch#/methods/launch/returns/additionalProperties"]},
"group#d69c8dfc4c945cc0939ed325edfaf6780fa52ab5839e6572749a12fadf4d47ee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"d69c8dfc4c945cc0939ed325edfaf6780fa52ab5839e6572749a12fadf4d47ee","unstructured":"yes","targets":["method_result:launch#/methods/launch/returns/properties/disposition"]},
"group#c4249a42a5c40c8c57ecd71932c34c365baf6ae5ae4956ac793aa708f4f7dfbe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c4249a42a5c40c8c57ecd71932c34c365baf6ae5ae4956ac793aa708f4f7dfbe","unstructured":"unresolved","targets":["method_result:launch#/methods/launch/returns/properties/instance"]},
"group#639eb677aa46d3c42597fc304430fe17919b4a68b8142842b6b2f0caf551301b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"639eb677aa46d3c42597fc304430fe17919b4a68b8142842b6b2f0caf551301b","unstructured":"unresolved","targets":["method_input:list#/methods/list/args"]},
"group#b73808c0fd9f9fbb1f40f9f24ec6c31006edb5ae889652d98779a8d0f6e884fa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b73808c0fd9f9fbb1f40f9f24ec6c31006edb5ae889652d98779a8d0f6e884fa","unstructured":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
"group#ab158cc4e2af2722938543a12b3e137a8cbea1930e46c83389afe46611c59cef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ab158cc4e2af2722938543a12b3e137a8cbea1930e46c83389afe46611c59cef","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns"]},
"group#eaebc5dfd71ce342a7aab40ee63c04cf8caac4c5304088a07e4124f0d7368826":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"eaebc5dfd71ce342a7aab40ee63c04cf8caac4c5304088a07e4124f0d7368826","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Action"]},
"group#0d27e86df295318f85b3dc4729dc98277dbb539c928d4b85febe2b2c2dc5d6fa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d27e86df295318f85b3dc4729dc98277dbb539c928d4b85febe2b2c2dc5d6fa","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice"]},
"group#b47da18284228de5fbf020b94ecb798c8dfe2ef94e04fbd0203d9ec76e4dc99a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b47da18284228de5fbf020b94ecb798c8dfe2ef94e04fbd0203d9ec76e4dc99a","unstructured":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/additionalProperties"]},
"group#09431031c91feeb3e5b19f3a79629343aa9d4008e00230662faaa2a76e1cdb96":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_151","chunk_sha256":"6aa597cdb8ea9cab1aadf2db2d6ad3babd2d589d22d8375d2d662ac92b26bd9c","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"09431031c91feeb3e5b19f3a79629343aa9d4008e00230662faaa2a76e1cdb96","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions/items"]},
"group#c037bad09de95421565d9e535916c6a9102864e162ca7922478dd123a1050451":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c037bad09de95421565d9e535916c6a9102864e162ca7922478dd123a1050451","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Target"]},
"group#5df3bf9ef547ab2010259661e9f705c59db056f0eb0a1f8340ee8bc5ea0a6887":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5df3bf9ef547ab2010259661e9f705c59db056f0eb0a1f8340ee8bc5ea0a6887","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/0"]},
"group#1ee0bd7b2c961becb8d822db4b15cd631513142e6de2a4ebccd6478be2eedb8b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"1ee0bd7b2c961becb8d822db4b15cd631513142e6de2a4ebccd6478be2eedb8b","unstructured":"yes","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/1"]},
"group#bd903d848af6633cebe77fd7f3dd9bce3f73de46e8ac6f7fe1c5e05846084486":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bd903d848af6633cebe77fd7f3dd9bce3f73de46e8ac6f7fe1c5e05846084486","unstructured":"no","targets":["method_result:list#/methods/list/returns/additionalProperties"]},
"group#8dc52773cbb22d840ed45ddf87749d4cdfc83565c8ca1fac7c290c16f73b7758":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8dc52773cbb22d840ed45ddf87749d4cdfc83565c8ca1fac7c290c16f73b7758","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/properties/choices"]},
"group#828e08df8da6a4b7ebbf65df2c0dcc1afca8d707873f5c4328c2e97671eea219":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"828e08df8da6a4b7ebbf65df2c0dcc1afca8d707873f5c4328c2e97671eea219","unstructured":"unresolved","targets":["method_result:list#/methods/list/returns/properties/choices/items"]},
"group#bedc96be97d12af0528c18a997b2323d69db5e2d31f8d8c910e3005bca662ec9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bedc96be97d12af0528c18a997b2323d69db5e2d31f8d8c910e3005bca662ec9","unstructured":"no","targets":["method_input:pause#/methods/pause/args"]},
"group#a94fb6e78b74e1978caba3e072ecca648165b0947c43b1fa295544e509db9193":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a94fb6e78b74e1978caba3e072ecca648165b0947c43b1fa295544e509db9193","unstructured":"no","targets":["method_input:pause#/methods/pause/args/additionalProperties"]},
"group#340e2c7a59070f1b96ffefbcb88b69528563e43f220461d6c2f2051a450974cf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"340e2c7a59070f1b96ffefbcb88b69528563e43f220461d6c2f2051a450974cf","unstructured":"unresolved","targets":["method_input:pause#/methods/pause/args/properties/instance"]},
"group#0dffbe76e8a60228eb9d31529f79a645f991ae542a6b1720fe2811efe2943042":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0dffbe76e8a60228eb9d31529f79a645f991ae542a6b1720fe2811efe2943042","unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns"]},
"group#73203cbea7b0c65e6cd296abc3300e6b78647410c6e2dea2e2d6b73d20672147":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"73203cbea7b0c65e6cd296abc3300e6b78647410c6e2dea2e2d6b73d20672147","unstructured":"yes","targets":["method_result:pause#/methods/pause/returns/$defs/Playback","method_result:play#/methods/play/returns/$defs/Playback","method_result:status#/methods/status/returns/$defs/Playback"]},
"group#c0e802c5dbe81764bc418acc151cd56b5e65af018ff28bc5613b1b7742d57902":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c0e802c5dbe81764bc418acc151cd56b5e65af018ff28bc5613b1b7742d57902","unstructured":"yes","targets":["method_result:pause#/methods/pause/returns/$defs/PlaybackDisposition","method_result:play#/methods/play/returns/$defs/PlaybackDisposition"]},
"group#36a67056eb15d1b733627d6e0d6374147d85a0514b9b11890449ef72b288fc0a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"36a67056eb15d1b733627d6e0d6374147d85a0514b9b11890449ef72b288fc0a","unstructured":"yes","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState","method_result:play#/methods/play/returns/$defs/PlayerState"]},
"group#f55df313f45ccbdd5e11b49a0fe890159d200acde0bfdf9562153fe9b2be13a4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f55df313f45ccbdd5e11b49a0fe890159d200acde0bfdf9562153fe9b2be13a4","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/additionalProperties","method_result:play#/methods/play/returns/$defs/PlayerState/additionalProperties"]},
"group#f06129c921931ea09d39952e5d10ec8027f17e0238a1c699fb16ab08edd44b26":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f06129c921931ea09d39952e5d10ec8027f17e0238a1c699fb16ab08edd44b26","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/additionalProperties"]},
"group#0fb3f5368c3d7944a09f81825e78c622e7dd3863c301dd86331a2b9b92220c23":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"0fb3f5368c3d7944a09f81825e78c622e7dd3863c301dd86331a2b9b92220c23","unstructured":"no","targets":["method_result:pause#/methods/pause/returns/properties/disposition"]},
"group#404be77deceae093377b9868493021518ae21a72f139d220121b8ed70b08f892":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"404be77deceae093377b9868493021518ae21a72f139d220121b8ed70b08f892","unstructured":"unresolved","targets":["method_result:pause#/methods/pause/returns/properties/observed"]},
"group#a0ea56ea085b0c7315a8e11ee6710b2ec4165cc1adeec7d6137c920062ba2088":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0ea56ea085b0c7315a8e11ee6710b2ec4165cc1adeec7d6137c920062ba2088","unstructured":"unresolved","targets":["method_input:play#/methods/play/args"]},
"group#faa9e71a96f57b8b04c3e7dff2a72f0078cf64297eb6df535be7fd93d37373dc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"faa9e71a96f57b8b04c3e7dff2a72f0078cf64297eb6df535be7fd93d37373dc","unstructured":"no","targets":["method_input:play#/methods/play/args/additionalProperties"]},
"group#37d8baffd495d04f4be24fd7f70265e5b90a0dc6c74af785d63744148bd2c530":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"37d8baffd495d04f4be24fd7f70265e5b90a0dc6c74af785d63744148bd2c530","unstructured":"unresolved","targets":["method_input:play#/methods/play/args/properties/instance"]},
"group#c47dacc9b59e7fb01176cfbaa70e5c8cb8758ef255a5a979e25ba27cc6877b8f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c47dacc9b59e7fb01176cfbaa70e5c8cb8758ef255a5a979e25ba27cc6877b8f","unstructured":"unresolved","targets":["method_result:play#/methods/play/returns"]},
"group#1d707f6a95ae5e00493cf6b86091a37246081391141df8d86b3ee70b6ae38c84":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1d707f6a95ae5e00493cf6b86091a37246081391141df8d86b3ee70b6ae38c84","unstructured":"no","targets":["method_result:play#/methods/play/returns/additionalProperties"]},
"group#dad2af635abe345351b697452ca1d0cb538a7633fbb31a6eed66bd5d0def672f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"dad2af635abe345351b697452ca1d0cb538a7633fbb31a6eed66bd5d0def672f","unstructured":"unresolved","targets":["method_result:play#/methods/play/returns/properties/disposition"]},
"group#2363da080b10580be9a407ba8ad327a919e50ef0710f0bd29d4c12ae31d7e99f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"2363da080b10580be9a407ba8ad327a919e50ef0710f0bd29d4c12ae31d7e99f","unstructured":"unresolved","targets":["method_result:play#/methods/play/returns/properties/observed"]},
"group#ba3943732548d0aa55e6b49cdd172ce6c4629be268d6d1dfd60df34edea03cd9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ba3943732548d0aa55e6b49cdd172ce6c4629be268d6d1dfd60df34edea03cd9","unstructured":"yes","targets":["method_input:raise#/methods/raise/args"]},
"group#d1dd14bc7a68281c69154b3301248d5ad2a31c8d097d60323691a94a88ff107d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d1dd14bc7a68281c69154b3301248d5ad2a31c8d097d60323691a94a88ff107d","unstructured":"no","targets":["method_input:raise#/methods/raise/args/additionalProperties"]},
"group#34726f85202bd6ae74abc923a0edd3dfbcf6e47adf908ca003ee1071b669991c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"34726f85202bd6ae74abc923a0edd3dfbcf6e47adf908ca003ee1071b669991c","unstructured":"unresolved","targets":["method_input:raise#/methods/raise/args/properties/instance"]},
"group#2132d70abf9702f370de715fbac2d5474fc314dfd806a14a663cf1017311b95a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2132d70abf9702f370de715fbac2d5474fc314dfd806a14a663cf1017311b95a","unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns"]},
"group#941193e8e935db593f880a2e34c84fab1178ecf365dc23fe99553ce4aa26caa5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"941193e8e935db593f880a2e34c84fab1178ecf365dc23fe99553ce4aa26caa5","unstructured":"yes","targets":["method_result:raise#/methods/raise/returns/$defs/AcceptedDisposition"]},
"group#b9423535a7b1985ba721e2a81f155bed8ef387d9867ff8b65bff035a96fc1b89":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9423535a7b1985ba721e2a81f155bed8ef387d9867ff8b65bff035a96fc1b89","unstructured":"yes","targets":["method_result:raise#/methods/raise/returns/$defs/Activation"]},
"group#6852ca1b64fb78fbf34a262c85b10579053aea7a0b30ab5364a9618a6a7b8cfa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6852ca1b64fb78fbf34a262c85b10579053aea7a0b30ab5364a9618a6a7b8cfa","unstructured":"no","targets":["method_result:raise#/methods/raise/returns/additionalProperties"]},
"group#23e1b32e95502c5ca11569893ad7c9dbb568a2a8e8c1ee4e6d5bb3fc3232e873":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"23e1b32e95502c5ca11569893ad7c9dbb568a2a8e8c1ee4e6d5bb3fc3232e873","unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/activation"]},
"group#a2a32ed1c866f2ed7c3ac9ed1dc61c31d45d322119645b1d964dd2ff594ce8c7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"outcome","source_fingerprint":"a2a32ed1c866f2ed7c3ac9ed1dc61c31d45d322119645b1d964dd2ff594ce8c7","unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/disposition"]},
"group#7a03c74e6c978e3cbd83ef8297565900531115c2826e2a407855a4dc4bb903d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"7a03c74e6c978e3cbd83ef8297565900531115c2826e2a407855a4dc4bb903d0","unstructured":"unresolved","targets":["method_result:raise#/methods/raise/returns/properties/instance"]},
"group#e304a4aa1732f3419462493fc387be4dbd490a052c56be727edddc701eb076b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e304a4aa1732f3419462493fc387be4dbd490a052c56be727edddc701eb076b9","unstructured":"unresolved","targets":["method_input:status#/methods/status/args"]},
"group#f81649477e7410e9e1867631e8ac0b19eb0a4fc93f32f7fcc9b02fe9a83cfc40":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f81649477e7410e9e1867631e8ac0b19eb0a4fc93f32f7fcc9b02fe9a83cfc40","unstructured":"no","targets":["method_input:status#/methods/status/args/additionalProperties"]},
"group#8d4f7512430a065cdd6ea26a41bc6f368617374c8f659e14a55606ebdf0010b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8d4f7512430a065cdd6ea26a41bc6f368617374c8f659e14a55606ebdf0010b5","unstructured":"unresolved","targets":["method_input:status#/methods/status/args/properties/instance"]},
"group#fa888686a03b5d8dac336d998573af7b1ccd84b361d0eefa1d7616d0b071f4dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fa888686a03b5d8dac336d998573af7b1ccd84b361d0eefa1d7616d0b071f4dc","unstructured":"unresolved","targets":["method_result:status#/methods/status/returns"]},
"group#b5355dfc2b00f8672dded39de7cd1edd9ce9bf489600bee02815abb552f57296":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b5355dfc2b00f8672dded39de7cd1edd9ce9bf489600bee02815abb552f57296","unstructured":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
"group#38d13c87baeca6448a876a98bbc51a82c9126a606275d9520111a7aba4c4e5f5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"38d13c87baeca6448a876a98bbc51a82c9126a606275d9520111a7aba4c4e5f5","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_control"]},
"group#179be782ef77d1d22addbb2ec6cefaa5ed90c067f97c2713bf9a3c14f738d307":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"179be782ef77d1d22addbb2ec6cefaa5ed90c067f97c2713bf9a3c14f738d307","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_pause"]},
"group#95372e5d6ba0cfba8063b9a9508a61ecdb7ea2adb9621c01befb0a0d575a27cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"95372e5d6ba0cfba8063b9a9508a61ecdb7ea2adb9621c01befb0a0d575a27cb","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_play"]},
"group#69105564b01539d101e16dc6b8b0b3315965c182351a5c475e7c8edbbc72858f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"69105564b01539d101e16dc6b8b0b3315965c182351a5c475e7c8edbbc72858f","unstructured":"no","targets":["method_result:status#/methods/status/returns/properties/can_raise"]},
"group#5767b872f6c463e2f5d64548d9330cd417fd75a5b057b50ec8c85c9cda9c9a15":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5767b872f6c463e2f5d64548d9330cd417fd75a5b057b50ec8c85c9cda9c9a15","unstructured":"unresolved","targets":["method_result:status#/methods/status/returns/properties/instance"]},
"group#223f9bc6ec5afcd216db2b96c0cba72d251e4cc807a57b0615aba8ab21aa0d3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"223f9bc6ec5afcd216db2b96c0cba72d251e4cc807a57b0615aba8ab21aa0d3c","unstructured":"unresolved","targets":["method_result:status#/methods/status/returns/properties/playback"]}
}"####,
    }
}
// End source-owned Jev field context.

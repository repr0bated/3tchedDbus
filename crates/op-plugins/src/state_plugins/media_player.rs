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
    pub kind: LaunchKind,
    #[serde(deserialize_with = "canonical_uuid")]
    #[schemars(with = "String", regex(pattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))]
    pub id: uuid::Uuid,
}

/// One running player instance. Per association only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstanceRef {
    pub kind: InstanceKind,
    #[serde(deserialize_with = "canonical_uuid")]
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
    #[schemars(length(min = 1, max = 128))]
    pub label: String,
    pub target: Target,
    #[schemars(length(min = 1, max = 4), extend("uniqueItems" = true))]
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
    pub instance: InstanceRef,
    pub playback: Playback,
    pub can_control: bool,
    pub can_play: bool,
    pub can_pause: bool,
    pub can_raise: bool,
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
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["enumerations_sets_choice","identifiers_references","text_markup_structured_content","security_secrets_cryptography"],"types":["enum","record_ref","display_text"],"restricted_reasons":[],"labels":[
{"run":0,"secret":["no",50,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:launch#/methods/launch/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchKind","method_result:list#/methods/list/returns/$defs/LaunchKind"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef","method_result:list#/methods/list/returns/$defs/LaunchRef"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/additionalProperties","method_result:list#/methods/list/returns/$defs/LaunchRef/additionalProperties"]},
{"run":0,"category":1,"type":[1,770],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/id","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/id"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:launch#/methods/launch/args/$defs/LaunchRef/properties/kind","method_result:list#/methods/list/returns/$defs/LaunchRef/properties/kind"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:launch#/methods/launch/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:launch#/methods/launch/args/properties/application"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:list#/methods/list/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_input:pause#/methods/pause/args"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceKind","method_input:play#/methods/play/args/$defs/InstanceKind","method_input:raise#/methods/raise/args/$defs/InstanceKind","method_input:status#/methods/status/args/$defs/InstanceKind","method_result:launch#/methods/launch/returns/$defs/InstanceKind","method_result:list#/methods/list/returns/$defs/InstanceKind","method_result:pause#/methods/pause/returns/$defs/InstanceKind","method_result:play#/methods/play/returns/$defs/InstanceKind","method_result:raise#/methods/raise/returns/$defs/InstanceKind","method_result:status#/methods/status/returns/$defs/InstanceKind"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef","method_input:play#/methods/play/args/$defs/InstanceRef","method_input:raise#/methods/raise/args/$defs/InstanceRef","method_input:status#/methods/status/args/$defs/InstanceRef","method_result:launch#/methods/launch/returns/$defs/InstanceRef","method_result:list#/methods/list/returns/$defs/InstanceRef","method_result:pause#/methods/pause/returns/$defs/InstanceRef","method_result:play#/methods/play/returns/$defs/InstanceRef","method_result:raise#/methods/raise/returns/$defs/InstanceRef","method_result:status#/methods/status/returns/$defs/InstanceRef"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/additionalProperties","method_input:play#/methods/play/args/$defs/InstanceRef/additionalProperties","method_input:raise#/methods/raise/args/$defs/InstanceRef/additionalProperties","method_input:status#/methods/status/args/$defs/InstanceRef/additionalProperties","method_result:launch#/methods/launch/returns/$defs/InstanceRef/additionalProperties","method_result:list#/methods/list/returns/$defs/InstanceRef/additionalProperties","method_result:pause#/methods/pause/returns/$defs/InstanceRef/additionalProperties","method_result:play#/methods/play/returns/$defs/InstanceRef/additionalProperties","method_result:raise#/methods/raise/returns/$defs/InstanceRef/additionalProperties","method_result:status#/methods/status/returns/$defs/InstanceRef/additionalProperties"]},
{"run":0,"category":1,"type":[1,750],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/id","method_input:play#/methods/play/args/$defs/InstanceRef/properties/id","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/id","method_input:status#/methods/status/args/$defs/InstanceRef/properties/id","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/id","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/id","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/id","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/id","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/id","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/id"]},
{"run":0,"category":0,"type":[0,1000],"secret":["no",0,"contents"],"personal":["no",0,"contents"],"restricted":"no","targets":["method_input:pause#/methods/pause/args/$defs/InstanceRef/properties/kind","method_input:play#/methods/play/args/$defs/InstanceRef/properties/kind","method_input:raise#/methods/raise/args/$defs/InstanceRef/properties/kind","method_input:status#/methods/status/args/$defs/InstanceRef/properties/kind","method_result:launch#/methods/launch/returns/$defs/InstanceRef/properties/kind","method_result:list#/methods/list/returns/$defs/InstanceRef/properties/kind","method_result:pause#/methods/pause/returns/$defs/InstanceRef/properties/kind","method_result:play#/methods/play/returns/$defs/InstanceRef/properties/kind","method_result:raise#/methods/raise/returns/$defs/InstanceRef/properties/kind","method_result:status#/methods/status/returns/$defs/InstanceRef/properties/kind"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_input:pause#/methods/pause/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:pause#/methods/pause/args/properties/instance"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:play#/methods/play/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:play#/methods/play/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:play#/methods/play/args/properties/instance"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:raise#/methods/raise/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:raise#/methods/raise/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:raise#/methods/raise/args/properties/instance"]},
{"run":0,"secret":["no",40,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:status#/methods/status/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:status#/methods/status/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:status#/methods/status/args/properties/instance"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:launch#/methods/launch/returns"]},
{"run":0,"category":0,"type":[0,940],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:launch#/methods/launch/returns/$defs/LaunchedDisposition"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:launch#/methods/launch/returns/additionalProperties"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:launch#/methods/launch/returns/properties/disposition"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:launch#/methods/launch/returns/properties/instance"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns"]},
{"run":0,"category":0,"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Action"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/actions/items"]},
{"run":0,"category":2,"type":[2,930],"secret":["no",0,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/label"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Choice/properties/target"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Target"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/0"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns/$defs/Target/anyOf/1"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:list#/methods/list/returns/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns/properties/choices"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list#/methods/list/returns/properties/choices/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/Playback","method_result:play#/methods/play/returns/$defs/Playback","method_result:status#/methods/status/returns/$defs/Playback"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlaybackDisposition","method_result:play#/methods/play/returns/$defs/PlaybackDisposition"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState","method_result:play#/methods/play/returns/$defs/PlayerState"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/additionalProperties","method_result:play#/methods/play/returns/$defs/PlayerState/additionalProperties"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_control","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_control"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_pause","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_pause"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_play","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_play"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/can_raise","method_result:play#/methods/play/returns/$defs/PlayerState/properties/can_raise"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/instance","method_result:play#/methods/play/returns/$defs/PlayerState/properties/instance"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/$defs/PlayerState/properties/playback","method_result:play#/methods/play/returns/$defs/PlayerState/properties/playback"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,950],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/properties/disposition"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:pause#/methods/pause/returns/properties/observed"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:play#/methods/play/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:play#/methods/play/returns/additionalProperties"]},
{"run":0,"category":0,"type":[0,990],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:play#/methods/play/returns/properties/disposition"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:play#/methods/play/returns/properties/observed"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:raise#/methods/raise/returns"]},
{"run":0,"category":0,"type":[0,970],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:raise#/methods/raise/returns/$defs/AcceptedDisposition"]},
{"run":0,"category":0,"type":[0,740],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:raise#/methods/raise/returns/$defs/Activation"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:raise#/methods/raise/returns/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:raise#/methods/raise/returns/properties/activation"]},
{"run":0,"category":0,"type":[0,870],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:raise#/methods/raise/returns/properties/disposition"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:raise#/methods/raise/returns/properties/instance"]},
{"run":0,"secret":["no",20,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:status#/methods/status/returns"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_result:status#/methods/status/returns/additionalProperties"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/can_control"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/can_pause"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/can_play"]},
{"run":0,"category":0,"secret":["no",0,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/can_raise"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/instance"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:status#/methods/status/returns/properties/playback"]}
]}"####,
    }
}
// End source-owned Jev field context.

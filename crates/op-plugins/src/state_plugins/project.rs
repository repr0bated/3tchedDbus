//! Container-backed projects. Membership names authenticated sessions until
//! user profiles exist; a project is never an identity credential or a grant.
use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue;
use std::collections::{BTreeMap, BTreeSet};

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ChatMode {
    #[default]
    Personal,
    Project,
    /// Host identities: system control plane. A subsidiary: administrator of
    /// this container only (personal memory plus container-scoped admin),
    /// never host-wide root. Conversation recording uses `ctl_plane_chatbot`.
    ControlPlane,
    Accountability,
    /// The selected NotebookLM notebook is the partition.
    NotebookLm,
    /// Generates a canvas without a memory namespace. The chat thread is
    /// retained unless this UI Render turn explicitly opts out.
    UiRender,
}

impl ChatMode {
    /// Thread continuity is independent of namespace and vector access.
    pub fn keeps_thread(self, requested: Option<bool>) -> bool {
        self != ChatMode::UiRender || requested != Some(false)
    }

    /// Modes with a memory namespace.
    pub fn has_memory(self) -> bool {
        !matches!(self, ChatMode::UiRender)
    }
}

/// A user-defined personal sub-namespace name: short, lowercase, no separators.
pub fn validate_personal_namespace(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'),
        "personal namespace must be 1..=64 chars of [a-z0-9_-]"
    );
    Ok(())
}

/// The memory namespace for a session in a mode. The session id is the
/// principal's account-lifetime identity; projects, notebooks and personal
/// sub-spaces are partitions under it, never a second scope.
pub fn memory_namespace_for(
    mode: ChatMode,
    session: &str,
    partition: Option<&str>,
    personal_namespace: Option<&str>,
) -> Result<String> {
    Ok(match mode {
        ChatMode::Personal => match personal_namespace {
            Some(name) => {
                validate_personal_namespace(name)?;
                format!("session/{session}/personal/{name}")
            }
            None => format!("session/{session}/personal"),
        },
        ChatMode::Project => format!(
            "project/{}",
            partition.ok_or_else(|| anyhow!("project mode requires project_id"))?
        ),
        ChatMode::NotebookLm => format!(
            "session/{session}/notebooklm/{}",
            partition.ok_or_else(|| anyhow!("notebooklm mode requires a selected notebook"))?
        ),
        ChatMode::ControlPlane => format!("session/{session}/control_plane"),
        ChatMode::Accountability => format!("session/{session}/accountability"),
        ChatMode::UiRender => String::new(),
    })
}

/// Everything under the principal a caller may name in a memory call.
pub fn namespace_prefix_for_session(session: &str) -> String {
    format!("session/{session}/")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProjectRole {
    Reader,
    Contributor,
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProjectStatus {
    Provisioning,
    Ready,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectMember {
    pub session_id: String,
    pub role: ProjectRole,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProjectInvitation {
    pub invitation_id: String,
    pub invited_session_id: String,
    pub invited_by_session_id: String,
    pub role: ProjectRole,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Project {
    pub project_id: String,
    pub title: String,
    pub owner_session_id: String,
    pub container_id: String,
    pub status: ProjectStatus,
    /// D-Bus method dispatch owns the store mounted at /project in the container.
    pub persistence_path: String,
    pub members: Vec<ProjectMember>,
    pub invitations: Vec<ProjectInvitation>,
    /// Ceiling only: effective authority also intersects the caller's exact grants.
    pub capability_ceiling: BTreeSet<String>,
    pub allowed_agents: BTreeSet<String>,
    pub selected_agent: Option<String>,
    pub created_at: i64,
}

impl Project {
    pub fn role_for(&self, session: &str) -> Option<ProjectRole> {
        if session == self.owner_session_id {
            return Some(ProjectRole::Admin);
        }
        self.members
            .iter()
            .find(|m| m.session_id == session)
            .map(|m| m.role)
    }

    pub fn authorize(&self, session: &str, write: bool, admin: bool) -> Result<()> {
        match self.role_for(session) {
            Some(ProjectRole::Admin) => Ok(()),
            Some(ProjectRole::Contributor) if !admin => Ok(()),
            Some(ProjectRole::Reader) if !write && !admin => Ok(()),
            _ => bail!("project access denied"),
        }
    }

    pub fn effective_capabilities(
        &self,
        session: &str,
        grants: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>> {
        self.authorize(session, false, false)?;
        let reader = self.role_for(session) == Some(ProjectRole::Reader);
        Ok(self
            .capability_ceiling
            .intersection(grants)
            .filter(|cap| {
                !reader
                    || matches!(
                        cap.as_str(),
                        "project.read" | "chat.context" | "memory.read"
                    )
            })
            .cloned()
            .collect())
    }

    pub fn accept_invitation(
        &mut self,
        session: &str,
        invitation_id: &str,
        now: i64,
    ) -> Result<()> {
        let index = self
            .invitations
            .iter()
            .position(|i| {
                i.invitation_id == invitation_id
                    && i.invited_session_id == session
                    && i.expires_at > now
            })
            .ok_or_else(|| anyhow::anyhow!("invitation is unavailable or expired"))?;
        let invite = self.invitations.remove(index);
        self.members.retain(|m| m.session_id != session);
        self.members.push(ProjectMember {
            session_id: session.into(),
            role: invite.role,
        });
        Ok(())
    }
}

/// Public state contains no tenant names, membership, invitations or documents.
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProjectState {
    pub available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateProjectInput {
    pub title: String,
    #[serde(default)]
    pub capability_ceiling: BTreeSet<String>,
    #[serde(default)]
    pub allowed_agents: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EmptyInput {}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectInput {
    pub project_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProjectOutput {
    pub project: Project,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProjectListOutput {
    pub projects: Vec<Project>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InviteInput {
    pub project_id: String,
    pub invited_session_id: String,
    pub role: ProjectRole,
    pub ttl_seconds: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AcceptInviteInput {
    pub project_id: String,
    pub invitation_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevokeMemberInput {
    pub project_id: String,
    pub session_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectAgentInput {
    pub project_id: String,
    pub agent_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProjectCollection {
    Memory,
    Context,
    Artifacts,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProjectDocument {
    pub document_id: String,
    pub collection: ProjectCollection,
    pub content: String,
    pub media_type: String,
    pub author_session_id: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PutDocumentInput {
    pub project_id: String,
    pub document_id: String,
    pub collection: ProjectCollection,
    pub content: String,
    pub media_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListDocumentsInput {
    pub project_id: String,
    pub collection: ProjectCollection,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DocumentOutput {
    pub document: ProjectDocument,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DocumentsOutput {
    pub documents: Vec<ProjectDocument>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResolveContextInput {
    pub mode: ChatMode,
    #[serde(default)]
    pub project_id: Option<String>,
    /// Personal mode only: a user-defined sub-namespace under the principal.
    #[serde(default)]
    pub personal_namespace: Option<String>,
}

/// The selection the UI makes for this session (OD-65). Persisted per
/// session; every memory call and every turn's recall binds to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ChatContextSelection {
    #[serde(default)]
    pub mode: ChatMode,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub personal_namespace: Option<String>,
    /// Snapshot bound when the mode was selected (pick time). Later turns
    /// reuse this rather than re-deriving host-wide authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound: Option<ResolvedChatContext>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SelectContextInput {
    pub mode: ChatMode,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub personal_namespace: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetContextInput {}

/// Whose authority a resolved mode is bound to.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ChatAuthorityScope {
    /// The ordinary identity / host principal.
    #[default]
    Identity,
    /// Root for this container only; never host-wide admin.
    Container,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ResolvedChatContext {
    pub mode: ChatMode,
    #[serde(default)]
    pub principal_id: String,
    pub session_id: String,
    pub project_id: Option<String>,
    pub memory_namespace: String,
    /// When ControlPlane is combined with personal memory (subsidiary
    /// container admin), this is the personal partition that may also be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal_memory_namespace: Option<String>,
    pub read_only: bool,
    pub effective_capabilities: BTreeSet<String>,
    pub allowed_agents: BTreeSet<String>,
    pub selected_agent: Option<String>,
    #[serde(default)]
    pub authority_scope: ChatAuthorityScope,
    /// `ctl_plane_chatbot` when this mode records reasoning episodes there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recording_plugin: Option<String>,
}

/// `get_context` output: the resolved context plus the modes this session may
/// select, from the same policy as admission, so the Models surface (picker)
/// offers exactly what the backend admits. A separate type: ResolvedChatContext
/// is also part of pinned schemas (chat_response, stored selections), which
/// must not change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct GetContextOutput {
    #[serde(flatten)]
    pub context: ResolvedChatContext,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_modes: Vec<ChatMode>,
    /// Labels from the same identity policy that admits each mode.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mode_labels: BTreeMap<ChatMode, String>,
}

pub struct ProjectPlugin;

pub fn known_agent_ids() -> BTreeSet<String> {
    op_agents::builtin_agent_descriptors()
        .into_iter()
        .map(|agent| agent.agent_type)
        .collect()
}

#[async_trait]
impl StatePlugin for ProjectPlugin {
    fn name(&self) -> &str {
        "project"
    }
    fn version(&self) -> &str {
        "1.1.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(project_schema().subsidiary(|capability| {
            matches!(
                capability,
                "chat.context"
                    | "project.admin"
                    | "project.create"
                    | "project.read"
                    | "project.write"
            )
        }))
    }
    async fn calculate_diff(&self, _: &OwnedValue, _: &OwnedValue) -> Result<StateDiff> {
        bail!("projects require authenticated schema methods, not unscoped state replacement")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        bail!("use authenticated project methods")
    }
    async fn verify_state(&self, _: &OwnedValue) -> Result<bool> {
        bail!("project state is caller-scoped; use get")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("project checkpoints are not supported")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        bail!("project rollback is not supported")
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

pub fn project_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(ProjectState)).expect("project schema");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "project",
        "1.1.0",
        "Container-backed projects with session ACLs, invitations, persistent memory/context/artifacts and agent selection",
        &root,
    );
    schema.category = "workspace".into();
    schema.display_name = Some("Projects".into());
    macro_rules! method {
        ($name:literal, $input:ty, $output:ty, $effect:ident, $cap:literal) => {
            schema.methods.insert(
                $name.into(),
                method_decl_from_schemars_with_output::<$input, $output>(
                    $name,
                    SideEffect::$effect,
                    matches!(SideEffect::$effect, SideEffect::Read),
                    $cap,
                    &format!(
                        "{}.service.project.{}@v1",
                        if matches!(SideEffect::$effect, SideEffect::Read) {
                            "obs"
                        } else {
                            "mut"
                        },
                        $name.replace('_', "-")
                    ),
                ),
            );
        };
    }
    method!(
        "create",
        CreateProjectInput,
        ProjectOutput,
        Mutation,
        "project.create"
    );
    method!("list", EmptyInput, ProjectListOutput, Read, "project.read");
    method!("get", ProjectInput, ProjectOutput, Read, "project.read");
    method!(
        "invite",
        InviteInput,
        ProjectOutput,
        Mutation,
        "project.admin"
    );
    method!(
        "accept_invite",
        AcceptInviteInput,
        ProjectOutput,
        Mutation,
        "project.read"
    );
    method!(
        "revoke_member",
        RevokeMemberInput,
        ProjectOutput,
        Mutation,
        "project.admin"
    );
    method!(
        "select_agent",
        SelectAgentInput,
        ProjectOutput,
        Mutation,
        "project.admin"
    );
    method!(
        "put_document",
        PutDocumentInput,
        DocumentOutput,
        Mutation,
        "project.write"
    );
    method!(
        "list_documents",
        ListDocumentsInput,
        DocumentsOutput,
        Read,
        "project.read"
    );
    method!(
        "resolve_context",
        ResolveContextInput,
        ResolvedChatContext,
        Read,
        "chat.context"
    );
    method!(
        "select_context",
        SelectContextInput,
        ResolvedChatContext,
        Mutation,
        "chat.context"
    );
    method!(
        "get_context",
        GetContextInput,
        GetContextOutput,
        Read,
        "chat.context"
    );
    for id in [
        "project.create",
        "project.read",
        "project.write",
        "project.admin",
        "chat.context",
        "chat.control_plane",
    ] {
        schema.capabilities.insert(
            id.into(),
            CapabilityDecl {
                id: id.into(),
                description: format!("{id}; project membership is additionally required"),
            },
        );
    }
    schema
}

inventory::submit! {
    crate::default_registry::PluginReg::new("project", |_ctx| std::sync::Arc::new(ProjectPlugin))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn project() -> Project {
        Project {
            project_id: "p".into(),
            title: "test".into(),
            owner_session_id: "owner".into(),
            container_id: "p".into(),
            status: ProjectStatus::Ready,
            persistence_path: "/project".into(),
            members: vec![],
            invitations: vec![],
            capability_ceiling: BTreeSet::from(["memory.read".into(), "memory.write".into()]),
            allowed_agents: BTreeSet::new(),
            selected_agent: None,
            created_at: 1,
        }
    }
    #[test]
    fn acl_does_not_infer_membership_or_elevate_reader() {
        let mut p = project();
        assert!(p.authorize("stranger", false, false).is_err());
        p.members.push(ProjectMember {
            session_id: "reader".into(),
            role: ProjectRole::Reader,
        });
        assert!(p.authorize("reader", false, false).is_ok());
        assert!(p.authorize("reader", true, false).is_err());
        assert!(p.authorize("reader", false, true).is_err());
        assert!(p.authorize("owner", true, true).is_ok());
    }
    #[test]
    fn invitations_are_target_bound_expiring_and_single_use() {
        let mut p = project();
        p.invitations.push(ProjectInvitation {
            invitation_id: "i".into(),
            invited_session_id: "member".into(),
            invited_by_session_id: "owner".into(),
            role: ProjectRole::Contributor,
            expires_at: 20,
        });
        assert!(p.accept_invitation("other", "i", 1).is_err());
        assert!(p.accept_invitation("member", "i", 20).is_err());
        p.accept_invitation("member", "i", 19).unwrap();
        assert!(p.accept_invitation("member", "i", 19).is_err());
        assert_eq!(p.role_for("member"), Some(ProjectRole::Contributor));
    }
    #[test]
    fn project_ceiling_never_grants_authority() {
        let p = project();
        let grants = BTreeSet::from(["memory.read".into(), "shell.exec".into()]);
        assert_eq!(
            p.effective_capabilities("owner", &grants).unwrap(),
            BTreeSet::from(["memory.read".into()])
        );
        assert!(p.effective_capabilities("outsider", &grants).is_err());
    }
    #[test]
    fn schema_has_no_public_tenant_catalog_or_generic_success_results() {
        let schema = project_schema();
        assert!(!schema.fields.contains_key("projects"));
        for name in [
            "create",
            "invite",
            "accept_invite",
            "put_document",
            "resolve_context",
        ] {
            assert!(schema.methods.contains_key(name));
        }
        assert!(
            serde_json::from_value::<CreateProjectInput>(
                serde_json::json!({"title":"x", "owner_session_id":"victim"})
            )
            .is_err()
        );
    }

    #[test]
    fn schema_classifies_reads_and_writes_with_stable_subids() {
        let schema = project_schema();
        let expected = [
            (
                "create",
                SideEffect::Mutation,
                false,
                "mut.service.project.create@v1",
            ),
            (
                "list",
                SideEffect::Read,
                true,
                "obs.service.project.list@v1",
            ),
            ("get", SideEffect::Read, true, "obs.service.project.get@v1"),
            (
                "invite",
                SideEffect::Mutation,
                false,
                "mut.service.project.invite@v1",
            ),
            (
                "accept_invite",
                SideEffect::Mutation,
                false,
                "mut.service.project.accept-invite@v1",
            ),
            (
                "revoke_member",
                SideEffect::Mutation,
                false,
                "mut.service.project.revoke-member@v1",
            ),
            (
                "select_agent",
                SideEffect::Mutation,
                false,
                "mut.service.project.select-agent@v1",
            ),
            (
                "put_document",
                SideEffect::Mutation,
                false,
                "mut.service.project.put-document@v1",
            ),
            (
                "list_documents",
                SideEffect::Read,
                true,
                "obs.service.project.list-documents@v1",
            ),
            (
                "resolve_context",
                SideEffect::Read,
                true,
                "obs.service.project.resolve-context@v1",
            ),
            (
                "select_context",
                SideEffect::Mutation,
                false,
                "mut.service.project.select-context@v1",
            ),
            (
                "get_context",
                SideEffect::Read,
                true,
                "obs.service.project.get-context@v1",
            ),
        ];
        assert_eq!(schema.methods.len(), expected.len());
        for (name, effect, idempotent, subid) in expected {
            let method = schema.methods.get(name).expect(name);
            assert_eq!(method.side_effect, effect, "{name} side effect");
            assert_eq!(method.idempotent, idempotent, "{name} idempotence");
            assert_eq!(method.subid, subid, "{name} subid");
        }
    }
}

// Source-owned Jev field context. Candidate classifications require review.
inventory::submit! {
    op_blob::field_context::PluginFieldContexts {
        plugin_id: "project",
        contract_sha256: "3732e2b93b40bf2921584c34c1ae61b5aba5280f9353fcd5937a49ff28aa65c2",
        annotations_json: r####"{"version":2,"runs":[{"model":"jev-1.16.0","questions_sha256":"ccbfe5b0f3852cf895b03e49d8f616019e7b471535a6ecde2ba77def254c27a3","date":"2026-12-28"}],"categories":["identifiers_references","workflow_distributed_systems_orchestration","text_markup_structured_content","enumerations_sets_choice","temporal_date_time","networking_infrastructure_systems","observability_audit_governance","devops_cloud_sre"],"types":["record_ref","agent_ref","capability_ref","display_text","enum","session_ref","duration","mime_type","container_ref","timestamp","file_path","actor_ref","plugin_ref"],"restricted_reasons":["personal"],"labels":[
{"run":0,"secret":["unresolved",150,"contents"],"personal":["unresolved",320,"contents"],"restricted":"unresolved","targets":["method_input:accept_invite#/methods/accept_invite/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",80,"schema"],"restricted":"no","targets":["method_input:accept_invite#/methods/accept_invite/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",110,"panel"],"personal":["no",30,"panel"],"restricted":"no","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/invitation_id"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/project_id"]},
{"run":0,"secret":["no",80,"contents"],"personal":["no",70,"contents"],"restricted":"no","targets":["method_input:create#/methods/create/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:create#/methods/create/args/additionalProperties"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_input:create#/methods/create/args/properties/allowed_agents"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",20,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_input:create#/methods/create/args/properties/allowed_agents/items"]},
{"run":0,"category":1,"type":[2,950],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:create#/methods/create/args/properties/capability_ceiling"]},
{"run":0,"category":1,"type":[2,940],"secret":["no",30,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:create#/methods/create/args/properties/capability_ceiling/items"]},
{"run":0,"category":2,"type":[3,970],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:create#/methods/create/args/properties/title"]},
{"run":0,"secret":["no",50,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:get#/methods/get/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:get#/methods/get/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,890],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:get#/methods/get/args/properties/project_id"]},
{"run":0,"secret":["no",110,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_input:get_context#/methods/get_context/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:get_context#/methods/get_context/args/additionalProperties"]},
{"run":0,"secret":["no",130,"contents"],"personal":["yes",630,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:invite#/methods/invite/args"]},
{"run":0,"category":3,"type":[4,930],"secret":["no",10,"model"],"personal":["no",120,"model"],"restricted":"no","targets":["method_input:invite#/methods/invite/args/$defs/ProjectRole","method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectRole","method_result:create#/methods/create/returns/$defs/ProjectRole","method_result:get#/methods/get/returns/$defs/ProjectRole","method_result:invite#/methods/invite/returns/$defs/ProjectRole","method_result:list#/methods/list/returns/$defs/ProjectRole","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectRole","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectRole"]},
{"run":0,"secret":["no",40,"schema"],"personal":["no",120,"schema"],"restricted":"no","targets":["method_input:invite#/methods/invite/args/additionalProperties"]},
{"run":0,"category":0,"type":[5,980],"secret":["no",280,"panel"],"personal":["yes",160,"owner"],"restricted":"yes","reasons":[0],"targets":["method_input:invite#/methods/invite/args/properties/invited_session_id"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:invite#/methods/invite/args/properties/project_id"]},
{"run":0,"category":3,"secret":["no",10,"contents"],"personal":["no",90,"contents"],"restricted":"no","targets":["method_input:invite#/methods/invite/args/properties/role"]},
{"run":0,"category":4,"type":[6,970],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:invite#/methods/invite/args/properties/ttl_seconds"]},
{"run":0,"secret":["no",70,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_input:list#/methods/list/args"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
{"run":0,"secret":["no",30,"contents"],"personal":["no",50,"contents"],"restricted":"no","targets":["method_input:list_documents#/methods/list_documents/args"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_documents#/methods/list_documents/args/$defs/ProjectCollection","method_input:put_document#/methods/put_document/args/$defs/ProjectCollection","method_result:list_documents#/methods/list_documents/returns/$defs/ProjectCollection","method_result:put_document#/methods/put_document/returns/$defs/ProjectCollection"]},
{"run":0,"secret":["no",10,"schema"],"personal":["no",20,"schema"],"restricted":"no","targets":["method_input:list_documents#/methods/list_documents/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:list_documents#/methods/list_documents/args/properties/collection"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:list_documents#/methods/list_documents/args/properties/project_id"]},
{"run":0,"secret":["unresolved",50,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_input:put_document#/methods/put_document/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",30,"schema"],"restricted":"no","targets":["method_input:put_document#/methods/put_document/args/additionalProperties"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:put_document#/methods/put_document/args/properties/collection"]},
{"run":0,"category":2,"secret":["no",130,"panel"],"personal":["no",70,"panel"],"restricted":"unresolved","targets":["method_input:put_document#/methods/put_document/args/properties/content"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:put_document#/methods/put_document/args/properties/document_id"]},
{"run":0,"category":5,"type":[7,930],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:put_document#/methods/put_document/args/properties/media_type"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_input:put_document#/methods/put_document/args/properties/project_id"]},
{"run":0,"secret":["no",100,"contents"],"personal":["no",120,"contents"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args"]},
{"run":0,"category":3,"type":[4,970],"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode","method_input:select_context#/methods/select_context/args/$defs/ChatMode","method_result:get_context#/methods/get_context/returns/$defs/ChatMode","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode","method_result:select_context#/methods/select_context/returns/$defs/ChatMode"]},
{"run":0,"category":3,"type":[4,950],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/0","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/0","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/0"]},
{"run":0,"category":3,"secret":["no",20,"model"],"personal":["no",150,"model"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/1","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/1","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/1"]},
{"run":0,"category":0,"type":[0,800],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/2","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/2","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/2","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/2","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/2"]},
{"run":0,"category":3,"type":[4,920],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/3","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/3","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/3","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/3","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/3"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/additionalProperties"]},
{"run":0,"category":3,"type":[4,980],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/mode"]},
{"run":0,"category":0,"secret":["no",10,"panel"],"personal":["no",640,"panel"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/personal_namespace"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/project_id"]},
{"run":0,"secret":["no",70,"contents"],"personal":["yes",820,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:revoke_member#/methods/revoke_member/args"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",170,"schema"],"restricted":"no","targets":["method_input:revoke_member#/methods/revoke_member/args/additionalProperties"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:revoke_member#/methods/revoke_member/args/properties/project_id"]},
{"run":0,"category":0,"type":[5,980],"secret":["no",240,"panel"],"personal":["yes",160,"owner"],"restricted":"yes","reasons":[0],"targets":["method_input:revoke_member#/methods/revoke_member/args/properties/session_id"]},
{"run":0,"secret":["no",60,"contents"],"personal":["no",130,"contents"],"restricted":"no","targets":["method_input:select_agent#/methods/select_agent/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",50,"schema"],"restricted":"no","targets":["method_input:select_agent#/methods/select_agent/args/additionalProperties"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",20,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_input:select_agent#/methods/select_agent/args/properties/agent_id"]},
{"run":0,"category":0,"type":[0,920],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:select_agent#/methods/select_agent/args/properties/project_id"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_input:select_context#/methods/select_context/args"]},
{"run":0,"secret":["no",20,"schema"],"personal":["no",40,"schema"],"restricted":"no","targets":["method_input:select_context#/methods/select_context/args/additionalProperties"]},
{"run":0,"category":3,"type":[4,990],"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_input:select_context#/methods/select_context/args/properties/mode"]},
{"run":0,"category":0,"secret":["no",10,"panel"],"personal":["yes",790,"tiebreak"],"restricted":"yes","reasons":[0],"targets":["method_input:select_context#/methods/select_context/args/properties/personal_namespace"]},
{"run":0,"category":0,"type":[0,930],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_input:select_context#/methods/select_context/args/properties/project_id"]},
{"run":0,"secret":["no",80,"contents"],"personal":["yes",300,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project","method_result:create#/methods/create/returns/$defs/Project","method_result:get#/methods/get/returns/$defs/Project","method_result:invite#/methods/invite/returns/$defs/Project","method_result:list#/methods/list/returns/$defs/Project","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project","method_result:select_agent#/methods/select_agent/returns/$defs/Project"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",20,"contents"],"personal":["no",200,"contents"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents"]},
{"run":0,"category":0,"type":[1,990],"secret":["no",10,"panel"],"personal":["no",440,"panel"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents/items","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents/items","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents/items","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents/items"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling"]},
{"run":0,"category":1,"type":[2,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling/items","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling/items"]},
{"run":0,"category":0,"type":[8,980],"secret":["no",20,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/container_id","method_result:create#/methods/create/returns/$defs/Project/properties/container_id","method_result:get#/methods/get/returns/$defs/Project/properties/container_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/container_id","method_result:list#/methods/list/returns/$defs/Project/properties/container_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/container_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/container_id"]},
{"run":0,"category":4,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/created_at","method_result:create#/methods/create/returns/$defs/Project/properties/created_at","method_result:get#/methods/get/returns/$defs/Project/properties/created_at","method_result:invite#/methods/invite/returns/$defs/Project/properties/created_at","method_result:list#/methods/list/returns/$defs/Project/properties/created_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/created_at","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/created_at"]},
{"run":0,"secret":["no",90,"contents"],"personal":["yes",480,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations","method_result:create#/methods/create/returns/$defs/Project/properties/invitations","method_result:get#/methods/get/returns/$defs/Project/properties/invitations","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations","method_result:list#/methods/list/returns/$defs/Project/properties/invitations","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations"]},
{"run":0,"secret":["no",80,"contents"],"personal":["yes",540,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations/items","method_result:create#/methods/create/returns/$defs/Project/properties/invitations/items","method_result:get#/methods/get/returns/$defs/Project/properties/invitations/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations/items","method_result:list#/methods/list/returns/$defs/Project/properties/invitations/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations/items"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",800,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members","method_result:create#/methods/create/returns/$defs/Project/properties/members","method_result:get#/methods/get/returns/$defs/Project/properties/members","method_result:invite#/methods/invite/returns/$defs/Project/properties/members","method_result:list#/methods/list/returns/$defs/Project/properties/members","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",980,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members/items","method_result:create#/methods/create/returns/$defs/Project/properties/members/items","method_result:get#/methods/get/returns/$defs/Project/properties/members/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/members/items","method_result:list#/methods/list/returns/$defs/Project/properties/members/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members/items"]},
{"run":0,"category":0,"type":[5,980],"secret":["no",130,"panel"],"personal":["yes",630,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/owner_session_id","method_result:create#/methods/create/returns/$defs/Project/properties/owner_session_id","method_result:get#/methods/get/returns/$defs/Project/properties/owner_session_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/owner_session_id","method_result:list#/methods/list/returns/$defs/Project/properties/owner_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/owner_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/owner_session_id"]},
{"run":0,"category":5,"type":[10,1000],"secret":["no",20,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/persistence_path","method_result:create#/methods/create/returns/$defs/Project/properties/persistence_path","method_result:get#/methods/get/returns/$defs/Project/properties/persistence_path","method_result:invite#/methods/invite/returns/$defs/Project/properties/persistence_path","method_result:list#/methods/list/returns/$defs/Project/properties/persistence_path","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/persistence_path","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/persistence_path"]},
{"run":0,"category":0,"type":[0,860],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/project_id","method_result:create#/methods/create/returns/$defs/Project/properties/project_id","method_result:get#/methods/get/returns/$defs/Project/properties/project_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/project_id","method_result:list#/methods/list/returns/$defs/Project/properties/project_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/project_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/project_id"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",20,"model"],"personal":["no",230,"model"],"restricted":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/selected_agent","method_result:create#/methods/create/returns/$defs/Project/properties/selected_agent","method_result:get#/methods/get/returns/$defs/Project/properties/selected_agent","method_result:invite#/methods/invite/returns/$defs/Project/properties/selected_agent","method_result:list#/methods/list/returns/$defs/Project/properties/selected_agent","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/selected_agent","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/selected_agent"]},
{"run":0,"category":3,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/status","method_result:create#/methods/create/returns/$defs/Project/properties/status","method_result:get#/methods/get/returns/$defs/Project/properties/status","method_result:invite#/methods/invite/returns/$defs/Project/properties/status","method_result:list#/methods/list/returns/$defs/Project/properties/status","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/status","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/status"]},
{"run":0,"category":2,"type":[3,960],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/title","method_result:create#/methods/create/returns/$defs/Project/properties/title","method_result:get#/methods/get/returns/$defs/Project/properties/title","method_result:invite#/methods/invite/returns/$defs/Project/properties/title","method_result:list#/methods/list/returns/$defs/Project/properties/title","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/title","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/title"]},
{"run":0,"secret":["no",110,"contents"],"personal":["yes",190,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation","method_result:create#/methods/create/returns/$defs/ProjectInvitation","method_result:get#/methods/get/returns/$defs/ProjectInvitation","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation","method_result:list#/methods/list/returns/$defs/ProjectInvitation","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation"]},
{"run":0,"category":4,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/expires_at","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/expires_at","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/expires_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/expires_at","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/expires_at"]},
{"run":0,"category":0,"type":[0,720],"secret":["no",50,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invitation_id"]},
{"run":0,"category":0,"type":[5,990],"secret":["no",10,"panel"],"personal":["yes",780,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_by_session_id"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",20,"panel"],"personal":["yes",800,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_session_id"]},
{"run":0,"category":0,"secret":["no",10,"contents"],"personal":["no",60,"contents"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/role","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/role","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/role","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/role"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",950,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember","method_result:create#/methods/create/returns/$defs/ProjectMember","method_result:get#/methods/get/returns/$defs/ProjectMember","method_result:invite#/methods/invite/returns/$defs/ProjectMember","method_result:list#/methods/list/returns/$defs/ProjectMember","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember"]},
{"run":0,"secret":["no",30,"schema"],"personal":["no",220,"schema"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/additionalProperties","method_result:create#/methods/create/returns/$defs/ProjectMember/additionalProperties","method_result:get#/methods/get/returns/$defs/ProjectMember/additionalProperties","method_result:invite#/methods/invite/returns/$defs/ProjectMember/additionalProperties","method_result:list#/methods/list/returns/$defs/ProjectMember/additionalProperties","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/additionalProperties","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/additionalProperties"]},
{"run":0,"category":3,"type":[4,800],"secret":["unresolved",10,"contents"],"personal":["unresolved",250,"contents"],"restricted":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/role","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/role","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/role","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/role"]},
{"run":0,"category":0,"type":[5,970],"secret":["no",510,"panel"],"personal":["yes",260,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/session_id","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/session_id","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/session_id","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/session_id","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/session_id"]},
{"run":0,"category":3,"type":[4,840],"secret":["no",0,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectStatus","method_result:create#/methods/create/returns/$defs/ProjectStatus","method_result:get#/methods/get/returns/$defs/ProjectStatus","method_result:invite#/methods/invite/returns/$defs/ProjectStatus","method_result:list#/methods/list/returns/$defs/ProjectStatus","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectStatus","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectStatus"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:accept_invite#/methods/accept_invite/returns/properties/project"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create#/methods/create/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:create#/methods/create/returns/properties/project"]},
{"run":0,"secret":["no",100,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get#/methods/get/returns"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get#/methods/get/returns/properties/project"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",100,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:get_context#/methods/get_context/returns"]},
{"run":0,"category":0,"secret":["unresolved",20,"contents"],"personal":["unresolved",620,"contents"],"restricted":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope"]},
{"run":0,"category":0,"secret":["no",10,"panel"],"personal":["no",620,"panel"],"restricted":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/0"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",100,"model"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/1"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents/items"]},
{"run":0,"category":3,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes"]},
{"run":0,"secret":["no",0,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes/items"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",120,"contents"],"restricted":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/authority_scope"]},
{"run":0,"category":1,"type":[2,950],"secret":["no",20,"contents"],"personal":["no",30,"contents"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities"]},
{"run":0,"category":1,"type":[2,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities/items"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/memory_namespace"]},
{"run":0,"category":3,"type":[4,980],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/mode"]},
{"run":0,"secret":["unresolved",10,"contents"],"personal":["unresolved",90,"contents"],"restricted":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/mode_labels"]},
{"run":0,"category":2,"type":[3,910],"secret":["no",10,"model"],"personal":["no",20,"model"],"restricted":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/mode_labels/additionalProperties"]},
{"run":0,"category":0,"secret":["no",20,"panel"],"personal":["no",830,"panel"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/personal_memory_namespace","method_result:resolve_context#/methods/resolve_context/returns/properties/personal_memory_namespace","method_result:select_context#/methods/select_context/returns/properties/personal_memory_namespace"]},
{"run":0,"category":6,"type":[11,760],"secret":["no",20,"panel"],"personal":["yes",870,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:get_context#/methods/get_context/returns/properties/principal_id"]},
{"run":0,"category":0,"type":[0,880],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/project_id"]},
{"run":0,"category":3,"secret":["no",10,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/read_only"]},
{"run":0,"category":0,"type":[12,1000],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/recording_plugin","method_result:resolve_context#/methods/resolve_context/returns/properties/recording_plugin","method_result:select_context#/methods/select_context/returns/properties/recording_plugin"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",20,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/selected_agent"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",200,"panel"],"personal":["yes",100,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:get_context#/methods/get_context/returns/properties/session_id"]},
{"run":0,"secret":["no",210,"contents"],"personal":["yes",510,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:invite#/methods/invite/returns"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:invite#/methods/invite/returns/properties/project"]},
{"run":0,"secret":["no",90,"contents"],"personal":["yes",80,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list#/methods/list/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list#/methods/list/returns/properties/projects"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list#/methods/list/returns/properties/projects/items"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",60,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_documents#/methods/list_documents/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",230,"panel"],"personal":["yes",640,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/author_session_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/author_session_id"]},
{"run":0,"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/collection","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/collection"]},
{"run":0,"category":2,"secret":["no",100,"panel"],"personal":["no",70,"panel"],"restricted":"no","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/content","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/content"]},
{"run":0,"category":0,"type":[0,840],"secret":["no",10,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/document_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/document_id"]},
{"run":0,"category":5,"type":[7,870],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/media_type","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/media_type"]},
{"run":0,"category":4,"type":[9,1000],"secret":["no",0,"model"],"personal":["no",0,"model"],"restricted":"no","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/updated_at","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/updated_at"]},
{"run":0,"secret":["no",30,"contents"],"personal":["yes",40,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",30,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents/items"]},
{"run":0,"secret":["no",60,"contents"],"personal":["yes",50,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:put_document#/methods/put_document/returns"]},
{"run":0,"secret":["no",50,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:put_document#/methods/put_document/returns/properties/document"]},
{"run":0,"secret":["no",140,"contents"],"personal":["yes",110,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_context#/methods/resolve_context/returns"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents/items"]},
{"run":0,"secret":["unresolved",30,"contents"],"personal":["unresolved",100,"contents"],"restricted":"unresolved","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/authority_scope"]},
{"run":0,"category":1,"type":[2,930],"secret":["no",20,"contents"],"personal":["no",110,"contents"],"restricted":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities"]},
{"run":0,"category":1,"type":[2,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities/items"]},
{"run":0,"category":0,"secret":["no",20,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/memory_namespace"]},
{"run":0,"category":3,"type":[4,970],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/mode"]},
{"run":0,"category":6,"type":[11,810],"secret":["no",10,"panel"],"personal":["yes",770,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/principal_id"]},
{"run":0,"category":0,"type":[0,910],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/project_id"]},
{"run":0,"category":7,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/read_only"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/selected_agent"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",320,"panel"],"personal":["yes",60,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/session_id"]},
{"run":0,"secret":["no",70,"contents"],"personal":["yes",570,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:revoke_member#/methods/revoke_member/returns"]},
{"run":0,"secret":["no",20,"contents"],"personal":["yes",10,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:revoke_member#/methods/revoke_member/returns/properties/project"]},
{"run":0,"secret":["no",120,"contents"],"personal":["yes",170,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:select_agent#/methods/select_agent/returns"]},
{"run":0,"secret":["no",40,"contents"],"personal":["yes",20,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:select_agent#/methods/select_agent/returns/properties/project"]},
{"run":0,"secret":["no",100,"contents"],"personal":["yes",70,"contents"],"restricted":"yes","reasons":[0],"targets":["method_result:select_context#/methods/select_context/returns"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"contents"],"personal":["no",40,"contents"],"restricted":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",80,"model"],"restricted":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents/items"]},
{"run":0,"secret":["unresolved",40,"contents"],"personal":["unresolved",80,"contents"],"restricted":"unresolved","targets":["method_result:select_context#/methods/select_context/returns/properties/authority_scope"]},
{"run":0,"category":1,"type":[2,950],"secret":["no",20,"contents"],"personal":["no",20,"contents"],"restricted":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities"]},
{"run":0,"category":1,"type":[2,950],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities/items"]},
{"run":0,"category":0,"secret":["no",10,"model"],"personal":["no",50,"model"],"restricted":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/memory_namespace"]},
{"run":0,"category":3,"type":[4,980],"secret":["no",10,"contents"],"personal":["no",10,"contents"],"restricted":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/mode"]},
{"run":0,"category":6,"type":[11,820],"secret":["no",20,"panel"],"personal":["yes",740,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:select_context#/methods/select_context/returns/properties/principal_id"]},
{"run":0,"category":0,"type":[0,900],"secret":["no",10,"model"],"personal":["no",10,"model"],"restricted":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/project_id"]},
{"run":0,"category":7,"secret":["no",10,"schema"],"personal":["no",0,"schema"],"restricted":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/read_only"]},
{"run":0,"category":0,"type":[1,1000],"secret":["no",10,"model"],"personal":["no",60,"model"],"restricted":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/selected_agent"]},
{"run":0,"category":0,"type":[5,1000],"secret":["no",210,"panel"],"personal":["yes",50,"owner"],"restricted":"yes","reasons":[0],"targets":["method_result:select_context#/methods/select_context/returns/properties/session_id"]},
{"run":0,"category":3,"secret":["no",0,"schema"],"personal":["no",10,"schema"],"restricted":"no","targets":["state#/fields/available"]}
]}"####,
    }
}
// End source-owned Jev field context.

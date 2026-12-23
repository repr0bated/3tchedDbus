//! Container-backed projects. Membership names authenticated sessions until
//! user profiles exist; a project is never an identity credential or a grant.
use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue;
use std::collections::BTreeSet;

use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema,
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
    // The pinned description refers to namespace memory, not thread continuity.
    /// Rendering surface only: no memory is read or written in this mode.
    /// This is the UI generator / "render a view" surface.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d29fbc1e9e200d34e28d4347bcbe0e250511d7386f2dd57abd55d81a2eecbc5c","unstructured":"yes"} */ pub session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_2148","chunk_sha256":"4dbbbab514bbb4028a2b262ef522d8896bbb4cd11d82f82a9744ed9fd4020ae8","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b698ec7829c8d4e7bcdf51688b07d62757e3980c4448102ad35ea4b9507eb5e9","unstructured":"unresolved"} */ pub role: ProjectRole,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProjectInvitation {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9a40afa137fab1a0e0e75ca61090978346f8fb2f57b889d074eba338b7d04580","unstructured":"yes"} */ pub invitation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"305849f7f30315471804d33646dbfaed7a3d9184a19e3912cd6bc4ac7f4c6df6","unstructured":"yes"} */ pub invited_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"739c850a597d838d1568e15f042dbf58ebe2388580d780db4faa259e25cb9cf8","unstructured":"yes"} */ pub invited_by_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e08ccf7f68922d95e68619730d1f7c5d53d2e6b47c66b59bb20f570bfb99a520","unstructured":"unresolved"} */ pub role: ProjectRole,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"57078ac5c683aee3e38aef129428822d633083fc8147f5e3a6be6b91ba109fe3","unstructured":"no"} */ pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Project {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"477a4e6a84d9c957bb411c70024c9956eb320f6263fa32375f76823ed175ea02","unstructured":"yes"} */ pub project_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"5da5ab73c1296a2d04f8435e89b72a1071db63f8834ff51c0f06c239e057b497","unstructured":"yes"} */ pub title: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99b80a425fea7a66f2cc88a609cafff8ddd8e53d09fef2619de2d401ce00a248","unstructured":"yes"} */ pub owner_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af8e3f14bc34446197391ad1e5a7a595cdad03d8feb8782fa3133b55693c030f","unstructured":"yes"} */ pub container_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d8c77639fb5b9b81febde7bd4b470a9e7096e5272bc3970e665712f61ff0df4","unstructured":"unresolved"} */ pub status: ProjectStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ac659b37968b0f5b981165032f6e11c00d71d69a8b008c8d5948f666835997d","unstructured":"yes"} */ /// D-Bus method dispatch owns the store mounted at /project in the container.
    pub persistence_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44325603edd61240c5811958febc83c149e103cd6b1de9dfb4b4de60b69f8624","unstructured":"yes"} */ pub members: Vec<ProjectMember>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ad54bdd08482643c92f78ce31fb2bd02731993105d17e526ee1c69fecf8884f","unstructured":"yes"} */ pub invitations: Vec<ProjectInvitation>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"c1cc897d3e0a10b0115aefe8e9c64565fc638d2408b3d2b2e6724eae82bb7150","unstructured":"yes"} */ /// Ceiling only: effective authority also intersects the caller's exact grants.
    pub capability_ceiling: BTreeSet<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"843e8aef219226e2e7eaefa330e84682070938ce321b64df461154b9b31be904","unstructured":"yes"} */ pub allowed_agents: BTreeSet<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"358e08f2165a64b6c6630d1a2e638fc461cabed968626e2aa1fdef81d682eb0b","unstructured":"yes"} */ pub selected_agent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7ebecb090c4db1f37392856c24d70da8f8a44555ec05341a74fa726f6b2e6a54","unstructured":"no"} */ pub created_at: i64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"702503c056e3d2258f3270c8a5f94ebc8496852c29784388036ee270996510a8","unstructured":"yes"} */ pub document_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7fa53a0a2d8e716915d445beefc20806e188c157a91f56a247d02e26ce695d1","unstructured":"yes"} */ pub collection: ProjectCollection,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a102030961fd77e52b7d7bd1d7c4d7d27a7d61b2926e112892188c4d630ff52e","unstructured":"yes"} */ pub content: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_36d24c008e4346f14cb901ba_structured-v3_0","chunk_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/API/trestle/core/models/file_content_type.md","version_id":"ver_36d24c008e4346f14cb901ba"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8ea6fd555e41d4e3df507369c2e0d8af66a0a4f2cb2846032941f45bce08d27f","unstructured":"unresolved"} */ pub media_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ee84a9c9780862f5cf4f530454808f94157ee3c8842abc2dfe86cf46b2d9c38","unstructured":"yes"} */ pub author_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"595859fb2164cb739fbfce6b9daf65e55819c5e7567a2751bfc4632ac006ebd6","unstructured":"no"} */ pub updated_at: i64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2d985c4d61bdb21cff8f177759af2e24da4b67e165557affe3411abaf650311","unstructured":"yes"} */ /// Personal mode only: a user-defined sub-namespace under the principal.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b7dbab8f23150c570749ca9d767a4dd190d518fab06a8f35fd0e507e0810037","unstructured":"yes"} */ /// When ControlPlane is combined with personal memory (subsidiary
    /// container admin), this is the personal partition that may also be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal_memory_namespace: Option<String>,
    pub read_only: bool,
    pub effective_capabilities: BTreeSet<String>,
    pub allowed_agents: BTreeSet<String>,
    pub selected_agent: Option<String>,
    #[serde(default)]
    pub authority_scope: ChatAuthorityScope,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"995cbf9782df7526cf0db841a6407edc1c68c7c39f01a6861fb463a8e54d2161","unstructured":"yes"} */ /// `ctl_plane_chatbot` when this mode records reasoning episodes there.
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
        contract_sha256: "b7ba3b8af9c305d5af1306ba88d6b346dba4a8fcb0316280d55a3e6c1d5baa2a",
        annotations_json: r####"{
"group#d29fbc1e9e200d34e28d4347bcbe0e250511d7386f2dd57abd55d81a2eecbc5c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d29fbc1e9e200d34e28d4347bcbe0e250511d7386f2dd57abd55d81a2eecbc5c","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/session_id","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/session_id","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/session_id","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/session_id","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/session_id"]},
"group#b698ec7829c8d4e7bcdf51688b07d62757e3980c4448102ad35ea4b9507eb5e9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_2148","chunk_sha256":"4dbbbab514bbb4028a2b262ef522d8896bbb4cd11d82f82a9744ed9fd4020ae8","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"b698ec7829c8d4e7bcdf51688b07d62757e3980c4448102ad35ea4b9507eb5e9","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/role","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/role","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/role","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/role"]},
"group#9a40afa137fab1a0e0e75ca61090978346f8fb2f57b889d074eba338b7d04580":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"9a40afa137fab1a0e0e75ca61090978346f8fb2f57b889d074eba338b7d04580","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invitation_id"]},
"group#305849f7f30315471804d33646dbfaed7a3d9184a19e3912cd6bc4ac7f4c6df6":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"305849f7f30315471804d33646dbfaed7a3d9184a19e3912cd6bc4ac7f4c6df6","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_session_id"]},
"group#739c850a597d838d1568e15f042dbf58ebe2388580d780db4faa259e25cb9cf8":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"739c850a597d838d1568e15f042dbf58ebe2388580d780db4faa259e25cb9cf8","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_by_session_id"]},
"group#e08ccf7f68922d95e68619730d1f7c5d53d2e6b47c66b59bb20f570bfb99a520":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e08ccf7f68922d95e68619730d1f7c5d53d2e6b47c66b59bb20f570bfb99a520","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/role","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/role","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/role","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/role"]},
"group#57078ac5c683aee3e38aef129428822d633083fc8147f5e3a6be6b91ba109fe3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"57078ac5c683aee3e38aef129428822d633083fc8147f5e3a6be6b91ba109fe3","unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/expires_at","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/expires_at","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/expires_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/expires_at","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/expires_at"]},
"group#477a4e6a84d9c957bb411c70024c9956eb320f6263fa32375f76823ed175ea02":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"477a4e6a84d9c957bb411c70024c9956eb320f6263fa32375f76823ed175ea02","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/project_id","method_result:create#/methods/create/returns/$defs/Project/properties/project_id","method_result:get#/methods/get/returns/$defs/Project/properties/project_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/project_id","method_result:list#/methods/list/returns/$defs/Project/properties/project_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/project_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/project_id"]},
"group#5da5ab73c1296a2d04f8435e89b72a1071db63f8834ff51c0f06c239e057b497":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"5da5ab73c1296a2d04f8435e89b72a1071db63f8834ff51c0f06c239e057b497","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/title","method_result:create#/methods/create/returns/$defs/Project/properties/title","method_result:get#/methods/get/returns/$defs/Project/properties/title","method_result:invite#/methods/invite/returns/$defs/Project/properties/title","method_result:list#/methods/list/returns/$defs/Project/properties/title","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/title","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/title"]},
"group#99b80a425fea7a66f2cc88a609cafff8ddd8e53d09fef2619de2d401ce00a248":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"99b80a425fea7a66f2cc88a609cafff8ddd8e53d09fef2619de2d401ce00a248","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/owner_session_id","method_result:create#/methods/create/returns/$defs/Project/properties/owner_session_id","method_result:get#/methods/get/returns/$defs/Project/properties/owner_session_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/owner_session_id","method_result:list#/methods/list/returns/$defs/Project/properties/owner_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/owner_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/owner_session_id"]},
"group#af8e3f14bc34446197391ad1e5a7a595cdad03d8feb8782fa3133b55693c030f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af8e3f14bc34446197391ad1e5a7a595cdad03d8feb8782fa3133b55693c030f","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/container_id","method_result:create#/methods/create/returns/$defs/Project/properties/container_id","method_result:get#/methods/get/returns/$defs/Project/properties/container_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/container_id","method_result:list#/methods/list/returns/$defs/Project/properties/container_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/container_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/container_id"]},
"group#7d8c77639fb5b9b81febde7bd4b470a9e7096e5272bc3970e665712f61ff0df4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d8c77639fb5b9b81febde7bd4b470a9e7096e5272bc3970e665712f61ff0df4","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/status","method_result:create#/methods/create/returns/$defs/Project/properties/status","method_result:get#/methods/get/returns/$defs/Project/properties/status","method_result:invite#/methods/invite/returns/$defs/Project/properties/status","method_result:list#/methods/list/returns/$defs/Project/properties/status","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/status","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/status"]},
"group#4ac659b37968b0f5b981165032f6e11c00d71d69a8b008c8d5948f666835997d":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4ac659b37968b0f5b981165032f6e11c00d71d69a8b008c8d5948f666835997d","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/persistence_path","method_result:create#/methods/create/returns/$defs/Project/properties/persistence_path","method_result:get#/methods/get/returns/$defs/Project/properties/persistence_path","method_result:invite#/methods/invite/returns/$defs/Project/properties/persistence_path","method_result:list#/methods/list/returns/$defs/Project/properties/persistence_path","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/persistence_path","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/persistence_path"]},
"group#44325603edd61240c5811958febc83c149e103cd6b1de9dfb4b4de60b69f8624":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"44325603edd61240c5811958febc83c149e103cd6b1de9dfb4b4de60b69f8624","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members","method_result:create#/methods/create/returns/$defs/Project/properties/members","method_result:get#/methods/get/returns/$defs/Project/properties/members","method_result:invite#/methods/invite/returns/$defs/Project/properties/members","method_result:list#/methods/list/returns/$defs/Project/properties/members","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members"]},
"group#2ad54bdd08482643c92f78ce31fb2bd02731993105d17e526ee1c69fecf8884f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ad54bdd08482643c92f78ce31fb2bd02731993105d17e526ee1c69fecf8884f","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations","method_result:create#/methods/create/returns/$defs/Project/properties/invitations","method_result:get#/methods/get/returns/$defs/Project/properties/invitations","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations","method_result:list#/methods/list/returns/$defs/Project/properties/invitations","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations"]},
"group#c1cc897d3e0a10b0115aefe8e9c64565fc638d2408b3d2b2e6724eae82bb7150":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"c1cc897d3e0a10b0115aefe8e9c64565fc638d2408b3d2b2e6724eae82bb7150","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling"]},
"group#843e8aef219226e2e7eaefa330e84682070938ce321b64df461154b9b31be904":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"843e8aef219226e2e7eaefa330e84682070938ce321b64df461154b9b31be904","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents"]},
"group#358e08f2165a64b6c6630d1a2e638fc461cabed968626e2aa1fdef81d682eb0b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"358e08f2165a64b6c6630d1a2e638fc461cabed968626e2aa1fdef81d682eb0b","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/selected_agent","method_result:create#/methods/create/returns/$defs/Project/properties/selected_agent","method_result:get#/methods/get/returns/$defs/Project/properties/selected_agent","method_result:invite#/methods/invite/returns/$defs/Project/properties/selected_agent","method_result:list#/methods/list/returns/$defs/Project/properties/selected_agent","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/selected_agent","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/selected_agent"]},
"group#7ebecb090c4db1f37392856c24d70da8f8a44555ec05341a74fa726f6b2e6a54":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"7ebecb090c4db1f37392856c24d70da8f8a44555ec05341a74fa726f6b2e6a54","unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/created_at","method_result:create#/methods/create/returns/$defs/Project/properties/created_at","method_result:get#/methods/get/returns/$defs/Project/properties/created_at","method_result:invite#/methods/invite/returns/$defs/Project/properties/created_at","method_result:list#/methods/list/returns/$defs/Project/properties/created_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/created_at","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/created_at"]},
"group#702503c056e3d2258f3270c8a5f94ebc8496852c29784388036ee270996510a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"702503c056e3d2258f3270c8a5f94ebc8496852c29784388036ee270996510a8","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/document_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/document_id"]},
"group#d7fa53a0a2d8e716915d445beefc20806e188c157a91f56a247d02e26ce695d1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d7fa53a0a2d8e716915d445beefc20806e188c157a91f56a247d02e26ce695d1","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/collection","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/collection"]},
"group#a102030961fd77e52b7d7bd1d7c4d7d27a7d61b2926e112892188c4d630ff52e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"a102030961fd77e52b7d7bd1d7c4d7d27a7d61b2926e112892188c4d630ff52e","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/content","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/content"]},
"group#8ea6fd555e41d4e3df507369c2e0d8af66a0a4f2cb2846032941f45bce08d27f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_36d24c008e4346f14cb901ba_structured-v3_0","chunk_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/API/trestle/core/models/file_content_type.md","version_id":"ver_36d24c008e4346f14cb901ba"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"8ea6fd555e41d4e3df507369c2e0d8af66a0a4f2cb2846032941f45bce08d27f","unstructured":"unresolved","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/media_type","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/media_type"]},
"group#3ee84a9c9780862f5cf4f530454808f94157ee3c8842abc2dfe86cf46b2d9c38":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3ee84a9c9780862f5cf4f530454808f94157ee3c8842abc2dfe86cf46b2d9c38","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/author_session_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/author_session_id"]},
"group#595859fb2164cb739fbfce6b9daf65e55819c5e7567a2751bfc4632ac006ebd6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"595859fb2164cb739fbfce6b9daf65e55819c5e7567a2751bfc4632ac006ebd6","unstructured":"no","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/updated_at","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/updated_at"]},
"group#c2d985c4d61bdb21cff8f177759af2e24da4b67e165557affe3411abaf650311":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c2d985c4d61bdb21cff8f177759af2e24da4b67e165557affe3411abaf650311","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/personal_namespace"]},
"group#7b7dbab8f23150c570749ca9d767a4dd190d518fab06a8f35fd0e507e0810037":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b7dbab8f23150c570749ca9d767a4dd190d518fab06a8f35fd0e507e0810037","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/personal_memory_namespace","method_result:resolve_context#/methods/resolve_context/returns/properties/personal_memory_namespace","method_result:select_context#/methods/select_context/returns/properties/personal_memory_namespace"]},
"group#995cbf9782df7526cf0db841a6407edc1c68c7c39f01a6861fb463a8e54d2161":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"995cbf9782df7526cf0db841a6407edc1c68c7c39f01a6861fb463a8e54d2161","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/recording_plugin","method_result:resolve_context#/methods/resolve_context/returns/properties/recording_plugin","method_result:select_context#/methods/select_context/returns/properties/recording_plugin"]},
"group#d835d00f1a889a071c9b92991896f0c5f06be95b7e86c5a017ef9fe74dcfc687":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d835d00f1a889a071c9b92991896f0c5f06be95b7e86c5a017ef9fe74dcfc687","unstructured":"no","targets":["state#/fields/available"]},
"group#039bee1f80c3635d51fc914d7616d477abcb42287dbfbc5efeb46019cc5fbdaa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"039bee1f80c3635d51fc914d7616d477abcb42287dbfbc5efeb46019cc5fbdaa","unstructured":"no","targets":["method_input:accept_invite#/methods/accept_invite/args"]},
"group#694175c9f91ad9f92b72e2f440e9b164765809a2945c2e8d40592b6dca6a8bde":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"694175c9f91ad9f92b72e2f440e9b164765809a2945c2e8d40592b6dca6a8bde","unstructured":"no","targets":["method_input:accept_invite#/methods/accept_invite/args/additionalProperties"]},
"group#c911d942975c37b183f8851dfb2d9c2f9ea62c9b2726d85f32e07c8690335950":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c911d942975c37b183f8851dfb2d9c2f9ea62c9b2726d85f32e07c8690335950","unstructured":"yes","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/invitation_id"]},
"group#aae0f19302fb968f20cfe57df998fbe2b601590f87874eead4e638f799e77a1d":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"aae0f19302fb968f20cfe57df998fbe2b601590f87874eead4e638f799e77a1d","unstructured":"yes","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/project_id"]},
"group#143ed329858d16375a9a3b719d2b75f375cb2e5f56caf0335f86ceae673d8e71":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"143ed329858d16375a9a3b719d2b75f375cb2e5f56caf0335f86ceae673d8e71","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns"]},
"group#6d509df8b31dfde28da4784b2a0def6a3671c05b6bd652764f34af35d997e1e5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6d509df8b31dfde28da4784b2a0def6a3671c05b6bd652764f34af35d997e1e5","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project","method_result:create#/methods/create/returns/$defs/Project","method_result:get#/methods/get/returns/$defs/Project","method_result:invite#/methods/invite/returns/$defs/Project","method_result:list#/methods/list/returns/$defs/Project","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project","method_result:select_agent#/methods/select_agent/returns/$defs/Project"]},
"group#6af62ba061f3cb7d372a3cffbdd4944d640a26e4687900ac77f5a019bfaca288":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6af62ba061f3cb7d372a3cffbdd4944d640a26e4687900ac77f5a019bfaca288","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents/items","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents/items","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents/items","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents/items"]},
"group#ad2a05274e286a7bd5b582140e7ab58856f03f981543bf8e967267ac5cace7a3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"ad2a05274e286a7bd5b582140e7ab58856f03f981543bf8e967267ac5cace7a3","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling/items","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling/items"]},
"group#8bccc6dbbcf2b65aeccbc01ce77d1990cbc5d4629ca93e8b6da132b47124c762":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8bccc6dbbcf2b65aeccbc01ce77d1990cbc5d4629ca93e8b6da132b47124c762","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations/items","method_result:create#/methods/create/returns/$defs/Project/properties/invitations/items","method_result:get#/methods/get/returns/$defs/Project/properties/invitations/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations/items","method_result:list#/methods/list/returns/$defs/Project/properties/invitations/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations/items"]},
"group#4f4445bdbee7447ccc422799462f340d6cb8e2b7f6550522d4fb855119cdf0e6":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_155","chunk_sha256":"962a2ee24b994cc6db4f5c61ff00241314f7af52e0a578114664ce16087cc462","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"4f4445bdbee7447ccc422799462f340d6cb8e2b7f6550522d4fb855119cdf0e6","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members/items","method_result:create#/methods/create/returns/$defs/Project/properties/members/items","method_result:get#/methods/get/returns/$defs/Project/properties/members/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/members/items","method_result:list#/methods/list/returns/$defs/Project/properties/members/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members/items"]},
"group#1d7a1137444b6f91952b98fac374d8c897a448dc57e0fc5963bb85a8f57dd1ef":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d7a1137444b6f91952b98fac374d8c897a448dc57e0fc5963bb85a8f57dd1ef","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation","method_result:create#/methods/create/returns/$defs/ProjectInvitation","method_result:get#/methods/get/returns/$defs/ProjectInvitation","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation","method_result:list#/methods/list/returns/$defs/ProjectInvitation","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation"]},
"group#b350d67bec5cf18988c52f327b02220180c6a34f655bf29b2545db26b2ebe7b0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"b350d67bec5cf18988c52f327b02220180c6a34f655bf29b2545db26b2ebe7b0","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember","method_result:create#/methods/create/returns/$defs/ProjectMember","method_result:get#/methods/get/returns/$defs/ProjectMember","method_result:invite#/methods/invite/returns/$defs/ProjectMember","method_result:list#/methods/list/returns/$defs/ProjectMember","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember"]},
"group#0ee90c8484e6b7386f637744ad6fb40a591d9dd47d52fc04ddc4400bae18f2f4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ee90c8484e6b7386f637744ad6fb40a591d9dd47d52fc04ddc4400bae18f2f4","unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/additionalProperties","method_result:create#/methods/create/returns/$defs/ProjectMember/additionalProperties","method_result:get#/methods/get/returns/$defs/ProjectMember/additionalProperties","method_result:invite#/methods/invite/returns/$defs/ProjectMember/additionalProperties","method_result:list#/methods/list/returns/$defs/ProjectMember/additionalProperties","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/additionalProperties","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/additionalProperties"]},
"group#50c5826bc3f287f9d7b7f2b4d258bf373a46b26389340bf28a3460cd08b5d27e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"50c5826bc3f287f9d7b7f2b4d258bf373a46b26389340bf28a3460cd08b5d27e","unstructured":"yes","targets":["method_input:invite#/methods/invite/args/$defs/ProjectRole","method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectRole","method_result:create#/methods/create/returns/$defs/ProjectRole","method_result:get#/methods/get/returns/$defs/ProjectRole","method_result:invite#/methods/invite/returns/$defs/ProjectRole","method_result:list#/methods/list/returns/$defs/ProjectRole","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectRole","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectRole"]},
"group#c2a5f83d720f6df46f024b1c04f8ddd3114833fda40ad2a6e5584f37235ac774":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"c2a5f83d720f6df46f024b1c04f8ddd3114833fda40ad2a6e5584f37235ac774","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectStatus","method_result:create#/methods/create/returns/$defs/ProjectStatus","method_result:get#/methods/get/returns/$defs/ProjectStatus","method_result:invite#/methods/invite/returns/$defs/ProjectStatus","method_result:list#/methods/list/returns/$defs/ProjectStatus","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectStatus","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectStatus"]},
"group#fa44ea225f6294f5d11dfb2ceddf0677c2678942b5dc50367fd388c6a7460bca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"fa44ea225f6294f5d11dfb2ceddf0677c2678942b5dc50367fd388c6a7460bca","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/properties/project"]},
"group#1eb807a4c285ad97bae9f1c2120d86ca21a4f13ca87b90b545f65f60f83418da":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1eb807a4c285ad97bae9f1c2120d86ca21a4f13ca87b90b545f65f60f83418da","unstructured":"no","targets":["method_input:create#/methods/create/args"]},
"group#205a5f563b29178afe866a6c6f6f7a41b7eda605de027d08e5cb77c64dce85d2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"205a5f563b29178afe866a6c6f6f7a41b7eda605de027d08e5cb77c64dce85d2","unstructured":"no","targets":["method_input:create#/methods/create/args/additionalProperties"]},
"group#a9180e96ea9bf96da5e9cb4104b813f08c712f9bfdef64bafd0e0484a46c431a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a9180e96ea9bf96da5e9cb4104b813f08c712f9bfdef64bafd0e0484a46c431a","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/allowed_agents"]},
"group#284c2591853f7bee60f9b9902749066f1242d5cf44bdd93609719c034eb7d1b0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"284c2591853f7bee60f9b9902749066f1242d5cf44bdd93609719c034eb7d1b0","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/allowed_agents/items"]},
"group#5a9d32a0c41d0f8c288037cddef45ecb3778f5a36742c8d03f00229bea6b13ef":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5a9d32a0c41d0f8c288037cddef45ecb3778f5a36742c8d03f00229bea6b13ef","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/capability_ceiling"]},
"group#973797634494b42caa794a59ffc505a8bde839082779ce5d147b42f18f7b3b30":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"973797634494b42caa794a59ffc505a8bde839082779ce5d147b42f18f7b3b30","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/capability_ceiling/items"]},
"group#655323689df80a89570725ec5e9e202b2a596ae517cc4c32ba39c8ad556f03b7":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"655323689df80a89570725ec5e9e202b2a596ae517cc4c32ba39c8ad556f03b7","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/title"]},
"group#986c7d4c8d12168250ed26bb06b9e3db2e7c56539ff7e60d0b9e7b64fae54ac6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"986c7d4c8d12168250ed26bb06b9e3db2e7c56539ff7e60d0b9e7b64fae54ac6","unstructured":"unresolved","targets":["method_result:create#/methods/create/returns"]},
"group#4a2f592d7439165fce0d252b00a5a6f50124730add97d9375bd0d3ef717fcab1":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4a2f592d7439165fce0d252b00a5a6f50124730add97d9375bd0d3ef717fcab1","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/project"]},
"group#7593f1ebff9f35d722d93353025568a3d16563c378e117ed90b4d883e13bcc5f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7593f1ebff9f35d722d93353025568a3d16563c378e117ed90b4d883e13bcc5f","unstructured":"unresolved","targets":["method_input:get#/methods/get/args"]},
"group#3f1a6b0622ccb171b7418308b81b5dc1f073149eb9b3f94ed12ff467d5d64473":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f1a6b0622ccb171b7418308b81b5dc1f073149eb9b3f94ed12ff467d5d64473","unstructured":"no","targets":["method_input:get#/methods/get/args/additionalProperties"]},
"group#abf30525e5030d5722877fc8403358ce52618b21182c416910be25ba35fa0dcf":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"abf30525e5030d5722877fc8403358ce52618b21182c416910be25ba35fa0dcf","unstructured":"yes","targets":["method_input:get#/methods/get/args/properties/project_id"]},
"group#39a11ddc57e506405d7a53a7544ed38738c925691d0712928a6015543986dca6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"39a11ddc57e506405d7a53a7544ed38738c925691d0712928a6015543986dca6","unstructured":"yes","targets":["method_result:get#/methods/get/returns"]},
"group#db912950e804ee9250314d01292e23afcec1336d121e351663fc676a7ce9600f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"db912950e804ee9250314d01292e23afcec1336d121e351663fc676a7ce9600f","unstructured":"yes","targets":["method_result:get#/methods/get/returns/properties/project"]},
"group#be93e5cfbc188f3d5f7ad15f8b1ab1d516ed365872f78c8e02324fd3c5a86af6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"be93e5cfbc188f3d5f7ad15f8b1ab1d516ed365872f78c8e02324fd3c5a86af6","unstructured":"no","targets":["method_input:get_context#/methods/get_context/args"]},
"group#2d019007c7e69f59e0e635c93e53171d5d4c147f7214511bad6247efb77b915a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2d019007c7e69f59e0e635c93e53171d5d4c147f7214511bad6247efb77b915a","unstructured":"no","targets":["method_input:get_context#/methods/get_context/args/additionalProperties"]},
"group#191ea382a794ea3574fcf204143c923b7932404672097f7cb9226df9c23c1766":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"191ea382a794ea3574fcf204143c923b7932404672097f7cb9226df9c23c1766","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns"]},
"group#29f5eda5715ff7e9e35410bfca2b208564f808ad43f7c1871dbf234db3027e45":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"29f5eda5715ff7e9e35410bfca2b208564f808ad43f7c1871dbf234db3027e45","unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope"]},
"group#2a1c32898846099f941bde4ec7eaa067bef04acef499f47c5bd469fbf36ec832":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"2a1c32898846099f941bde4ec7eaa067bef04acef499f47c5bd469fbf36ec832","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/0"]},
"group#8ff98a65e5c2cf23a3c656f32b36c0584fe7858ceeedf8ef88dc17d4e067c54f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ff98a65e5c2cf23a3c656f32b36c0584fe7858ceeedf8ef88dc17d4e067c54f","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/1"]},
"group#5ef19d18b157afe615173cf68d93fbdd8c921350200ab62d5b10a5530f43115a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5ef19d18b157afe615173cf68d93fbdd8c921350200ab62d5b10a5530f43115a","unstructured":"unresolved","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode","method_input:select_context#/methods/select_context/args/$defs/ChatMode","method_result:get_context#/methods/get_context/returns/$defs/ChatMode","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode","method_result:select_context#/methods/select_context/returns/$defs/ChatMode"]},
"group#2f1298e5b99ac05c7f502e762c23d8ec3b327d4cacfebbef34b9257571923736":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f1298e5b99ac05c7f502e762c23d8ec3b327d4cacfebbef34b9257571923736","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/0","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/0","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/0"]},
"group#a411c7399e2c5d345befd3b8a1c6a04c8fc0e6cc6b687f91feae314c09019b9c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a411c7399e2c5d345befd3b8a1c6a04c8fc0e6cc6b687f91feae314c09019b9c","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/1","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/1","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/1"]},
"group#6bef8756346a15843bf5b465ce6a4297011d3655590400224cde3e20939e544e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6bef8756346a15843bf5b465ce6a4297011d3655590400224cde3e20939e544e","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/2","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/2","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/2","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/2","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/2"]},
"group#3344b9c64296c6e28085c073980101b377382fa70e31823c2f84d6898bd4bde8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3344b9c64296c6e28085c073980101b377382fa70e31823c2f84d6898bd4bde8","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/3","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/3","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/3","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/3","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/3"]},
"group#1bfd2f2360d1b086f92b1fd6011ba779113ad3527d4d354b714b75acaf802dac":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1bfd2f2360d1b086f92b1fd6011ba779113ad3527d4d354b714b75acaf802dac","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents"]},
"group#bf23aeaeb8bfa2cee865184b97fb666d1c9108f0b8f5f140d198509030bcab6a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf23aeaeb8bfa2cee865184b97fb666d1c9108f0b8f5f140d198509030bcab6a","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents/items"]},
"group#32bdc6013af0a063cd4a72a9c8a9341e1ee324f878cac6b1fc89f6696f91167e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"32bdc6013af0a063cd4a72a9c8a9341e1ee324f878cac6b1fc89f6696f91167e","unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes"]},
"group#41c2735dcb86986e695989f0fc97493c26fdfb4078cfae3cca758885c67cb5a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41c2735dcb86986e695989f0fc97493c26fdfb4078cfae3cca758885c67cb5a2","unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes/items"]},
"group#4ca698ad532e814790cef795a930f18ad00d00b9eb7e332a3e45adf39770de2c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"4ca698ad532e814790cef795a930f18ad00d00b9eb7e332a3e45adf39770de2c","unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/authority_scope"]},
"group#593b57b91e76205457478805c6c61ef553776b9acd799774d6fb4bb1afd0dbbc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"593b57b91e76205457478805c6c61ef553776b9acd799774d6fb4bb1afd0dbbc","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities"]},
"group#82cf4a5892a1aebe31b72714044198be933dbe19fdae8d79686d982dce331aa9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"82cf4a5892a1aebe31b72714044198be933dbe19fdae8d79686d982dce331aa9","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities/items"]},
"group#5600e78f2eb5062dce773837bb6513e3d6bb67f8cfa975451873a1c280992d49":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5600e78f2eb5062dce773837bb6513e3d6bb67f8cfa975451873a1c280992d49","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/memory_namespace"]},
"group#69c230a6a6e9f01fb51a19fd4bcd83cac78c3e3d07df1bff423eca5bb29db9ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"69c230a6a6e9f01fb51a19fd4bcd83cac78c3e3d07df1bff423eca5bb29db9ed","unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/mode"]},
"group#d5bc72773ac6600998cfd71aeec2f7884d3353eaed427df460288d9c79998d6d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"d5bc72773ac6600998cfd71aeec2f7884d3353eaed427df460288d9c79998d6d","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/principal_id"]},
"group#881bd98cfbf37ac4a3e21ac81738dccd9703637acd5c6f118ca919ae20a9d289":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"881bd98cfbf37ac4a3e21ac81738dccd9703637acd5c6f118ca919ae20a9d289","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/project_id"]},
"group#c8b2982a01fe4685ae812debd9f1841f7e252590fca148c9370b8a2911395469":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c8b2982a01fe4685ae812debd9f1841f7e252590fca148c9370b8a2911395469","unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/read_only"]},
"group#ae158174ec98dd45ff5c05b4c338f83c94866a5aa7dc035358bee12866e7c031":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ae158174ec98dd45ff5c05b4c338f83c94866a5aa7dc035358bee12866e7c031","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/selected_agent"]},
"group#309e5250345871250bf420d1b095186c7ac7f8b59af3169cf0999ac6d30a8afd":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"309e5250345871250bf420d1b095186c7ac7f8b59af3169cf0999ac6d30a8afd","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/session_id"]},
"group#525511ff8b1660c8a9e250a9379867674e3e756df3fe2dcec8e5e018db5ec8b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"525511ff8b1660c8a9e250a9379867674e3e756df3fe2dcec8e5e018db5ec8b1","unstructured":"unresolved","targets":["method_input:invite#/methods/invite/args"]},
"group#4dc53fc2b8560fc8c7f2c2b29026aa91d68a39171f2769b1831fa71da94f1f47":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dc53fc2b8560fc8c7f2c2b29026aa91d68a39171f2769b1831fa71da94f1f47","unstructured":"no","targets":["method_input:invite#/methods/invite/args/additionalProperties"]},
"group#6748018481eaf2fefa7622a2194620281f9fc4737b4f40b8a2a4d9e2ec90cc79":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"6748018481eaf2fefa7622a2194620281f9fc4737b4f40b8a2a4d9e2ec90cc79","unstructured":"yes","targets":["method_input:invite#/methods/invite/args/properties/invited_session_id"]},
"group#9eac24b360448ec3a17240466eaf3b86182978256707086c2f352baa91e511ba":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"9eac24b360448ec3a17240466eaf3b86182978256707086c2f352baa91e511ba","unstructured":"yes","targets":["method_input:invite#/methods/invite/args/properties/project_id"]},
"group#8a63f49c1cb8567811810760e9e245d5ed7e9c7f0ab7451faccf38f38c70ece9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"8a63f49c1cb8567811810760e9e245d5ed7e9c7f0ab7451faccf38f38c70ece9","unstructured":"unresolved","targets":["method_input:invite#/methods/invite/args/properties/role"]},
"group#4fc56f4cf906864241bd4abd7dd9ae78cb78955f8c256ce55ae53893448af234":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5224","chunk_sha256":"c2a6b879c7bd2211847be3c98b58922e94cbb2347a7cebfcea5d1aaa99f771fe","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"4fc56f4cf906864241bd4abd7dd9ae78cb78955f8c256ce55ae53893448af234","unstructured":"no","targets":["method_input:invite#/methods/invite/args/properties/ttl_seconds"]},
"group#fc9eb68c890b34a25eed11a459bd2b988b6529e4b6ef50dcecbbcea4580f6282":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fc9eb68c890b34a25eed11a459bd2b988b6529e4b6ef50dcecbbcea4580f6282","unstructured":"yes","targets":["method_result:invite#/methods/invite/returns"]},
"group#ac75d0fc167f53fb02c6835a72d8bb2a2f36c1b938edad47113af80f852bfbd5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac75d0fc167f53fb02c6835a72d8bb2a2f36c1b938edad47113af80f852bfbd5","unstructured":"yes","targets":["method_result:invite#/methods/invite/returns/properties/project"]},
"group#abe92ebe9dd416a3ca3a59a120c65b932c59e29738a81ebc83d9cc4e2e301ef0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"abe92ebe9dd416a3ca3a59a120c65b932c59e29738a81ebc83d9cc4e2e301ef0","unstructured":"unresolved","targets":["method_input:list#/methods/list/args"]},
"group#3f3c041c5e03788f5de7b1687ff3d4eb7821b0b28291eff76f7954efcb9b1100":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3f3c041c5e03788f5de7b1687ff3d4eb7821b0b28291eff76f7954efcb9b1100","unstructured":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
"group#badc79c7fe19923f2e97fc4810502d28f81abfec926f71788bc8c3f4ac2b636d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"badc79c7fe19923f2e97fc4810502d28f81abfec926f71788bc8c3f4ac2b636d","unstructured":"yes","targets":["method_result:list#/methods/list/returns"]},
"group#6bc38cfe83d947814947a2edac10fab8e461cde5ab0428a597f40efbc86f1146":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6bc38cfe83d947814947a2edac10fab8e461cde5ab0428a597f40efbc86f1146","unstructured":"yes","targets":["method_result:list#/methods/list/returns/properties/projects"]},
"group#d435813ec33781fd115db9821ba6cf12f2b8691b8bc2ec315c248dfd2297d7df":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d435813ec33781fd115db9821ba6cf12f2b8691b8bc2ec315c248dfd2297d7df","unstructured":"yes","targets":["method_result:list#/methods/list/returns/properties/projects/items"]},
"group#b81eeafa662b19ad0ff742e668c0d86cff456943c13e95e853b4d0ccc570df9e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b81eeafa662b19ad0ff742e668c0d86cff456943c13e95e853b4d0ccc570df9e","unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args"]},
"group#f48f513cbbb1b0adf3a3230745df8294ce573382692220b53239ed1e5350873e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f48f513cbbb1b0adf3a3230745df8294ce573382692220b53239ed1e5350873e","unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/$defs/ProjectCollection","method_input:put_document#/methods/put_document/args/$defs/ProjectCollection","method_result:list_documents#/methods/list_documents/returns/$defs/ProjectCollection","method_result:put_document#/methods/put_document/returns/$defs/ProjectCollection"]},
"group#fdb5045f643d6a1ce0692e2044e6c3ee40259b649d349b304866b20ff2e3a82e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fdb5045f643d6a1ce0692e2044e6c3ee40259b649d349b304866b20ff2e3a82e","unstructured":"no","targets":["method_input:list_documents#/methods/list_documents/args/additionalProperties"]},
"group#6577bd593764fbfc55e366e82b3c71c0901f91683ae897b26f8a9040d9173c9d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6577bd593764fbfc55e366e82b3c71c0901f91683ae897b26f8a9040d9173c9d","unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/properties/collection"]},
"group#5983d09b68c077817ce3437250aa7b56d773a86d006880ebcdf596327f4dcb2e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"5983d09b68c077817ce3437250aa7b56d773a86d006880ebcdf596327f4dcb2e","unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/properties/project_id"]},
"group#ae43c95c9710c08c2a3549207ec6091ded172c40fa8759686d529a49272cb02b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ae43c95c9710c08c2a3549207ec6091ded172c40fa8759686d529a49272cb02b","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns"]},
"group#9a2d49f0c0e094f32e5dc01bc81bb04af3a3991a860b1e46bc088c8e5b897fc5":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9a2d49f0c0e094f32e5dc01bc81bb04af3a3991a860b1e46bc088c8e5b897fc5","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument"]},
"group#e030fb760b37037212e5a0115362fd43770a98685a4f0b9328e8c2e88623746f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e030fb760b37037212e5a0115362fd43770a98685a4f0b9328e8c2e88623746f","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents"]},
"group#c5442b49bbb4a516e44cdcf420c0a983c979401b2513da5caa075b74b0fcf343":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c5442b49bbb4a516e44cdcf420c0a983c979401b2513da5caa075b74b0fcf343","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents/items"]},
"group#bd89832c42b364889c817db00775dacf5b5a3288b79bd570c8a26a3ecc87eef3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bd89832c42b364889c817db00775dacf5b5a3288b79bd570c8a26a3ecc87eef3","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args"]},
"group#ce4f90c597fa7e3745c8bfc5fb2f941565bd5ea8683c49caf9d7f0baa91fa07a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ce4f90c597fa7e3745c8bfc5fb2f941565bd5ea8683c49caf9d7f0baa91fa07a","unstructured":"no","targets":["method_input:put_document#/methods/put_document/args/additionalProperties"]},
"group#ec33a8da31de6d5ba33408bc30c3ae81450c3c53b9448e7105627d155f4805af":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ec33a8da31de6d5ba33408bc30c3ae81450c3c53b9448e7105627d155f4805af","unstructured":"unresolved","targets":["method_input:put_document#/methods/put_document/args/properties/collection"]},
"group#d0915f7ff0f7beccf9b8253145d00e057c914230e3e4da7bc92f803f2e0b7f9c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"d0915f7ff0f7beccf9b8253145d00e057c914230e3e4da7bc92f803f2e0b7f9c","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/content"]},
"group#9c69501f077eb61a70948c677b90a3429f97faa870051fae6cae67dff0f74ccc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c69501f077eb61a70948c677b90a3429f97faa870051fae6cae67dff0f74ccc","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/document_id"]},
"group#82c8bb7090aa3809aa71b7a1d9a4786bd5a11a176c2a83dd12e5edae6d9bfc53":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_395","chunk_sha256":"e40773e8f306609bc3942b314301faad1d0450540173c91e45cbf865a3288f6e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"82c8bb7090aa3809aa71b7a1d9a4786bd5a11a176c2a83dd12e5edae6d9bfc53","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/media_type"]},
"group#590649f26c832a7825c60af1bb75f72c0918e68992ab8b30a62dfd508998ad93":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"590649f26c832a7825c60af1bb75f72c0918e68992ab8b30a62dfd508998ad93","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/project_id"]},
"group#c069a915729309f9f351f0c5cd67a5687ffb4d83e6265d0b97e2738825204efa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c069a915729309f9f351f0c5cd67a5687ffb4d83e6265d0b97e2738825204efa","unstructured":"yes","targets":["method_result:put_document#/methods/put_document/returns"]},
"group#acd2a6f044657ce4ab2fda548b3b45a1e07177da235d584a1e213eca53f67216":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acd2a6f044657ce4ab2fda548b3b45a1e07177da235d584a1e213eca53f67216","unstructured":"yes","targets":["method_result:put_document#/methods/put_document/returns/properties/document"]},
"group#6c3b7920c14d991bdd5aa249c7f28a339df0ea6a95c1b71e9b4ffa5324c21fc5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6c3b7920c14d991bdd5aa249c7f28a339df0ea6a95c1b71e9b4ffa5324c21fc5","unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args"]},
"group#5e202bd9fac7c4f4484c2c53ccdce94b902750665db5961ef69eae346e0030ed":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e202bd9fac7c4f4484c2c53ccdce94b902750665db5961ef69eae346e0030ed","unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/additionalProperties"]},
"group#28815542aa79b8664efe80bbf92148b1ab65589d2aaf385ff16726691a95c03a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28815542aa79b8664efe80bbf92148b1ab65589d2aaf385ff16726691a95c03a","unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/mode"]},
"group#4a43e6def73ad737bc75ef541f61583c7c6de3e2bc6e90f18daaf4f23da7caaf":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4a43e6def73ad737bc75ef541f61583c7c6de3e2bc6e90f18daaf4f23da7caaf","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/project_id"]},
"group#061bd250336bfb7322b6488c5f72a076ad3878d6893d132474214caaf8e54a61":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"061bd250336bfb7322b6488c5f72a076ad3878d6893d132474214caaf8e54a61","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns"]},
"group#8053513a7fbfc7b6a71a2ac80ddf5b1fe90c2399d44bb8bbfd4568ba0d7fa1f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8053513a7fbfc7b6a71a2ac80ddf5b1fe90c2399d44bb8bbfd4568ba0d7fa1f4","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents"]},
"group#cc68425f44683d8c91908856e03f1bc5501e2a0e7c55fe2c90bcfa183ff8c4be":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc68425f44683d8c91908856e03f1bc5501e2a0e7c55fe2c90bcfa183ff8c4be","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents/items"]},
"group#b2d20d7b6c0eabb39e141e94e2cf06f96df8bca1c4be24b53e4e70a875e7c37a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"b2d20d7b6c0eabb39e141e94e2cf06f96df8bca1c4be24b53e4e70a875e7c37a","unstructured":"unresolved","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/authority_scope"]},
"group#155b76f9d9fc8b4c910fc2a5c2647d7fc8a2b12ee88f59ea4eb1301fc7366890":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"155b76f9d9fc8b4c910fc2a5c2647d7fc8a2b12ee88f59ea4eb1301fc7366890","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities"]},
"group#c1b4c98198fd0b72950d24a2318a421c41b484bbbd07ec6fa3dcb0d4bf0a5a15":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1b4c98198fd0b72950d24a2318a421c41b484bbbd07ec6fa3dcb0d4bf0a5a15","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities/items"]},
"group#fed1c0fca51c45c6e0dfa79bbeed84497ab3f69ac9fdb9c12087070b09faada2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fed1c0fca51c45c6e0dfa79bbeed84497ab3f69ac9fdb9c12087070b09faada2","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/memory_namespace"]},
"group#4b8cdf2150e76188b44d5cb261a9e09be508b9514e920ebeedb7bd21c3f44fa4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b8cdf2150e76188b44d5cb261a9e09be508b9514e920ebeedb7bd21c3f44fa4","unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/mode"]},
"group#95018259bad8b233c547d9e7c8d979884fa7d623faaabe86a26d51b765a0113b":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"95018259bad8b233c547d9e7c8d979884fa7d623faaabe86a26d51b765a0113b","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/principal_id"]},
"group#9a8e3e2e2ebb1f6a08fca807065c6a42467c7af0c5613af092ce242d3fe4312f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9a8e3e2e2ebb1f6a08fca807065c6a42467c7af0c5613af092ce242d3fe4312f","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/project_id"]},
"group#4a9e73786dfe18dd63d70a26d36ac426325f6eda9009f76986b36a45cc2a4b31":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1850","chunk_sha256":"0d8cae8c677b666767b984edd7e825d771b277a43d4249ab0ddffc05c79a9a27","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"4a9e73786dfe18dd63d70a26d36ac426325f6eda9009f76986b36a45cc2a4b31","unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/read_only"]},
"group#0e9f9ab9a3ab02b8f8a3b301b6a0cfa56e3d36faf55fa6cc0b1b9507be9812c2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e9f9ab9a3ab02b8f8a3b301b6a0cfa56e3d36faf55fa6cc0b1b9507be9812c2","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/selected_agent"]},
"group#cc94ab429206207fa43dc55824826adae33c67cd31160d98cd61741f85000c67":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2043","chunk_sha256":"3abcfc12c4a2bf6beb00cd9f651b9c7ff9e0341e55d2a458af77762c78697f5a","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"cc94ab429206207fa43dc55824826adae33c67cd31160d98cd61741f85000c67","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/session_id"]},
"group#8aedb38f7fba5ad263a4296f545bf2526c318b0d76c2d2082c90a68b3524e068":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8aedb38f7fba5ad263a4296f545bf2526c318b0d76c2d2082c90a68b3524e068","unstructured":"unresolved","targets":["method_input:revoke_member#/methods/revoke_member/args"]},
"group#08dac6d914125c7fbf40888dfba3c13f5ac3996072bb101b66f32072fad06dcb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08dac6d914125c7fbf40888dfba3c13f5ac3996072bb101b66f32072fad06dcb","unstructured":"no","targets":["method_input:revoke_member#/methods/revoke_member/args/additionalProperties"]},
"group#582062f3304c7190935e2baf8196bd736f38671debb4423f6b9471d366c8c230":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"582062f3304c7190935e2baf8196bd736f38671debb4423f6b9471d366c8c230","unstructured":"yes","targets":["method_input:revoke_member#/methods/revoke_member/args/properties/project_id"]},
"group#f10821b49c52d2937fffb7f7525ca314a8ed3bb48e3ea357bff0bbf37cce2f08":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11572","chunk_sha256":"a6cd0bbe4a4d32ac77eaf3156fc1e9e76292cacecf65d251ca2a23bbd74a7256","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"f10821b49c52d2937fffb7f7525ca314a8ed3bb48e3ea357bff0bbf37cce2f08","unstructured":"yes","targets":["method_input:revoke_member#/methods/revoke_member/args/properties/session_id"]},
"group#caf98e2004b3b87a02610379ce990e3f5807c63467e143d545369fbb0b48fd26":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"caf98e2004b3b87a02610379ce990e3f5807c63467e143d545369fbb0b48fd26","unstructured":"yes","targets":["method_result:revoke_member#/methods/revoke_member/returns"]},
"group#2c317bb4cc94b4dc250d56921f8b0bde129adb5cbb9fd62399a316f4813335cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c317bb4cc94b4dc250d56921f8b0bde129adb5cbb9fd62399a316f4813335cc","unstructured":"yes","targets":["method_result:revoke_member#/methods/revoke_member/returns/properties/project"]},
"group#b6a0dc376089a0a041cf21f3bc9ca9d9988edfe5a336dbcb449aef7103ddb30c":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6a0dc376089a0a041cf21f3bc9ca9d9988edfe5a336dbcb449aef7103ddb30c","unstructured":"unresolved","targets":["method_input:select_agent#/methods/select_agent/args"]},
"group#5e02c289b9ebe933819e36884e790e14437514517276174506929480164fbacd":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e02c289b9ebe933819e36884e790e14437514517276174506929480164fbacd","unstructured":"no","targets":["method_input:select_agent#/methods/select_agent/args/additionalProperties"]},
"group#e2d6547692bbda37e809cf852ae875f810f9cd376f505a0dc47db0bbf8b51993":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2d6547692bbda37e809cf852ae875f810f9cd376f505a0dc47db0bbf8b51993","unstructured":"yes","targets":["method_input:select_agent#/methods/select_agent/args/properties/agent_id"]},
"group#c9cd3a2b760d737a6d3fcb67ce89372052811ea8e631c233c7167a8337aaa673":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"c9cd3a2b760d737a6d3fcb67ce89372052811ea8e631c233c7167a8337aaa673","unstructured":"yes","targets":["method_input:select_agent#/methods/select_agent/args/properties/project_id"]},
"group#1b225d5545fa2a502b6a0b0eed55b41064e99b66f7f3af981ad97b09dc2abf4e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1b225d5545fa2a502b6a0b0eed55b41064e99b66f7f3af981ad97b09dc2abf4e","unstructured":"yes","targets":["method_result:select_agent#/methods/select_agent/returns"]},
"group#ad7eea25624851806204cfeb5854e4dec9c6613aaddb40e46961e2c0b8fc3aff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ad7eea25624851806204cfeb5854e4dec9c6613aaddb40e46961e2c0b8fc3aff","unstructured":"yes","targets":["method_result:select_agent#/methods/select_agent/returns/properties/project"]},
"group#b6d7bb194da57207ad59de2ff270b3d73777086777c5e05f4c8b92a6d4ed5cd2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b6d7bb194da57207ad59de2ff270b3d73777086777c5e05f4c8b92a6d4ed5cd2","unstructured":"unresolved","targets":["method_input:select_context#/methods/select_context/args"]},
"group#8972c255ab698f8c31030b0a698a8c96049045f8d1762900d3f8416726f22799":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8972c255ab698f8c31030b0a698a8c96049045f8d1762900d3f8416726f22799","unstructured":"no","targets":["method_input:select_context#/methods/select_context/args/additionalProperties"]},
"group#0644fab5c3bee7b2f76996dc029192e5b436b9d5b6a7d1c45152de3ea067d52a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0644fab5c3bee7b2f76996dc029192e5b436b9d5b6a7d1c45152de3ea067d52a","unstructured":"no","targets":["method_input:select_context#/methods/select_context/args/properties/mode"]},
"group#92ded8daf730a0585c44b777d6a8dfe165e672d03b9b1e1d4050fc1a2f8fa1f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"92ded8daf730a0585c44b777d6a8dfe165e672d03b9b1e1d4050fc1a2f8fa1f9","unstructured":"yes","targets":["method_input:select_context#/methods/select_context/args/properties/personal_namespace"]},
"group#dce510040943fa1992a030462031029cd169b339e0fe8f587d081c7f40cb995d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dce510040943fa1992a030462031029cd169b339e0fe8f587d081c7f40cb995d","unstructured":"yes","targets":["method_input:select_context#/methods/select_context/args/properties/project_id"]},
"group#eeaee42d4c75a20b45ff6f106f39ecb77de6d02376bbf316bf2f83f36934a953":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"eeaee42d4c75a20b45ff6f106f39ecb77de6d02376bbf316bf2f83f36934a953","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns"]},
"group#93eff0ceccec674fec612f39dd74a64e7f1527304d681766e93f4dfc62d6c1ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"93eff0ceccec674fec612f39dd74a64e7f1527304d681766e93f4dfc62d6c1ec","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents"]},
"group#dd7f78d72b922e46ec85b8d20da55412565e17b289cc523bffa09805a4531413":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd7f78d72b922e46ec85b8d20da55412565e17b289cc523bffa09805a4531413","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents/items"]},
"group#43525b9bdb403193387d0fa7d8d0f5b83df18d6fa4c72eb249895ff604d96ee3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"43525b9bdb403193387d0fa7d8d0f5b83df18d6fa4c72eb249895ff604d96ee3","unstructured":"unresolved","targets":["method_result:select_context#/methods/select_context/returns/properties/authority_scope"]},
"group#cdf62dbc321488aa91424d0f22ae907a80dd8dbc6e70e885c9c4813e54e2b78d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdf62dbc321488aa91424d0f22ae907a80dd8dbc6e70e885c9c4813e54e2b78d","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities"]},
"group#3194918224f959f4ef53514a7da6dea4eb275afd21f60b6c943fb5e6010e65ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3194918224f959f4ef53514a7da6dea4eb275afd21f60b6c943fb5e6010e65ae","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities/items"]},
"group#7f4911d5ce163a3dd8a12de6a06aa1c75df92cc1b65d02253e95b8578862554c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f4911d5ce163a3dd8a12de6a06aa1c75df92cc1b65d02253e95b8578862554c","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/memory_namespace"]},
"group#8c70350393b99a62fd18185dde2b6624f71a3783760b077cbb954d1eafbc04ca":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8c70350393b99a62fd18185dde2b6624f71a3783760b077cbb954d1eafbc04ca","unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/mode"]},
"group#64f4cb244acc340d60e162cf7e97ab8583f5679393553adeef73276e170d6565":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"64f4cb244acc340d60e162cf7e97ab8583f5679393553adeef73276e170d6565","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/principal_id"]},
"group#c4c6fb9513a214a33c5df68d59c78ac633c34e314c18730c0d99a31e2d96b038":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4c6fb9513a214a33c5df68d59c78ac633c34e314c18730c0d99a31e2d96b038","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/project_id"]},
"group#9bf54447ed88a0c33f82b759b70e846c60056ebcd909904bb227d6a471caa4ff":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1850","chunk_sha256":"0d8cae8c677b666767b984edd7e825d771b277a43d4249ab0ddffc05c79a9a27","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"9bf54447ed88a0c33f82b759b70e846c60056ebcd909904bb227d6a471caa4ff","unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/read_only"]},
"group#bb8b758c80fe36e3f6f2c20dcbd84e0d2b1bae35c650e917a3133d93e3ee0be2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb8b758c80fe36e3f6f2c20dcbd84e0d2b1bae35c650e917a3133d93e3ee0be2","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/selected_agent"]},
"group#b7ab0f5814c2ceb398322ff020e1e2a625ff5dd196421e1b1e1ea9f71da8f25c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b7ab0f5814c2ceb398322ff020e1e2a625ff5dd196421e1b1e1ea9f71da8f25c","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/session_id"]}
}"####,
    }
}
// End source-owned Jev field context.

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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[650,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11964afcbecef712d14e56de9cb821cda2b031f053a163e0d97c177f428af98c","unstructured":"yes"} */ pub session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_2148","chunk_sha256":"4dbbbab514bbb4028a2b262ef522d8896bbb4cd11d82f82a9744ed9fd4020ae8","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access","pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2c68a88b78803ccc255cd8c8ce8281462851b774c6b04ccff60fff0c47a78b59","unstructured":"unresolved"} */ pub role: ProjectRole,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProjectInvitation {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[0,1000],"pii":[100,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d6601df04031afa84532794ecdbe2c7640ab45be9acde8e8a477757e130cb4b4","unstructured":"yes"} */ pub invitation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[0,1000],"pii":[630,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ffbbe7c70342fe932037feac1e78d3bc159736ef84d6a0ba4bae0671910886f2","unstructured":"yes"} */ pub invited_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000],"pii":[670,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"452f24b7fd1391e3e77da9ff482dd12594a4d5e5fde86ffabbda79d9e68e2310","unstructured":"yes"} */ pub invited_by_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[10,1000],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85ddda09a4f62c7674992dc756310dda54c251daa0fbfee33322b06c95438eaf","unstructured":"unresolved"} */ pub role: ProjectRole,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[0,1000],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c6db9b429613a38078ebcd1d7e38da9ac085d82a66987dcfc4765667d8419b06","unstructured":"no"} */ pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Project {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"19a21b8e163224bc3f1d7ca33fe9efc796c2db9bcf6a195afda0fc1c85c18563","unstructured":"yes"} */ pub project_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"31863178d83b9f1fee15b1673bc8e8986881f63808bf1965a9b6f4d8f9ef77b2","unstructured":"yes"} */ pub title: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[0,1000],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d9782861d85c227a6126d9e563b2f59f5eaa3eca2c5a50aa30c442edd119bbb","unstructured":"yes"} */ pub owner_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80b512e5e1aaefa2b4a24246ec2597517af0f9f3ce84b113cbd7605d3b86d970","unstructured":"yes"} */ pub container_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31547a02f571abe8fce933f2a7de4464c99375dc2a20a66307dcf78a68450603","unstructured":"unresolved"} */ pub status: ProjectStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19ec4eb51dbbc9c9203f2e75dada9f8bd6b8afcc9344d91ba1ebf1849c8d081c","unstructured":"yes"} */ /// D-Bus method dispatch owns the store mounted at /project in the container.
    pub persistence_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","ip":[10,990],"pii":[910,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08d83230f1eb5bf2fc57d71a29af406e354568cf2936b12fb87e9a35d68196d9","unstructured":"yes"} */ pub members: Vec<ProjectMember>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[10,990],"pii":[780,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86f749ad8996bf22837065c18762c4206d13b2ddca6e864a0a8dac4e6b6fd5d9","unstructured":"yes"} */ pub invitations: Vec<ProjectInvitation>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"72cbe27f5083349acc48179df79500c7e04d2e42984ab4c77a37d81b6e5e4941","unstructured":"yes"} */ /// Ceiling only: effective authority also intersects the caller's exact grants.
    pub capability_ceiling: BTreeSet<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"2ccb3d22f470153e3445474f65ffffae90984f73c6dd5bd949d2e3879852d3ff","unstructured":"yes"} */ pub allowed_agents: BTreeSet<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d843a65a9db5c964635baa404af6b06aab0929226f9c8b2fd44e0fa4a85fa199","unstructured":"yes"} */ pub selected_agent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"58ea05d6c8c2193b27a343c3e8fd9d7c5f2cb72cc174eaaa8ffb19a77820073d","unstructured":"no"} */ pub created_at: i64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"structural_metadata","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"59a07a374ae51d676f7c43bd223817e13fcdb9f32903e271ebe19c2add2eb072","unstructured":"yes"} */ pub document_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[70,930],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f7ddc6891d130068a7b2ca818af93657210f7a8b23c076d750f41f47c645295","unstructured":"yes"} */ pub collection: ProjectCollection,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"arbitrary_content","ip":[260,740],"pii":[640,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"76eddedd25dec83fc0e44c795c941da4f415cff08b2abd8fecb68a4eaa5ad60e","unstructured":"yes"} */ pub content: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_36d24c008e4346f14cb901ba_structured-v3_0","chunk_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/API/trestle/core/models/file_content_type.md","version_id":"ver_36d24c008e4346f14cb901ba"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"22afc92a69dda6cda56649477c16f2bf72061a9aaa043ce5494b91d59e6fdfef","unstructured":"unresolved"} */ pub media_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[720,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79aa011a2914c7a8f2c9fcf4a752bb1954f115239edde846d52c05c4c834297e","unstructured":"yes"} */ pub author_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f7214a59adbb313f1fcf9ec9c044a4bf25a94dad390f8adf8fe664dc2e1cc4c6","unstructured":"no"} */ pub updated_at: i64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[30,970],"pii":[910,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78bdf98a2da3b2ff42dd8e4b6d1c7328d40a0460f62d7320bc2f652934094570","unstructured":"yes"} */ /// Personal mode only: a user-defined sub-namespace under the principal.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"identity_access","ip":[30,970],"pii":[880,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a4a6bbe2311580805c10cf8f610e4ce6672d831b3e0192d2d07d8896955f8a7","unstructured":"yes"} */ /// When ControlPlane is combined with personal memory (subsidiary
    /// container admin), this is the personal partition that may also be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal_memory_namespace: Option<String>,
    pub read_only: bool,
    pub effective_capabilities: BTreeSet<String>,
    pub allowed_agents: BTreeSet<String>,
    pub selected_agent: Option<String>,
    #[serde(default)]
    pub authority_scope: ChatAuthorityScope,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe5fea4780a6de6db429dd2bfda69a9bfaf7b028bc05e91fe73c97b56684a189","unstructured":"yes"} */ /// `ctl_plane_chatbot` when this mode records reasoning episodes there.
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
"group#11964afcbecef712d14e56de9cb821cda2b031f053a163e0d97c177f428af98c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[650,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"11964afcbecef712d14e56de9cb821cda2b031f053a163e0d97c177f428af98c","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/session_id","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/session_id","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/session_id","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/session_id","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/session_id"]},
"group#2c68a88b78803ccc255cd8c8ce8281462851b774c6b04ccff60fff0c47a78b59":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_2148","chunk_sha256":"4dbbbab514bbb4028a2b262ef522d8896bbb4cd11d82f82a9744ed9fd4020ae8","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access","pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"2c68a88b78803ccc255cd8c8ce8281462851b774c6b04ccff60fff0c47a78b59","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/role","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/role","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/role","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/role"]},
"group#d6601df04031afa84532794ecdbe2c7640ab45be9acde8e8a477757e130cb4b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[0,1000],"pii":[100,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d6601df04031afa84532794ecdbe2c7640ab45be9acde8e8a477757e130cb4b4","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invitation_id"]},
"group#ffbbe7c70342fe932037feac1e78d3bc159736ef84d6a0ba4bae0671910886f2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[0,1000],"pii":[630,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ffbbe7c70342fe932037feac1e78d3bc159736ef84d6a0ba4bae0671910886f2","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_session_id"]},
"group#452f24b7fd1391e3e77da9ff482dd12594a4d5e5fde86ffabbda79d9e68e2310":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000],"pii":[670,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"452f24b7fd1391e3e77da9ff482dd12594a4d5e5fde86ffabbda79d9e68e2310","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_by_session_id"]},
"group#85ddda09a4f62c7674992dc756310dda54c251daa0fbfee33322b06c95438eaf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[10,1000],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"85ddda09a4f62c7674992dc756310dda54c251daa0fbfee33322b06c95438eaf","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/role","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/role","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/role","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/role"]},
"group#c6db9b429613a38078ebcd1d7e38da9ac085d82a66987dcfc4765667d8419b06":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[0,1000],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"c6db9b429613a38078ebcd1d7e38da9ac085d82a66987dcfc4765667d8419b06","unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/expires_at","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/expires_at","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/expires_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/expires_at","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/expires_at"]},
"group#19a21b8e163224bc3f1d7ca33fe9efc796c2db9bcf6a195afda0fc1c85c18563":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"19a21b8e163224bc3f1d7ca33fe9efc796c2db9bcf6a195afda0fc1c85c18563","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/project_id","method_result:create#/methods/create/returns/$defs/Project/properties/project_id","method_result:get#/methods/get/returns/$defs/Project/properties/project_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/project_id","method_result:list#/methods/list/returns/$defs/Project/properties/project_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/project_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/project_id"]},
"group#31863178d83b9f1fee15b1673bc8e8986881f63808bf1965a9b6f4d8f9ef77b2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"31863178d83b9f1fee15b1673bc8e8986881f63808bf1965a9b6f4d8f9ef77b2","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/title","method_result:create#/methods/create/returns/$defs/Project/properties/title","method_result:get#/methods/get/returns/$defs/Project/properties/title","method_result:invite#/methods/invite/returns/$defs/Project/properties/title","method_result:list#/methods/list/returns/$defs/Project/properties/title","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/title","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/title"]},
"group#3d9782861d85c227a6126d9e563b2f59f5eaa3eca2c5a50aa30c442edd119bbb":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[0,1000],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3d9782861d85c227a6126d9e563b2f59f5eaa3eca2c5a50aa30c442edd119bbb","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/owner_session_id","method_result:create#/methods/create/returns/$defs/Project/properties/owner_session_id","method_result:get#/methods/get/returns/$defs/Project/properties/owner_session_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/owner_session_id","method_result:list#/methods/list/returns/$defs/Project/properties/owner_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/owner_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/owner_session_id"]},
"group#80b512e5e1aaefa2b4a24246ec2597517af0f9f3ce84b113cbd7605d3b86d970":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"80b512e5e1aaefa2b4a24246ec2597517af0f9f3ce84b113cbd7605d3b86d970","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/container_id","method_result:create#/methods/create/returns/$defs/Project/properties/container_id","method_result:get#/methods/get/returns/$defs/Project/properties/container_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/container_id","method_result:list#/methods/list/returns/$defs/Project/properties/container_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/container_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/container_id"]},
"group#31547a02f571abe8fce933f2a7de4464c99375dc2a20a66307dcf78a68450603":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"31547a02f571abe8fce933f2a7de4464c99375dc2a20a66307dcf78a68450603","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/status","method_result:create#/methods/create/returns/$defs/Project/properties/status","method_result:get#/methods/get/returns/$defs/Project/properties/status","method_result:invite#/methods/invite/returns/$defs/Project/properties/status","method_result:list#/methods/list/returns/$defs/Project/properties/status","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/status","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/status"]},
"group#19ec4eb51dbbc9c9203f2e75dada9f8bd6b8afcc9344d91ba1ebf1849c8d081c":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19ec4eb51dbbc9c9203f2e75dada9f8bd6b8afcc9344d91ba1ebf1849c8d081c","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/persistence_path","method_result:create#/methods/create/returns/$defs/Project/properties/persistence_path","method_result:get#/methods/get/returns/$defs/Project/properties/persistence_path","method_result:invite#/methods/invite/returns/$defs/Project/properties/persistence_path","method_result:list#/methods/list/returns/$defs/Project/properties/persistence_path","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/persistence_path","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/persistence_path"]},
"group#08d83230f1eb5bf2fc57d71a29af406e354568cf2936b12fb87e9a35d68196d9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","ip":[10,990],"pii":[910,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08d83230f1eb5bf2fc57d71a29af406e354568cf2936b12fb87e9a35d68196d9","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members","method_result:create#/methods/create/returns/$defs/Project/properties/members","method_result:get#/methods/get/returns/$defs/Project/properties/members","method_result:invite#/methods/invite/returns/$defs/Project/properties/members","method_result:list#/methods/list/returns/$defs/Project/properties/members","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members"]},
"group#86f749ad8996bf22837065c18762c4206d13b2ddca6e864a0a8dac4e6b6fd5d9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[10,990],"pii":[780,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86f749ad8996bf22837065c18762c4206d13b2ddca6e864a0a8dac4e6b6fd5d9","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations","method_result:create#/methods/create/returns/$defs/Project/properties/invitations","method_result:get#/methods/get/returns/$defs/Project/properties/invitations","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations","method_result:list#/methods/list/returns/$defs/Project/properties/invitations","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations"]},
"group#72cbe27f5083349acc48179df79500c7e04d2e42984ab4c77a37d81b6e5e4941":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"72cbe27f5083349acc48179df79500c7e04d2e42984ab4c77a37d81b6e5e4941","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling"]},
"group#2ccb3d22f470153e3445474f65ffffae90984f73c6dd5bd949d2e3879852d3ff":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"2ccb3d22f470153e3445474f65ffffae90984f73c6dd5bd949d2e3879852d3ff","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents"]},
"group#d843a65a9db5c964635baa404af6b06aab0929226f9c8b2fd44e0fa4a85fa199":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d843a65a9db5c964635baa404af6b06aab0929226f9c8b2fd44e0fa4a85fa199","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/selected_agent","method_result:create#/methods/create/returns/$defs/Project/properties/selected_agent","method_result:get#/methods/get/returns/$defs/Project/properties/selected_agent","method_result:invite#/methods/invite/returns/$defs/Project/properties/selected_agent","method_result:list#/methods/list/returns/$defs/Project/properties/selected_agent","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/selected_agent","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/selected_agent"]},
"group#58ea05d6c8c2193b27a343c3e8fd9d7c5f2cb72cc174eaaa8ffb19a77820073d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"58ea05d6c8c2193b27a343c3e8fd9d7c5f2cb72cc174eaaa8ffb19a77820073d","unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/created_at","method_result:create#/methods/create/returns/$defs/Project/properties/created_at","method_result:get#/methods/get/returns/$defs/Project/properties/created_at","method_result:invite#/methods/invite/returns/$defs/Project/properties/created_at","method_result:list#/methods/list/returns/$defs/Project/properties/created_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/created_at","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/created_at"]},
"group#59a07a374ae51d676f7c43bd223817e13fcdb9f32903e271ebe19c2add2eb072":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"structural_metadata","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"59a07a374ae51d676f7c43bd223817e13fcdb9f32903e271ebe19c2add2eb072","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/document_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/document_id"]},
"group#8f7ddc6891d130068a7b2ca818af93657210f7a8b23c076d750f41f47c645295":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[70,930],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8f7ddc6891d130068a7b2ca818af93657210f7a8b23c076d750f41f47c645295","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/collection","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/collection"]},
"group#76eddedd25dec83fc0e44c795c941da4f415cff08b2abd8fecb68a4eaa5ad60e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"arbitrary_content","ip":[260,740],"pii":[640,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"76eddedd25dec83fc0e44c795c941da4f415cff08b2abd8fecb68a4eaa5ad60e","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/content","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/content"]},
"group#22afc92a69dda6cda56649477c16f2bf72061a9aaa043ce5494b91d59e6fdfef":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_36d24c008e4346f14cb901ba_structured-v3_0","chunk_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/API/trestle/core/models/file_content_type.md","version_id":"ver_36d24c008e4346f14cb901ba"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"22afc92a69dda6cda56649477c16f2bf72061a9aaa043ce5494b91d59e6fdfef","unstructured":"unresolved","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/media_type","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/media_type"]},
"group#79aa011a2914c7a8f2c9fcf4a752bb1954f115239edde846d52c05c4c834297e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[720,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"79aa011a2914c7a8f2c9fcf4a752bb1954f115239edde846d52c05c4c834297e","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/author_session_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/author_session_id"]},
"group#f7214a59adbb313f1fcf9ec9c044a4bf25a94dad390f8adf8fe664dc2e1cc4c6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"f7214a59adbb313f1fcf9ec9c044a4bf25a94dad390f8adf8fe664dc2e1cc4c6","unstructured":"no","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/updated_at","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/updated_at"]},
"group#78bdf98a2da3b2ff42dd8e4b6d1c7328d40a0460f62d7320bc2f652934094570":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[30,970],"pii":[910,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"78bdf98a2da3b2ff42dd8e4b6d1c7328d40a0460f62d7320bc2f652934094570","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/personal_namespace"]},
"group#6a4a6bbe2311580805c10cf8f610e4ce6672d831b3e0192d2d07d8896955f8a7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"identity_access","ip":[30,970],"pii":[880,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6a4a6bbe2311580805c10cf8f610e4ce6672d831b3e0192d2d07d8896955f8a7","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/personal_memory_namespace","method_result:resolve_context#/methods/resolve_context/returns/properties/personal_memory_namespace","method_result:select_context#/methods/select_context/returns/properties/personal_memory_namespace"]},
"group#fe5fea4780a6de6db429dd2bfda69a9bfaf7b028bc05e91fe73c97b56684a189":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe5fea4780a6de6db429dd2bfda69a9bfaf7b028bc05e91fe73c97b56684a189","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/recording_plugin","method_result:resolve_context#/methods/resolve_context/returns/properties/recording_plugin","method_result:select_context#/methods/select_context/returns/properties/recording_plugin"]},
"group#19529f34e168d72203b434e7d186929cc8cabd65a64f2d9f3413055c636ad35f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"19529f34e168d72203b434e7d186929cc8cabd65a64f2d9f3413055c636ad35f","unstructured":"no","targets":["state#/fields/available"]},
"group#526b732f0946d76566e8c3ff42ce51f01995edbac535cd0ef70185f0b993d693":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[30,970],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"526b732f0946d76566e8c3ff42ce51f01995edbac535cd0ef70185f0b993d693","unstructured":"no","targets":["method_input:accept_invite#/methods/accept_invite/args"]},
"group#bbfcca00223570ed19e0c975676bc16cd6900cc555c1016ad2d6cdf3dc16bf2f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bbfcca00223570ed19e0c975676bc16cd6900cc555c1016ad2d6cdf3dc16bf2f","unstructured":"no","targets":["method_input:accept_invite#/methods/accept_invite/args/additionalProperties"]},
"group#58e60f0fd130cdc097b25ec09d89804658fee7accd4170fcbcd19e2e5a16a3e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"identity_access","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58e60f0fd130cdc097b25ec09d89804658fee7accd4170fcbcd19e2e5a16a3e9","unstructured":"yes","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/invitation_id"]},
"group#68ebe4135b9560dc51014d3140fded90987cac4dead4eda6d1a6fcea8878c216":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"68ebe4135b9560dc51014d3140fded90987cac4dead4eda6d1a6fcea8878c216","unstructured":"yes","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/project_id"]},
"group#b8b05107bb606d9dd7e6914950ecdea3eeb47f5cd1f12da9f3643d798c95101b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[70,930],"pii":[510,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b8b05107bb606d9dd7e6914950ecdea3eeb47f5cd1f12da9f3643d798c95101b","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns"]},
"group#cd841ab54a79459ef162e60c561bc13e26bd7629c849c3ff70517f54255574ae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[90,910],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd841ab54a79459ef162e60c561bc13e26bd7629c849c3ff70517f54255574ae","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project","method_result:create#/methods/create/returns/$defs/Project","method_result:get#/methods/get/returns/$defs/Project","method_result:invite#/methods/invite/returns/$defs/Project","method_result:list#/methods/list/returns/$defs/Project","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project","method_result:select_agent#/methods/select_agent/returns/$defs/Project"]},
"group#277b4d27d9b492abf73e90904834bb49779d40eff3a3fd1e43880b45e6d8c29b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"277b4d27d9b492abf73e90904834bb49779d40eff3a3fd1e43880b45e6d8c29b","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents/items","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents/items","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents/items","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents/items"]},
"group#cd29178182ecd42fa770abcc6896ecdb3676f9c6d39e021284095b0021d7a96b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"identity_access","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"cd29178182ecd42fa770abcc6896ecdb3676f9c6d39e021284095b0021d7a96b","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling/items","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling/items"]},
"group#90523c25be2debef2aa153cf6eee46e79e055382777260143ef797973c509537":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[30,980],"pii":[800,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90523c25be2debef2aa153cf6eee46e79e055382777260143ef797973c509537","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations/items","method_result:create#/methods/create/returns/$defs/Project/properties/invitations/items","method_result:get#/methods/get/returns/$defs/Project/properties/invitations/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations/items","method_result:list#/methods/list/returns/$defs/Project/properties/invitations/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations/items"]},
"group#9081d4fcec6cc4679d3c693bd2a8c04b75494dbde62bfc5b48ee0851d753a647":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_155","chunk_sha256":"962a2ee24b994cc6db4f5c61ff00241314f7af52e0a578114664ce16087cc462","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":500,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"9081d4fcec6cc4679d3c693bd2a8c04b75494dbde62bfc5b48ee0851d753a647","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members/items","method_result:create#/methods/create/returns/$defs/Project/properties/members/items","method_result:get#/methods/get/returns/$defs/Project/properties/members/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/members/items","method_result:list#/methods/list/returns/$defs/Project/properties/members/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members/items"]},
"group#6f679302ea1585fd3aac451929361209b5b2b909e26a0bd44fc0209bd9698649":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[20,980],"pii":[760,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f679302ea1585fd3aac451929361209b5b2b909e26a0bd44fc0209bd9698649","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation","method_result:create#/methods/create/returns/$defs/ProjectInvitation","method_result:get#/methods/get/returns/$defs/ProjectInvitation","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation","method_result:list#/methods/list/returns/$defs/ProjectInvitation","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation"]},
"group#6f17b92251e87dc0dee095e29bb103403f90fca569668f6b500762b6acd78084":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[20,980],"pii":[1150,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"6f17b92251e87dc0dee095e29bb103403f90fca569668f6b500762b6acd78084","unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember","method_result:create#/methods/create/returns/$defs/ProjectMember","method_result:get#/methods/get/returns/$defs/ProjectMember","method_result:invite#/methods/invite/returns/$defs/ProjectMember","method_result:list#/methods/list/returns/$defs/ProjectMember","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember"]},
"group#019e064527331d159b5a3c7812fd371278e3d90a4fd80bef7230255370d2133a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[30,970],"pii":[670,450]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"019e064527331d159b5a3c7812fd371278e3d90a4fd80bef7230255370d2133a","unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/additionalProperties","method_result:create#/methods/create/returns/$defs/ProjectMember/additionalProperties","method_result:get#/methods/get/returns/$defs/ProjectMember/additionalProperties","method_result:invite#/methods/invite/returns/$defs/ProjectMember/additionalProperties","method_result:list#/methods/list/returns/$defs/ProjectMember/additionalProperties","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/additionalProperties","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/additionalProperties"]},
"group#2212217dbb93fe5bb62b24458e5132a7f028eadeef51e1831f8e02a09ea88511":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"identity_access","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2212217dbb93fe5bb62b24458e5132a7f028eadeef51e1831f8e02a09ea88511","unstructured":"yes","targets":["method_input:invite#/methods/invite/args/$defs/ProjectRole","method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectRole","method_result:create#/methods/create/returns/$defs/ProjectRole","method_result:get#/methods/get/returns/$defs/ProjectRole","method_result:invite#/methods/invite/returns/$defs/ProjectRole","method_result:list#/methods/list/returns/$defs/ProjectRole","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectRole","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectRole"]},
"group#b9f887ab3e7e174f6bea2a7052abf190e91a799c1b3a41c834cb85916d9fbb95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"b9f887ab3e7e174f6bea2a7052abf190e91a799c1b3a41c834cb85916d9fbb95","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectStatus","method_result:create#/methods/create/returns/$defs/ProjectStatus","method_result:get#/methods/get/returns/$defs/ProjectStatus","method_result:invite#/methods/invite/returns/$defs/ProjectStatus","method_result:list#/methods/list/returns/$defs/ProjectStatus","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectStatus","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectStatus"]},
"group#33003567d70dbe1a15a47fcfbd73008fdc4125b066a77911a9bb122b40bf2008":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[70,930],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"33003567d70dbe1a15a47fcfbd73008fdc4125b066a77911a9bb122b40bf2008","unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/properties/project"]},
"group#3be29164ca176eb6a69dcebde7cbfda57eed6dc3ce38b2e890cfe61e1ac86ebe":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[70,940],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3be29164ca176eb6a69dcebde7cbfda57eed6dc3ce38b2e890cfe61e1ac86ebe","unstructured":"no","targets":["method_input:create#/methods/create/args"]},
"group#87a9016b7a8df86ef5f8d5d4c42c4ff4e11dca059bbf8d555fce4515d8b48270":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"87a9016b7a8df86ef5f8d5d4c42c4ff4e11dca059bbf8d555fce4515d8b48270","unstructured":"no","targets":["method_input:create#/methods/create/args/additionalProperties"]},
"group#4fea88d4637042154f8f6fa4f6a927118207f153377d656f727a6fd5f5ced8d5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"identity_access","ip":[20,990],"pii":[270,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4fea88d4637042154f8f6fa4f6a927118207f153377d656f727a6fd5f5ced8d5","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/allowed_agents"]},
"group#777820c235f58d4847c585b59adcebcf195c2a763fb5f752a7919d4c70aa770a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[10,990],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"777820c235f58d4847c585b59adcebcf195c2a763fb5f752a7919d4c70aa770a","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/allowed_agents/items"]},
"group#843e4afe0fe969d0bc1c5c192c6538d22f0be43a8990f07ebd3f57434e88e339":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"843e4afe0fe969d0bc1c5c192c6538d22f0be43a8990f07ebd3f57434e88e339","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/capability_ceiling"]},
"group#0d298a3d14d9ceefc5db09500298fcbec5398df0b1ddf441f7b87423e18ac620":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0d298a3d14d9ceefc5db09500298fcbec5398df0b1ddf441f7b87423e18ac620","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/capability_ceiling/items"]},
"group#655323689df80a89570725ec5e9e202b2a596ae517cc4c32ba39c8ad556f03b7":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"655323689df80a89570725ec5e9e202b2a596ae517cc4c32ba39c8ad556f03b7","unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/title"]},
"group#0122860df076713f97bb600d23296e292d46b55e2468545e343a804ab4743bbe":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[50,960],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0122860df076713f97bb600d23296e292d46b55e2468545e343a804ab4743bbe","unstructured":"unresolved","targets":["method_result:create#/methods/create/returns"]},
"group#cb2419f9c889a0edda342d0afc90b332c0538b603855adc45052eb69136f4a11":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[60,940],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"cb2419f9c889a0edda342d0afc90b332c0538b603855adc45052eb69136f4a11","unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/project"]},
"group#2a96751487aad55aecd88f28ef2be973d48b3ecbbe98e929f065aa3ae852fbb0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2a96751487aad55aecd88f28ef2be973d48b3ecbbe98e929f065aa3ae852fbb0","unstructured":"unresolved","targets":["method_input:get#/methods/get/args"]},
"group#12c539454052eddc39b3077b447750e37be13a4d5c3dfeb43ea9c34e24d7d1ff":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12c539454052eddc39b3077b447750e37be13a4d5c3dfeb43ea9c34e24d7d1ff","unstructured":"no","targets":["method_input:get#/methods/get/args/additionalProperties"]},
"group#0fb227af1f7adb4f2be281bc98a35baad8a9d291f7e410824e1ccd84129a18ed":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0fb227af1f7adb4f2be281bc98a35baad8a9d291f7e410824e1ccd84129a18ed","unstructured":"yes","targets":["method_input:get#/methods/get/args/properties/project_id"]},
"group#914f32293905581b8cb33e8069b5456f151877397bd4037eeb0692a5b23cca20":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[60,950],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"914f32293905581b8cb33e8069b5456f151877397bd4037eeb0692a5b23cca20","unstructured":"yes","targets":["method_result:get#/methods/get/returns"]},
"group#89c9c23796148cc71a065f625a1b32f0db8dd176f2ed83df7e7511d997a29b5d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[60,940],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"89c9c23796148cc71a065f625a1b32f0db8dd176f2ed83df7e7511d997a29b5d","unstructured":"yes","targets":["method_result:get#/methods/get/returns/properties/project"]},
"group#8c7a97f42f56d88ad5a28c8f9b2f89584f70c71f6bc9fc7e6e34283027fff1e9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8c7a97f42f56d88ad5a28c8f9b2f89584f70c71f6bc9fc7e6e34283027fff1e9","unstructured":"no","targets":["method_input:get_context#/methods/get_context/args"]},
"group#f208bb966e66f1b0385789d3ae3487065ad67fe4ec0490ded32cc9bad7defdd2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f208bb966e66f1b0385789d3ae3487065ad67fe4ec0490ded32cc9bad7defdd2","unstructured":"no","targets":["method_input:get_context#/methods/get_context/args/additionalProperties"]},
"group#0c41b8a618e555bcd1308d3c625f715b3599b5813dbcd708568b0de5c79b77e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[70,950],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c41b8a618e555bcd1308d3c625f715b3599b5813dbcd708568b0de5c79b77e6","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns"]},
"group#97c5dc90e627539a5ec0ba0bcc0a9456a3e641526d75a9c158d48c1efa437899":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[20,980],"pii":[300,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"97c5dc90e627539a5ec0ba0bcc0a9456a3e641526d75a9c158d48c1efa437899","unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope"]},
"group#3612b28fe997b528a60c20b4123881ada905dc46061512bcf1e9fc3ea790c604":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[590,410]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"3612b28fe997b528a60c20b4123881ada905dc46061512bcf1e9fc3ea790c604","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/0"]},
"group#a3d9793d262b6a246422b6dc7c4495f2d9350445b62de1ee517405ad8864bfe7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[100,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a3d9793d262b6a246422b6dc7c4495f2d9350445b62de1ee517405ad8864bfe7","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/1"]},
"group#6abe40282a13891d0395c171d382a5803c2e171963bb9ba34992cf35e26723ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[70,940],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6abe40282a13891d0395c171d382a5803c2e171963bb9ba34992cf35e26723ab","unstructured":"unresolved","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode","method_input:select_context#/methods/select_context/args/$defs/ChatMode","method_result:get_context#/methods/get_context/returns/$defs/ChatMode","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode","method_result:select_context#/methods/select_context/returns/$defs/ChatMode"]},
"group#3b194ddfc1aa3a2c578d100d02516c7b02918c68a53c75759dcddeed0f31af4a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[60,940],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3b194ddfc1aa3a2c578d100d02516c7b02918c68a53c75759dcddeed0f31af4a","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/0","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/0","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/0"]},
"group#39d25e8a4fc6dd1d02dbc3280590dd5069a0e83d14d832407373940b7ec25d5b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[50,960],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"39d25e8a4fc6dd1d02dbc3280590dd5069a0e83d14d832407373940b7ec25d5b","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/1","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/1","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/1"]},
"group#a803f69a0c2024840547a360c589021b212cf6db35cdfca9581f51967ad95795":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[90,910],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a803f69a0c2024840547a360c589021b212cf6db35cdfca9581f51967ad95795","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/2","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/2","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/2","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/2","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/2"]},
"group#57c398f26756ffbd0e9b18c2b4f6598284adddb596dba1e8ed16e63ae5f7e6a1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[70,940],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57c398f26756ffbd0e9b18c2b4f6598284adddb596dba1e8ed16e63ae5f7e6a1","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/3","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/3","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/3","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/3","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/3"]},
"group#9277086e8444c93c3a0f697b10cd54dfdfa6438da77c66ea47f78a4e15d53472":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[20,980],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9277086e8444c93c3a0f697b10cd54dfdfa6438da77c66ea47f78a4e15d53472","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents"]},
"group#12dd7a59a2716d107ab5648dda74f19d69a718752de02ea62365567752067540":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[20,980],"pii":[350,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"12dd7a59a2716d107ab5648dda74f19d69a718752de02ea62365567752067540","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents/items"]},
"group#2ea0045a33b4258d755bbba9754b786f19c25b91a3a6fda04c19f46588ea063a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[40,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ea0045a33b4258d755bbba9754b786f19c25b91a3a6fda04c19f46588ea063a","unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes"]},
"group#839965c13e96c99daca6b6a49a5573979d46b1120cc7de497fac2cbbfadb5b88":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[40,960],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"839965c13e96c99daca6b6a49a5573979d46b1120cc7de497fac2cbbfadb5b88","unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes/items"]},
"group#274a9cd5885b4acc74724d9266fa36cae291a991b997d29dc4b0cca0949eb31c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[20,990],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"274a9cd5885b4acc74724d9266fa36cae291a991b997d29dc4b0cca0949eb31c","unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/authority_scope"]},
"group#cc121273e7e0bb449100976ef4a49d45d7f5cff02641e9a79509c703ff3ba15d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc121273e7e0bb449100976ef4a49d45d7f5cff02641e9a79509c703ff3ba15d","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities"]},
"group#84b4388b405aa47bd0798fe23e5a9a232f812a7febe87949dbd1c954c18676af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"84b4388b405aa47bd0798fe23e5a9a232f812a7febe87949dbd1c954c18676af","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities/items"]},
"group#04084357aa4306c684e0c05164c982dfc856052dbd5d9186e931e1213927106e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[40,960],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"04084357aa4306c684e0c05164c982dfc856052dbd5d9186e931e1213927106e","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/memory_namespace"]},
"group#46c1069d0723a4d4dd252899ee6d8287bc3a09a2f34e406677e68d919fef0b53":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"46c1069d0723a4d4dd252899ee6d8287bc3a09a2f34e406677e68d919fef0b53","unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/mode"]},
"group#7d969b103a629f20f7254a681ed64cacd147630229d27fb87498d1b069b56366":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[1290,350]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"7d969b103a629f20f7254a681ed64cacd147630229d27fb87498d1b069b56366","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/principal_id"]},
"group#f9311896453360197dda3d6555a71ededd65b1ba5a890c29ae83deca3e0e6787":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"f9311896453360197dda3d6555a71ededd65b1ba5a890c29ae83deca3e0e6787","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/project_id"]},
"group#c1195133a17bde4eda4244fa257e7bb6ef96c4a660664621684de8fd130825c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c1195133a17bde4eda4244fa257e7bb6ef96c4a660664621684de8fd130825c8","unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/read_only"]},
"group#dbddaeb10c7576a1404adb7f4f2e45f0b84366946dae78223edff8c8b5c3e3b0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbddaeb10c7576a1404adb7f4f2e45f0b84366946dae78223edff8c8b5c3e3b0","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/selected_agent"]},
"group#ea9b02625a77fe8e8ee054eabc05a7d8141a385490c76c0fc9636ccaa368db04":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea9b02625a77fe8e8ee054eabc05a7d8141a385490c76c0fc9636ccaa368db04","unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/session_id"]},
"group#e0cfccf43957d5d02feb77bcc1b62eef6c6484d4d6bf9f646980ed0a2c8e14aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[250,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e0cfccf43957d5d02feb77bcc1b62eef6c6484d4d6bf9f646980ed0a2c8e14aa","unstructured":"unresolved","targets":["method_input:invite#/methods/invite/args"]},
"group#af8a90eecd7231a439582a01761d805fddafbb1828592b139adca71adb4afe41":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"af8a90eecd7231a439582a01761d805fddafbb1828592b139adca71adb4afe41","unstructured":"no","targets":["method_input:invite#/methods/invite/args/additionalProperties"]},
"group#8013ee8668417774d568c8a4509dc1622fd4563c8e598634c258ea2cb4b8a2c9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,1000],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8013ee8668417774d568c8a4509dc1622fd4563c8e598634c258ea2cb4b8a2c9","unstructured":"yes","targets":["method_input:invite#/methods/invite/args/properties/invited_session_id"]},
"group#d6ad485e8d148118d1174557eb0efc05c58a67e54b656d44052d44016901ae6f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"identity_access","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"d6ad485e8d148118d1174557eb0efc05c58a67e54b656d44052d44016901ae6f","unstructured":"yes","targets":["method_input:invite#/methods/invite/args/properties/project_id"]},
"group#a31d7228b6cb8e1fad54d88f4ac7252c9229844223a3b13a30ded54c69917b5d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"a31d7228b6cb8e1fad54d88f4ac7252c9229844223a3b13a30ded54c69917b5d","unstructured":"unresolved","targets":["method_input:invite#/methods/invite/args/properties/role"]},
"group#4fc56f4cf906864241bd4abd7dd9ae78cb78955f8c256ce55ae53893448af234":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5224","chunk_sha256":"c2a6b879c7bd2211847be3c98b58922e94cbb2347a7cebfcea5d1aaa99f771fe","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"4fc56f4cf906864241bd4abd7dd9ae78cb78955f8c256ce55ae53893448af234","unstructured":"no","targets":["method_input:invite#/methods/invite/args/properties/ttl_seconds"]},
"group#bc82c6dc0f430fadf5aaacb1fafd0c5288a9acf84ae7b966f88a24019fd13f44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[10,990],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bc82c6dc0f430fadf5aaacb1fafd0c5288a9acf84ae7b966f88a24019fd13f44","unstructured":"yes","targets":["method_result:invite#/methods/invite/returns"]},
"group#1b3e7de1b1c486690a06a7b624eb176e106046d50f95885cdd6a7431b6af3882":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[50,960],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1b3e7de1b1c486690a06a7b624eb176e106046d50f95885cdd6a7431b6af3882","unstructured":"yes","targets":["method_result:invite#/methods/invite/returns/properties/project"]},
"group#2d710de7de6ed9140e245f5150177c9a5e8ae6d7acf567a305638f298f4b567c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2d710de7de6ed9140e245f5150177c9a5e8ae6d7acf567a305638f298f4b567c","unstructured":"unresolved","targets":["method_input:list#/methods/list/args"]},
"group#580c09c3c88694b4ab6fa8fcf42263ab800bd6c9f418b3674d3a16dae74b9ba6":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"580c09c3c88694b4ab6fa8fcf42263ab800bd6c9f418b3674d3a16dae74b9ba6","unstructured":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
"group#8d75efd07e20ae7f8725c02e4fc9214be6f9b0f680677393e4c3739474fee105":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[40,970],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8d75efd07e20ae7f8725c02e4fc9214be6f9b0f680677393e4c3739474fee105","unstructured":"yes","targets":["method_result:list#/methods/list/returns"]},
"group#e6a304d40d239ba08c1b752ca800377fb43f999c543b80f8c8905ca707b3e7a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[60,940],"pii":[210,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e6a304d40d239ba08c1b752ca800377fb43f999c543b80f8c8905ca707b3e7a2","unstructured":"yes","targets":["method_result:list#/methods/list/returns/properties/projects"]},
"group#9424823ab66695f8061f376bb81976537f76ad158f881141130882285cbd336a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[30,970],"pii":[230,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9424823ab66695f8061f376bb81976537f76ad158f881141130882285cbd336a","unstructured":"yes","targets":["method_result:list#/methods/list/returns/properties/projects/items"]},
"group#6fc4148f1a147c52588030ac634ea7c38961c994b4cd2541d5f32ac2eed1a79b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[30,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6fc4148f1a147c52588030ac634ea7c38961c994b4cd2541d5f32ac2eed1a79b","unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args"]},
"group#3c4fb3a3a4ceb19fdada01e7751811544cbf99860a026e9a24ffcec9590e521a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3c4fb3a3a4ceb19fdada01e7751811544cbf99860a026e9a24ffcec9590e521a","unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/$defs/ProjectCollection","method_input:put_document#/methods/put_document/args/$defs/ProjectCollection","method_result:list_documents#/methods/list_documents/returns/$defs/ProjectCollection","method_result:put_document#/methods/put_document/returns/$defs/ProjectCollection"]},
"group#0e8c98b71456a1d4b4ba890c93807373ee7f1a0380f1ec028c3dd58af9f7a149":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0e8c98b71456a1d4b4ba890c93807373ee7f1a0380f1ec028c3dd58af9f7a149","unstructured":"no","targets":["method_input:list_documents#/methods/list_documents/args/additionalProperties"]},
"group#ea81eb71492aec264017b91e296571e1b9da5e9a591ea4d8024cc6407f30095c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ea81eb71492aec264017b91e296571e1b9da5e9a591ea4d8024cc6407f30095c","unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/properties/collection"]},
"group#267fc7a7f60c049acbaad8f477f0de470012876ba5638c49ae2fa55e97ec17ce":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"267fc7a7f60c049acbaad8f477f0de470012876ba5638c49ae2fa55e97ec17ce","unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/properties/project_id"]},
"group#15bbe1df9eb71eea130815f10e4849f4394f110eb7d10e2475e10ab891c9626c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[50,950],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"15bbe1df9eb71eea130815f10e4849f4394f110eb7d10e2475e10ab891c9626c","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns"]},
"group#d0b872ef252372a75ced3dec5ee8ad447d5d266c043234f88ab44c647cea77b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[110,890],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d0b872ef252372a75ced3dec5ee8ad447d5d266c043234f88ab44c647cea77b7","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument"]},
"group#49ad2184da936902baadf9c168a0501608ef79d0d2a1ee778f760efb17dbef3b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[70,940],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"49ad2184da936902baadf9c168a0501608ef79d0d2a1ee778f760efb17dbef3b","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents"]},
"group#c3a874c3c195ebd7f85a10a786e34450ecdcbe227ac10ee61a497fb285bf9e61":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[50,960],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c3a874c3c195ebd7f85a10a786e34450ecdcbe227ac10ee61a497fb285bf9e61","unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents/items"]},
"group#c87169dd15833849fcaf99632276328ee2346499d9a2ada2d255ac710b5902b8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[80,920],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c87169dd15833849fcaf99632276328ee2346499d9a2ada2d255ac710b5902b8","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args"]},
"group#1d2c06bad51e9a2cd5859d714ae59927f62606ecc85761c7ba74d13c91dbcb41":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[60,940],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d2c06bad51e9a2cd5859d714ae59927f62606ecc85761c7ba74d13c91dbcb41","unstructured":"no","targets":["method_input:put_document#/methods/put_document/args/additionalProperties"]},
"group#9759ada02818dabcf6a59df1ef741d880afe487ae49ef40878731a85d26f363f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9759ada02818dabcf6a59df1ef741d880afe487ae49ef40878731a85d26f363f","unstructured":"unresolved","targets":["method_input:put_document#/methods/put_document/args/properties/collection"]},
"group#22935b92813c9c61788ee7b928ebd74997f4c7982aa65e04dcccd55c49020f67":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"arbitrary_content","ip":[200,810],"pii":[570,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"22935b92813c9c61788ee7b928ebd74997f4c7982aa65e04dcccd55c49020f67","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/content"]},
"group#3a22427a60a554d73ba9590717a5e6e86eb5cd3cf667a6a9e37c6a82bb6ee71f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3a22427a60a554d73ba9590717a5e6e86eb5cd3cf667a6a9e37c6a82bb6ee71f","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/document_id"]},
"group#5e5895877dcd1a480ee1dd6393e35c638d219e99a67bfd87ad3f1b11b229e57e":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_395","chunk_sha256":"e40773e8f306609bc3942b314301faad1d0450540173c91e45cbf865a3288f6e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":790,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"5e5895877dcd1a480ee1dd6393e35c638d219e99a67bfd87ad3f1b11b229e57e","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/media_type"]},
"group#49e8d55628eae5d28f47768d0d0d2fd2bb880cf974b841370c7b0201fc2fe568":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"49e8d55628eae5d28f47768d0d0d2fd2bb880cf974b841370c7b0201fc2fe568","unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/project_id"]},
"group#296ce4592e153dae8aea832e3d78a1f861090762842015eb3a19993883ae393a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[70,930],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"296ce4592e153dae8aea832e3d78a1f861090762842015eb3a19993883ae393a","unstructured":"yes","targets":["method_result:put_document#/methods/put_document/returns"]},
"group#a6488f46de7eb59bd43ad95a00494ea7e9f9dc8d83e766c24b18e92d88735a7e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"arbitrary_content","ip":[110,890],"pii":[440,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a6488f46de7eb59bd43ad95a00494ea7e9f9dc8d83e766c24b18e92d88735a7e","unstructured":"yes","targets":["method_result:put_document#/methods/put_document/returns/properties/document"]},
"group#0bf91654e1355178ad9e340223164b0884d7e74f69b800efaa7543e02abdce03":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[30,970],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0bf91654e1355178ad9e340223164b0884d7e74f69b800efaa7543e02abdce03","unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args"]},
"group#a861365be5620ef685f0a35a3242bc5137218fc516f76cc912fb5616c685b907":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a861365be5620ef685f0a35a3242bc5137218fc516f76cc912fb5616c685b907","unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/additionalProperties"]},
"group#7add8f2e176b3fd9a4cc64ea4c97555437fd400d9d0421ce280d4ca49efe0de5":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7add8f2e176b3fd9a4cc64ea4c97555437fd400d9d0421ce280d4ca49efe0de5","unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/mode"]},
"group#615f2d2479380ca1a445f69b7a740fa6c2910146248e7ca0c894cfd41e6dc7bb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"615f2d2479380ca1a445f69b7a740fa6c2910146248e7ca0c894cfd41e6dc7bb","unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/project_id"]},
"group#31006ab380e5861cb1a29233441683ea26de727b88bc89d131aecc3b99637770":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[30,970],"pii":[560,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31006ab380e5861cb1a29233441683ea26de727b88bc89d131aecc3b99637770","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns"]},
"group#713bc84bc73d3bd56f7117d6d1a6b34402b835c54d7f06323ef460eb29a31697":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[480,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"713bc84bc73d3bd56f7117d6d1a6b34402b835c54d7f06323ef460eb29a31697","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents"]},
"group#e9d0a1038bb5a44a60c23746fce37d0e96da362051c06d0539134894d1a3400d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"identity_access","ip":[10,990],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9d0a1038bb5a44a60c23746fce37d0e96da362051c06d0539134894d1a3400d","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents/items"]},
"group#d98708b49da333b7dc89492e5ee118a05e52cf1e108808d07eed6e94eecf4aad":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"d98708b49da333b7dc89492e5ee118a05e52cf1e108808d07eed6e94eecf4aad","unstructured":"unresolved","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/authority_scope"]},
"group#6c22e4d6516544784e8046cd02800d98a8d8198cfc6b8573aadc8183320819e2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c22e4d6516544784e8046cd02800d98a8d8198cfc6b8573aadc8183320819e2","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities"]},
"group#b3ec11fc5110cbea2ff11d6ff02e693614b3b5232ab4edc477c4d9638e102122":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3ec11fc5110cbea2ff11d6ff02e693614b3b5232ab4edc477c4d9638e102122","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities/items"]},
"group#0204f057a031498a057a762618ba8f30ca2bea4182aa3b4a183cedebef706474":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[40,970],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0204f057a031498a057a762618ba8f30ca2bea4182aa3b4a183cedebef706474","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/memory_namespace"]},
"group#b18733cad3d10d032bc4bf5eb588cb42d3b97fac2494494c1f461d61a6630b20":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b18733cad3d10d032bc4bf5eb588cb42d3b97fac2494494c1f461d61a6630b20","unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/mode"]},
"group#64bd25b941e2c0fe07c7a5e23604ff95a6a49c2191dcec12a0f1018e9aca5cc0":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,1000],"pii":[1220,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"64bd25b941e2c0fe07c7a5e23604ff95a6a49c2191dcec12a0f1018e9aca5cc0","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/principal_id"]},
"group#9d8074155e5162048db151a7c5bc3014d4c25d98a6e4c9dfe4ff6ea866d2f1cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9d8074155e5162048db151a7c5bc3014d4c25d98a6e4c9dfe4ff6ea866d2f1cc","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/project_id"]},
"group#4a9e73786dfe18dd63d70a26d36ac426325f6eda9009f76986b36a45cc2a4b31":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1850","chunk_sha256":"0d8cae8c677b666767b984edd7e825d771b277a43d4249ab0ddffc05c79a9a27","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"4a9e73786dfe18dd63d70a26d36ac426325f6eda9009f76986b36a45cc2a4b31","unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/read_only"]},
"group#48264a85d36462c664d7fe8805dbb6c9d9e84edba2b888d23223e2799b0cee79":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"48264a85d36462c664d7fe8805dbb6c9d9e84edba2b888d23223e2799b0cee79","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/selected_agent"]},
"group#e8a95adf6c6132a2f186f995c7af1b9cecc6b187f6c36c8e70ea2092971ff05c":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2043","chunk_sha256":"3abcfc12c4a2bf6beb00cd9f651b9c7ff9e0341e55d2a458af77762c78697f5a","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e8a95adf6c6132a2f186f995c7af1b9cecc6b187f6c36c8e70ea2092971ff05c","unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/session_id"]},
"group#537fb927c8dcc30abc50fcf11bc379138a9a23412e94ca16490315428b4f0429":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[30,980],"pii":[560,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"537fb927c8dcc30abc50fcf11bc379138a9a23412e94ca16490315428b4f0429","unstructured":"unresolved","targets":["method_input:revoke_member#/methods/revoke_member/args"]},
"group#2ec7e27df69e2d608ff53147448c4b96ecb2835cec686bcc29ec69f74feac83d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2ec7e27df69e2d608ff53147448c4b96ecb2835cec686bcc29ec69f74feac83d","unstructured":"no","targets":["method_input:revoke_member#/methods/revoke_member/args/additionalProperties"]},
"group#80aa23e90309e6f159483df36619c9ee9bc10f11af5861be6d3138ce62caa518":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"80aa23e90309e6f159483df36619c9ee9bc10f11af5861be6d3138ce62caa518","unstructured":"yes","targets":["method_input:revoke_member#/methods/revoke_member/args/properties/project_id"]},
"group#f10821b49c52d2937fffb7f7525ca314a8ed3bb48e3ea357bff0bbf37cce2f08":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11572","chunk_sha256":"a6cd0bbe4a4d32ac77eaf3156fc1e9e76292cacecf65d251ca2a23bbd74a7256","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"f10821b49c52d2937fffb7f7525ca314a8ed3bb48e3ea357bff0bbf37cce2f08","unstructured":"yes","targets":["method_input:revoke_member#/methods/revoke_member/args/properties/session_id"]},
"group#03552d5536623809fd1672a21a37e5f69619e6392edfa0f865f588b47f59c736":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[50,950],"pii":[710,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"03552d5536623809fd1672a21a37e5f69619e6392edfa0f865f588b47f59c736","unstructured":"yes","targets":["method_result:revoke_member#/methods/revoke_member/returns"]},
"group#7b872080daaf72f28c880fa3e12dda1182d652c85e3aa3c50bdd5f8b4214e905":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[80,930],"pii":[210,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7b872080daaf72f28c880fa3e12dda1182d652c85e3aa3c50bdd5f8b4214e905","unstructured":"yes","targets":["method_result:revoke_member#/methods/revoke_member/returns/properties/project"]},
"group#42f6f5fc9060862c6a8e40838f91af154ac3832dd5aa92e9a9626ae5a305abee":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,970],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"42f6f5fc9060862c6a8e40838f91af154ac3832dd5aa92e9a9626ae5a305abee","unstructured":"unresolved","targets":["method_input:select_agent#/methods/select_agent/args"]},
"group#57d9f0c51be292a96fb53f23c17a312c2295815a838b62fae716de6f170c98da":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"57d9f0c51be292a96fb53f23c17a312c2295815a838b62fae716de6f170c98da","unstructured":"no","targets":["method_input:select_agent#/methods/select_agent/args/additionalProperties"]},
"group#d92ae59a0c0bc11349eae57995e28b4510451221a81ce465c25ddf7a65c21385":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d92ae59a0c0bc11349eae57995e28b4510451221a81ce465c25ddf7a65c21385","unstructured":"yes","targets":["method_input:select_agent#/methods/select_agent/args/properties/agent_id"]},
"group#8bbdca156fc24552786833c6acd8d4ff7729096c724ab31e708f6cd4b6eb1241":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"8bbdca156fc24552786833c6acd8d4ff7729096c724ab31e708f6cd4b6eb1241","unstructured":"yes","targets":["method_input:select_agent#/methods/select_agent/args/properties/project_id"]},
"group#8901c4b87196a7f3c19a186d7d83021fcf4c83e545fb11f219b7352b731583a4":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[110,900],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8901c4b87196a7f3c19a186d7d83021fcf4c83e545fb11f219b7352b731583a4","unstructured":"yes","targets":["method_result:select_agent#/methods/select_agent/returns"]},
"group#d06ae5b39c0b155e60cc272510f61998f49fa012876e83a5b4f625a39f9dab3e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[220,790],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d06ae5b39c0b155e60cc272510f61998f49fa012876e83a5b4f625a39f9dab3e","unstructured":"yes","targets":["method_result:select_agent#/methods/select_agent/returns/properties/project"]},
"group#6ae2c2e3849faf774869c55a8899306c9cdabb3bc6e698528ea9240364106185":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[60,940],"pii":[400,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6ae2c2e3849faf774869c55a8899306c9cdabb3bc6e698528ea9240364106185","unstructured":"unresolved","targets":["method_input:select_context#/methods/select_context/args"]},
"group#cc9b1a6dc7d92a924e7a73a36b3955a188777c8ce8032159a0150a53d1dc749c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[50,950],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cc9b1a6dc7d92a924e7a73a36b3955a188777c8ce8032159a0150a53d1dc749c","unstructured":"no","targets":["method_input:select_context#/methods/select_context/args/additionalProperties"]},
"group#4773f30bd6249ad6d42cf9ec0dab370956a3e849e19d4b759e7484f5b00a084f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4773f30bd6249ad6d42cf9ec0dab370956a3e849e19d4b759e7484f5b00a084f","unstructured":"no","targets":["method_input:select_context#/methods/select_context/args/properties/mode"]},
"group#862444249ce8e1cb51cf902965a80da15e0f7ca79240cd6eb6747ddec1ad8da3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[50,950],"pii":[790,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"862444249ce8e1cb51cf902965a80da15e0f7ca79240cd6eb6747ddec1ad8da3","unstructured":"yes","targets":["method_input:select_context#/methods/select_context/args/properties/personal_namespace"]},
"group#048f079a23b105ec5ff794626858dfdef29e2331951db435ccd8f6fc39a79839":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"048f079a23b105ec5ff794626858dfdef29e2331951db435ccd8f6fc39a79839","unstructured":"yes","targets":["method_input:select_context#/methods/select_context/args/properties/project_id"]},
"group#0a859c9bc613cc85b9a2248d653ad04b4524262ff3e6ce085676afe68a534f8b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[50,960],"pii":[470,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0a859c9bc613cc85b9a2248d653ad04b4524262ff3e6ce085676afe68a534f8b","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns"]},
"group#e4362070945ce8353ce531c04b590430b2a3ab0db0531d58eced6142e4f56f1c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[20,980],"pii":[370,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4362070945ce8353ce531c04b590430b2a3ab0db0531d58eced6142e4f56f1c","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents"]},
"group#4dee57f0b25ea56f4a3a2904f4968767ebfc5fe44934179ec9e94797f32163b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[30,980],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4dee57f0b25ea56f4a3a2904f4968767ebfc5fe44934179ec9e94797f32163b7","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents/items"]},
"group#324acf35a5fa550d5bdaf2f69e081ded83b6fca4f2700d832be04a6ff4f8b7bf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"324acf35a5fa550d5bdaf2f69e081ded83b6fca4f2700d832be04a6ff4f8b7bf","unstructured":"unresolved","targets":["method_result:select_context#/methods/select_context/returns/properties/authority_scope"]},
"group#2f5a158c6082e99e83a68cdb35737be7c0e5d19af1588306ea71027f72f4868d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2f5a158c6082e99e83a68cdb35737be7c0e5d19af1588306ea71027f72f4868d","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities"]},
"group#15d6d1c3f74e19bc172f3a88ce69c2019522fc4f39302363274344d454294c28":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15d6d1c3f74e19bc172f3a88ce69c2019522fc4f39302363274344d454294c28","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities/items"]},
"group#3cec384236907f9454d1aee5dcd919f517e43f911adde1a488e196bad3757735":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"application_component","ip":[50,950],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3cec384236907f9454d1aee5dcd919f517e43f911adde1a488e196bad3757735","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/memory_namespace"]},
"group#dd3c1e54b809b947b67271e9ae66d2be6bbc8b59a4da136252f18b3ddfb9dc9f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd3c1e54b809b947b67271e9ae66d2be6bbc8b59a4da136252f18b3ddfb9dc9f","unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/mode"]},
"group#3f0c26a832f37ddb6b9003c8bc5b22106e1ea8fcdbe5f7ae68c19d0fe6c34f30":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[1430,300]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"3f0c26a832f37ddb6b9003c8bc5b22106e1ea8fcdbe5f7ae68c19d0fe6c34f30","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/principal_id"]},
"group#c80189e5709042edc8f73f18780a11e0ed9d94aa910a89a410002920d04921aa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[30,970],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c80189e5709042edc8f73f18780a11e0ed9d94aa910a89a410002920d04921aa","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/project_id"]},
"group#389588afae59ea87a215a3f7367172c4bbb863b4d94a8a8be4f9d5e651508606":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1850","chunk_sha256":"0d8cae8c677b666767b984edd7e825d771b277a43d4249ab0ddffc05c79a9a27","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"389588afae59ea87a215a3f7367172c4bbb863b4d94a8a8be4f9d5e651508606","unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/read_only"]},
"group#fe1855c491bdabda5efeece27e58724e9a10b5ec091d8a7852b282321784354d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[60,940],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fe1855c491bdabda5efeece27e58724e9a10b5ec091d8a7852b282321784354d","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/selected_agent"]},
"group#552a18947d6051d271261e5e6683ac36e8d57ffa632263d8bb8b87121d7b2c84":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[20,990],"pii":[240,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"552a18947d6051d271261e5e6683ac36e8d57ffa632263d8bb8b87121d7b2c84","unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/session_id"]}
}"####,
    }
}
// End source-owned Jev field context.

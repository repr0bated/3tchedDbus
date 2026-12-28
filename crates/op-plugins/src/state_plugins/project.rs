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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[650,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef97db6eb262591150094e3bd4d760091ea99f29ab3317830fc5e2a195789328","st":[60,960,1],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_2148","chunk_sha256":"4dbbbab514bbb4028a2b262ef522d8896bbb4cd11d82f82a9744ed9fd4020ae8","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access","pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"79573e5793ec92b617d4500ae4436c1c5cb36394b4ccaf59ef9c6bd2e104989d","st":[47,780,3],"unstructured":"unresolved","semantic_type_hint":"permission_role"} */ pub role: ProjectRole,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProjectInvitation {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[0,1000],"pii":[100,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3eb9e4e5857b1b2b5df47f341c714120533bebbbc0ee5c7bacd95770bacab7cb","st":[57,840,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub invitation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[0,1000],"pii":[630,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eefd1c5cedc33843835716f800800d660064e4de6f4082b6c3d110f16056a76d","st":[60,1000,3],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub invited_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000],"pii":[670,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b698211fb552257f04b5efbfb01bd9ca4817e5ec1a9ae94739feb64358bd2877","st":[60,990,3],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub invited_by_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[10,1000],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eded8a382d9a266fe718bdd383b5b55b428012d1afecff2d61f95496b129b7c1","st":[47,780,3],"unstructured":"unresolved","semantic_type_hint":"permission_role"} */ pub role: ProjectRole,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[0,1000],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"18532af4aa0fec6959027774f302bd1816ba8ec433000c63d10e08f9d64709ab","st":[68,930,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Project {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3ab71979ab50effcf724d057ce4e85dd2978ce8de01e92e179bfee25154caab9","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub project_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"e9c9267a4b22e7f3155c625e902071f027fcc887e830630dab52e0b560b7c6e2","st":[66,910,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub title: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[0,1000],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81bcb96f32a77a3656871873630aa7d2e4c40d0fb0299aa2b1048c41676959ac","st":[60,980,3],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub owner_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0fcf375bdcfda7723e38d6aefc25365d980898be09fac13dea67ca550f83547","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub container_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd20ce3a1c472a1cd4b1ea037025a2666e865c87ec31fef67ba7fb4ddfa7e5d6","st":[64,960,1],"unstructured":"unresolved","semantic_type_hint":"status"} */ pub status: ProjectStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b2c01d191304fbeca19e4753201fddce1f6b398365111c2f843f206d59d0673","st":[22,990,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// D-Bus method dispatch owns the store mounted at /project in the container.
    pub persistence_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","ip":[10,990],"pii":[910,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a62a090372c8a675f4a7f0777dd9de3532a81ed993e7973ce1664539ea35116e","st":[3,890,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub members: Vec<ProjectMember>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[10,990],"pii":[780,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dcdfb2533646b30e657ac5593f59bab76b2b9d99fa347f5da97d4f4cf29e494e","st":[3,880,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub invitations: Vec<ProjectInvitation>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"eb4ad2d674f4a1f7f35b3a8445307c569ecce2500a4f9a5effd1aa6d40fecd84","st":[3,690,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Ceiling only: effective authority also intersects the caller's exact grants.
    pub capability_ceiling: BTreeSet<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"a58b1c83ebdb470ec84cf6d369a63291eccc03c407e94640f5ab54faf5139ddb","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub allowed_agents: BTreeSet<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07081daee96a75d365303a46f409636bb90a38b056f703a5bf2448732869c886","st":[57,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub selected_agent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"1c6048e552bb66e7d2f94134ba30789e7de2022df402501089ae8d896bae8da0","st":[68,940,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub created_at: i64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"structural_metadata","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7026c9148682016766eebe9726177dca31010821d71b00a9aba8e546c4a9a98e","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub document_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[70,930],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08979a55a7d2ddbd940d731dcc412e5f3a86c3a7d790da2ca64abb90154d57b5","st":[59,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub collection: ProjectCollection,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"arbitrary_content","ip":[260,740],"pii":[640,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1b623822300f5506c9dd03f255013d85f22d05df0c2df8749ab3fd11b032f9ab","st":[15,870,3],"unstructured":"yes","semantic_type_hint":"document_content"} */ pub content: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_36d24c008e4346f14cb901ba_structured-v3_0","chunk_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/API/trestle/core/models/file_content_type.md","version_id":"ver_36d24c008e4346f14cb901ba"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"609fc7083cafa1c5356e714eee8250ab60fa70ace681f40ebe33ce725e6757aa","st":[37,960,1],"unstructured":"unresolved","semantic_type_hint":"media_type"} */ pub media_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[720,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2514e0b50687cd95e2eff1557b2472fae3ad57cd38e869ae1557e0d7e77c441","st":[60,970,3],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub author_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d1cfc647831d3e3f3d457ff432359bebd82b44700f93a6c3819b5e65b025b0d6","st":[68,880,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub updated_at: i64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"50462ba57de7cce388d85f80c22528ee003a52c03b5e815cbb06f1c62ecc8963","st":[24,750,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ /// Personal mode only: a user-defined sub-namespace under the principal.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b40a73f277c26af626c58cbfacb9adefc13b0b8240e25dbd0ac693d158a4dce1","st":[24,750,3],"unstructured":"no","semantic_type_hint":"generic_identifier"} */ /// When ControlPlane is combined with personal memory (subsidiary
    /// container admin), this is the personal partition that may also be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal_memory_namespace: Option<String>,
    pub read_only: bool,
    pub effective_capabilities: BTreeSet<String>,
    pub allowed_agents: BTreeSet<String>,
    pub selected_agent: Option<String>,
    #[serde(default)]
    pub authority_scope: ChatAuthorityScope,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"bcf3a9443320e2c143b3526b75710893d8a40cabe23af1d1ce5b77d5ba2701cb","st":[57,750,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ /// `ctl_plane_chatbot` when this mode records reasoning episodes there.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"928755fc5fe035ab052736dacde4ae3c59bdea680076cd5e599d6b0317f49fcf","st":[35,700,3],"unstructured":"unresolved","semantic_type_hint":"map"} */ /// Labels from the same identity policy that admits each mode.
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
        annotations_json: r####"{
"group#ef97db6eb262591150094e3bd4d760091ea99f29ab3317830fc5e2a195789328":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[650,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ef97db6eb262591150094e3bd4d760091ea99f29ab3317830fc5e2a195789328","st":[60,960,1],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/session_id","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/session_id","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/session_id","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/session_id","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/session_id"]},
"group#79573e5793ec92b617d4500ae4436c1c5cb36394b4ccaf59ef9c6bd2e104989d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_2148","chunk_sha256":"4dbbbab514bbb4028a2b262ef522d8896bbb4cd11d82f82a9744ed9fd4020ae8","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access","pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"79573e5793ec92b617d4500ae4436c1c5cb36394b4ccaf59ef9c6bd2e104989d","st":[47,780,3],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/role","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/role","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/role","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/role"]},
"group#3eb9e4e5857b1b2b5df47f341c714120533bebbbc0ee5c7bacd95770bacab7cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[0,1000],"pii":[100,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3eb9e4e5857b1b2b5df47f341c714120533bebbbc0ee5c7bacd95770bacab7cb","st":[57,840,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invitation_id"]},
"group#eefd1c5cedc33843835716f800800d660064e4de6f4082b6c3d110f16056a76d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[0,1000],"pii":[630,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eefd1c5cedc33843835716f800800d660064e4de6f4082b6c3d110f16056a76d","st":[60,1000,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_session_id"]},
"group#b698211fb552257f04b5efbfb01bd9ca4817e5ec1a9ae94739feb64358bd2877":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000],"pii":[670,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b698211fb552257f04b5efbfb01bd9ca4817e5ec1a9ae94739feb64358bd2877","st":[60,990,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_by_session_id"]},
"group#eded8a382d9a266fe718bdd383b5b55b428012d1afecff2d61f95496b129b7c1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[10,1000],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eded8a382d9a266fe718bdd383b5b55b428012d1afecff2d61f95496b129b7c1","st":[47,780,3],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/role","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/role","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/role","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/role"]},
"group#18532af4aa0fec6959027774f302bd1816ba8ec433000c63d10e08f9d64709ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[0,1000],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"18532af4aa0fec6959027774f302bd1816ba8ec433000c63d10e08f9d64709ab","st":[68,930,3],"unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/expires_at","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/expires_at","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/expires_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/expires_at","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/expires_at"]},
"group#3ab71979ab50effcf724d057ce4e85dd2978ce8de01e92e179bfee25154caab9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"3ab71979ab50effcf724d057ce4e85dd2978ce8de01e92e179bfee25154caab9","st":[57,940,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/project_id","method_result:create#/methods/create/returns/$defs/Project/properties/project_id","method_result:get#/methods/get/returns/$defs/Project/properties/project_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/project_id","method_result:list#/methods/list/returns/$defs/Project/properties/project_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/project_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/project_id"]},
"group#e9c9267a4b22e7f3155c625e902071f027fcc887e830630dab52e0b560b7c6e2":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"e9c9267a4b22e7f3155c625e902071f027fcc887e830630dab52e0b560b7c6e2","st":[66,910,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/title","method_result:create#/methods/create/returns/$defs/Project/properties/title","method_result:get#/methods/get/returns/$defs/Project/properties/title","method_result:invite#/methods/invite/returns/$defs/Project/properties/title","method_result:list#/methods/list/returns/$defs/Project/properties/title","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/title","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/title"]},
"group#81bcb96f32a77a3656871873630aa7d2e4c40d0fb0299aa2b1048c41676959ac":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[0,1000],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"81bcb96f32a77a3656871873630aa7d2e4c40d0fb0299aa2b1048c41676959ac","st":[60,980,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/owner_session_id","method_result:create#/methods/create/returns/$defs/Project/properties/owner_session_id","method_result:get#/methods/get/returns/$defs/Project/properties/owner_session_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/owner_session_id","method_result:list#/methods/list/returns/$defs/Project/properties/owner_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/owner_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/owner_session_id"]},
"group#a0fcf375bdcfda7723e38d6aefc25365d980898be09fac13dea67ca550f83547":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0fcf375bdcfda7723e38d6aefc25365d980898be09fac13dea67ca550f83547","st":[57,920,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/container_id","method_result:create#/methods/create/returns/$defs/Project/properties/container_id","method_result:get#/methods/get/returns/$defs/Project/properties/container_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/container_id","method_result:list#/methods/list/returns/$defs/Project/properties/container_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/container_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/container_id"]},
"group#dd20ce3a1c472a1cd4b1ea037025a2666e865c87ec31fef67ba7fb4ddfa7e5d6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dd20ce3a1c472a1cd4b1ea037025a2666e865c87ec31fef67ba7fb4ddfa7e5d6","st":[64,960,1],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/status","method_result:create#/methods/create/returns/$defs/Project/properties/status","method_result:get#/methods/get/returns/$defs/Project/properties/status","method_result:invite#/methods/invite/returns/$defs/Project/properties/status","method_result:list#/methods/list/returns/$defs/Project/properties/status","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/status","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/status"]},
"group#2b2c01d191304fbeca19e4753201fddce1f6b398365111c2f843f206d59d0673":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2b2c01d191304fbeca19e4753201fddce1f6b398365111c2f843f206d59d0673","st":[22,990,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/persistence_path","method_result:create#/methods/create/returns/$defs/Project/properties/persistence_path","method_result:get#/methods/get/returns/$defs/Project/properties/persistence_path","method_result:invite#/methods/invite/returns/$defs/Project/properties/persistence_path","method_result:list#/methods/list/returns/$defs/Project/properties/persistence_path","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/persistence_path","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/persistence_path"]},
"group#a62a090372c8a675f4a7f0777dd9de3532a81ed993e7973ce1664539ea35116e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","ip":[10,990],"pii":[910,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a62a090372c8a675f4a7f0777dd9de3532a81ed993e7973ce1664539ea35116e","st":[3,890,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members","method_result:create#/methods/create/returns/$defs/Project/properties/members","method_result:get#/methods/get/returns/$defs/Project/properties/members","method_result:invite#/methods/invite/returns/$defs/Project/properties/members","method_result:list#/methods/list/returns/$defs/Project/properties/members","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members"]},
"group#dcdfb2533646b30e657ac5593f59bab76b2b9d99fa347f5da97d4f4cf29e494e":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[10,990],"pii":[780,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dcdfb2533646b30e657ac5593f59bab76b2b9d99fa347f5da97d4f4cf29e494e","st":[3,880,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations","method_result:create#/methods/create/returns/$defs/Project/properties/invitations","method_result:get#/methods/get/returns/$defs/Project/properties/invitations","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations","method_result:list#/methods/list/returns/$defs/Project/properties/invitations","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations"]},
"group#eb4ad2d674f4a1f7f35b3a8445307c569ecce2500a4f9a5effd1aa6d40fecd84":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"eb4ad2d674f4a1f7f35b3a8445307c569ecce2500a4f9a5effd1aa6d40fecd84","st":[3,690,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling"]},
"group#a58b1c83ebdb470ec84cf6d369a63291eccc03c407e94640f5ab54faf5139ddb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"a58b1c83ebdb470ec84cf6d369a63291eccc03c407e94640f5ab54faf5139ddb","st":[3,960,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents"]},
"group#07081daee96a75d365303a46f409636bb90a38b056f703a5bf2448732869c886":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"07081daee96a75d365303a46f409636bb90a38b056f703a5bf2448732869c886","st":[57,630,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/selected_agent","method_result:create#/methods/create/returns/$defs/Project/properties/selected_agent","method_result:get#/methods/get/returns/$defs/Project/properties/selected_agent","method_result:invite#/methods/invite/returns/$defs/Project/properties/selected_agent","method_result:list#/methods/list/returns/$defs/Project/properties/selected_agent","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/selected_agent","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/selected_agent"]},
"group#1c6048e552bb66e7d2f94134ba30789e7de2022df402501089ae8d896bae8da0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"1c6048e552bb66e7d2f94134ba30789e7de2022df402501089ae8d896bae8da0","st":[68,940,3],"unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/created_at","method_result:create#/methods/create/returns/$defs/Project/properties/created_at","method_result:get#/methods/get/returns/$defs/Project/properties/created_at","method_result:invite#/methods/invite/returns/$defs/Project/properties/created_at","method_result:list#/methods/list/returns/$defs/Project/properties/created_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/created_at","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/created_at"]},
"group#7026c9148682016766eebe9726177dca31010821d71b00a9aba8e546c4a9a98e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"structural_metadata","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"7026c9148682016766eebe9726177dca31010821d71b00a9aba8e546c4a9a98e","st":[57,930,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/document_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/document_id"]},
"group#08979a55a7d2ddbd940d731dcc412e5f3a86c3a7d790da2ca64abb90154d57b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[70,930],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08979a55a7d2ddbd940d731dcc412e5f3a86c3a7d790da2ca64abb90154d57b5","st":[59,530,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/collection","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/collection"]},
"group#1b623822300f5506c9dd03f255013d85f22d05df0c2df8749ab3fd11b032f9ab":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"arbitrary_content","ip":[260,740],"pii":[640,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"1b623822300f5506c9dd03f255013d85f22d05df0c2df8749ab3fd11b032f9ab","st":[15,870,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/content","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/content"]},
"group#609fc7083cafa1c5356e714eee8250ab60fa70ace681f40ebe33ce725e6757aa":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_36d24c008e4346f14cb901ba_structured-v3_0","chunk_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/API/trestle/core/models/file_content_type.md","version_id":"ver_36d24c008e4346f14cb901ba"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"609fc7083cafa1c5356e714eee8250ab60fa70ace681f40ebe33ce725e6757aa","st":[37,960,1],"unstructured":"unresolved","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/media_type","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/media_type"]},
"group#e2514e0b50687cd95e2eff1557b2472fae3ad57cd38e869ae1557e0d7e77c441":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[720,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e2514e0b50687cd95e2eff1557b2472fae3ad57cd38e869ae1557e0d7e77c441","st":[60,970,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/author_session_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/author_session_id"]},
"group#d1cfc647831d3e3f3d457ff432359bebd82b44700f93a6c3819b5e65b025b0d6":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"d1cfc647831d3e3f3d457ff432359bebd82b44700f93a6c3819b5e65b025b0d6","st":[68,880,3],"unstructured":"no","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/updated_at","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/updated_at"]},
"group#50462ba57de7cce388d85f80c22528ee003a52c03b5e815cbb06f1c62ecc8963":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"50462ba57de7cce388d85f80c22528ee003a52c03b5e815cbb06f1c62ecc8963","st":[24,750,3],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/personal_namespace"]},
"group#b40a73f277c26af626c58cbfacb9adefc13b0b8240e25dbd0ac693d158a4dce1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b40a73f277c26af626c58cbfacb9adefc13b0b8240e25dbd0ac693d158a4dce1","st":[24,750,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/personal_memory_namespace","method_result:resolve_context#/methods/resolve_context/returns/properties/personal_memory_namespace","method_result:select_context#/methods/select_context/returns/properties/personal_memory_namespace"]},
"group#bcf3a9443320e2c143b3526b75710893d8a40cabe23af1d1ce5b77d5ba2701cb":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"configuration","source_fingerprint":"bcf3a9443320e2c143b3526b75710893d8a40cabe23af1d1ce5b77d5ba2701cb","st":[57,750,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/recording_plugin","method_result:resolve_context#/methods/resolve_context/returns/properties/recording_plugin","method_result:select_context#/methods/select_context/returns/properties/recording_plugin"]},
"group#928755fc5fe035ab052736dacde4ae3c59bdea680076cd5e599d6b0317f49fcf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"928755fc5fe035ab052736dacde4ae3c59bdea680076cd5e599d6b0317f49fcf","st":[35,700,3],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/mode_labels"]},
"group#836bd135a1bc8cdc7a4bde8838e45d5b850ab61da04299415b5f58670f8db46b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"836bd135a1bc8cdc7a4bde8838e45d5b850ab61da04299415b5f58670f8db46b","st":[1,990,3],"unstructured":"no","targets":["state#/fields/available"]},
"group#7c8f31ade6c086dedd43e2f1aae5cb135b659992fd955fac8b8d47cd902595e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[30,970],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7c8f31ade6c086dedd43e2f1aae5cb135b659992fd955fac8b8d47cd902595e4","st":[65,1000,2],"unstructured":"no","targets":["method_input:accept_invite#/methods/accept_invite/args"]},
"group#c752a58b54b265ff9899e04c3fae3fb4229320b89fbf32e67ec5e86339b229b2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"c752a58b54b265ff9899e04c3fae3fb4229320b89fbf32e67ec5e86339b229b2","st":[58,1000,2],"unstructured":"no","targets":["method_input:accept_invite#/methods/accept_invite/args/additionalProperties"]},
"group#9c03ab4721be3c0bdcdaa7e0b431c7a224d09f7c4f6a629bcb21988613133c5f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"identity_access","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9c03ab4721be3c0bdcdaa7e0b431c7a224d09f7c4f6a629bcb21988613133c5f","st":[57,790,3],"unstructured":"yes","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/invitation_id"]},
"group#b28d839aa60f3699e3c7cf7ae27a71fee3fe0f8c33d87ef5826af0b3738aa021":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"b28d839aa60f3699e3c7cf7ae27a71fee3fe0f8c33d87ef5826af0b3738aa021","st":[57,930,3],"unstructured":"yes","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/project_id"]},
"group#fa7b9b1044aab13a920c24b223a529b04ebc4b1c86fa92b3b98cdb0b8ee27897":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[70,930],"pii":[510,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fa7b9b1044aab13a920c24b223a529b04ebc4b1c86fa92b3b98cdb0b8ee27897","st":[65,1000,2],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns"]},
"group#bedb0252ec6780b46578ff0f2ab3e78eb8e9b7d2eb780009836ef7bb35262b70":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[90,910],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bedb0252ec6780b46578ff0f2ab3e78eb8e9b7d2eb780009836ef7bb35262b70","st":[65,980,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project","method_result:create#/methods/create/returns/$defs/Project","method_result:get#/methods/get/returns/$defs/Project","method_result:invite#/methods/invite/returns/$defs/Project","method_result:list#/methods/list/returns/$defs/Project","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project","method_result:select_agent#/methods/select_agent/returns/$defs/Project"]},
"group#748f2ae9935b82a5a36456f02c5b0fcb6c32667cfab70e74ea83898fe660c0e1":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"748f2ae9935b82a5a36456f02c5b0fcb6c32667cfab70e74ea83898fe660c0e1","st":[24,350,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents/items","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents/items","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents/items","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents/items"]},
"group#74f72074eb51a61a81de35741b0cfc4dfd3e4d1c27cc21225fe36c5002f3235a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"identity_access","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"74f72074eb51a61a81de35741b0cfc4dfd3e4d1c27cc21225fe36c5002f3235a","st":[47,920,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling/items","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling/items"]},
"group#991fd8ecba846fe4bd43b90717e3b1f34b174f268b2d647d86b61cbcbf399504":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[30,980],"pii":[800,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"991fd8ecba846fe4bd43b90717e3b1f34b174f268b2d647d86b61cbcbf399504","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations/items","method_result:create#/methods/create/returns/$defs/Project/properties/invitations/items","method_result:get#/methods/get/returns/$defs/Project/properties/invitations/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations/items","method_result:list#/methods/list/returns/$defs/Project/properties/invitations/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations/items"]},
"group#0774cdc91431a2875836995cc2454ef2832dc2472afdf0c4277e3a5c0f8a6bbf":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_155","chunk_sha256":"962a2ee24b994cc6db4f5c61ff00241314f7af52e0a578114664ce16087cc462","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":500,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"0774cdc91431a2875836995cc2454ef2832dc2472afdf0c4277e3a5c0f8a6bbf","st":[59,1000,2],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members/items","method_result:create#/methods/create/returns/$defs/Project/properties/members/items","method_result:get#/methods/get/returns/$defs/Project/properties/members/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/members/items","method_result:list#/methods/list/returns/$defs/Project/properties/members/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members/items"]},
"group#c3cd8b0c13eb3d3d1bb80a069b82d355167a9c53e44e09df9177a864f74bba2d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[20,980],"pii":[760,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c3cd8b0c13eb3d3d1bb80a069b82d355167a9c53e44e09df9177a864f74bba2d","st":[65,980,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation","method_result:create#/methods/create/returns/$defs/ProjectInvitation","method_result:get#/methods/get/returns/$defs/ProjectInvitation","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation","method_result:list#/methods/list/returns/$defs/ProjectInvitation","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation"]},
"group#06be4709fe49e78e3858dafcfda6eddfd91a43c4a6eac2b15e8ad5516a29eccc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[20,980],"pii":[1150,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"06be4709fe49e78e3858dafcfda6eddfd91a43c4a6eac2b15e8ad5516a29eccc","st":[65,1000,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember","method_result:create#/methods/create/returns/$defs/ProjectMember","method_result:get#/methods/get/returns/$defs/ProjectMember","method_result:invite#/methods/invite/returns/$defs/ProjectMember","method_result:list#/methods/list/returns/$defs/ProjectMember","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember"]},
"group#28efcb068f8a408d021c323a032328e99db6223547c23e6aca2f4b2127ad36b2":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[30,970],"pii":[670,450]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28efcb068f8a408d021c323a032328e99db6223547c23e6aca2f4b2127ad36b2","st":[58,1000,2],"unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/additionalProperties","method_result:create#/methods/create/returns/$defs/ProjectMember/additionalProperties","method_result:get#/methods/get/returns/$defs/ProjectMember/additionalProperties","method_result:invite#/methods/invite/returns/$defs/ProjectMember/additionalProperties","method_result:list#/methods/list/returns/$defs/ProjectMember/additionalProperties","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/additionalProperties","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/additionalProperties"]},
"group#4d6f2c04cc5a1f66512f1ee80699c395b81eac4b103bc3b59d787ab718fc0b42":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"identity_access","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4d6f2c04cc5a1f66512f1ee80699c395b81eac4b103bc3b59d787ab718fc0b42","st":[47,980,3],"unstructured":"yes","targets":["method_input:invite#/methods/invite/args/$defs/ProjectRole","method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectRole","method_result:create#/methods/create/returns/$defs/ProjectRole","method_result:get#/methods/get/returns/$defs/ProjectRole","method_result:invite#/methods/invite/returns/$defs/ProjectRole","method_result:list#/methods/list/returns/$defs/ProjectRole","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectRole","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectRole"]},
"group#6244e0bc23bd296d3a7bc8351642168bee1f8c1397908a9d05dc1474acd840b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"6244e0bc23bd296d3a7bc8351642168bee1f8c1397908a9d05dc1474acd840b5","st":[64,960,3],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectStatus","method_result:create#/methods/create/returns/$defs/ProjectStatus","method_result:get#/methods/get/returns/$defs/ProjectStatus","method_result:invite#/methods/invite/returns/$defs/ProjectStatus","method_result:list#/methods/list/returns/$defs/ProjectStatus","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectStatus","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectStatus"]},
"group#a387bd5324b4dce7b6ec3df216173bbfc6c58236b52c5b8550f5907a743c8e26":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[70,930],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"a387bd5324b4dce7b6ec3df216173bbfc6c58236b52c5b8550f5907a743c8e26","st":[59,580,3],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/properties/project"]},
"group#0ff4b843ce6c0e9427ec7924ce3a92b0088a9a2e3629639406a2d0e4dd598008":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[70,940],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0ff4b843ce6c0e9427ec7924ce3a92b0088a9a2e3629639406a2d0e4dd598008","st":[65,1000,2],"unstructured":"no","targets":["method_input:create#/methods/create/args"]},
"group#245687aeefc9e6e41224b09b3ab23e22e1a9abaccfdc9d49732c53d42a817c89":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"245687aeefc9e6e41224b09b3ab23e22e1a9abaccfdc9d49732c53d42a817c89","st":[58,1000,2],"unstructured":"no","targets":["method_input:create#/methods/create/args/additionalProperties"]},
"group#a17d92c9260acdd83608384a6c0305db6391c7e2481e97a196123cfb05694409":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"identity_access","ip":[20,990],"pii":[270,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a17d92c9260acdd83608384a6c0305db6391c7e2481e97a196123cfb05694409","st":[3,980,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/allowed_agents"]},
"group#634d57dc6ca992463cc07e0b868e92b150d9d4fac18b02683ce5eb7c672d4dab":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[10,990],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"634d57dc6ca992463cc07e0b868e92b150d9d4fac18b02683ce5eb7c672d4dab","st":[24,420,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/allowed_agents/items"]},
"group#f4667e0f2f85e1d43aec28f1e452108128a1aca74b8d15bc854d7fbe63f39c8a":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f4667e0f2f85e1d43aec28f1e452108128a1aca74b8d15bc854d7fbe63f39c8a","st":[3,860,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/capability_ceiling"]},
"group#917f7337693960513c3456e9f594a477c294bb36e16f484128132f4168e821e3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"917f7337693960513c3456e9f594a477c294bb36e16f484128132f4168e821e3","st":[47,680,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/capability_ceiling/items"]},
"group#fa9f5b3dc5949bde07a1849e297f578dee0b981b114abe4b6999e9127a75d6a2":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"fa9f5b3dc5949bde07a1849e297f578dee0b981b114abe4b6999e9127a75d6a2","st":[66,900,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/title"]},
"group#1be74802aa04e4004bd2ed0541823496610cf9ac7d6a109d24576e64cfcccaa0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[50,960],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"1be74802aa04e4004bd2ed0541823496610cf9ac7d6a109d24576e64cfcccaa0","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create#/methods/create/returns"]},
"group#68dcf09d3702b8182ebee0700c47aa5182a92eacc8a105d02aad4ef3fb5ca88c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[60,940],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"68dcf09d3702b8182ebee0700c47aa5182a92eacc8a105d02aad4ef3fb5ca88c","st":[65,580,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/project"]},
"group#3c8f2030174dafef8bd2dd7a9f057b70ddf9139aa04018d0654177d713281f55":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"3c8f2030174dafef8bd2dd7a9f057b70ddf9139aa04018d0654177d713281f55","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get#/methods/get/args"]},
"group#f943cd22b881bedc80a926ab8cddbc44ba55e4b5b4c5bbf12bbcab2e4ccd105d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f943cd22b881bedc80a926ab8cddbc44ba55e4b5b4c5bbf12bbcab2e4ccd105d","st":[58,1000,2],"unstructured":"no","targets":["method_input:get#/methods/get/args/additionalProperties"]},
"group#0c8640798a4a9b874b8bac84f572d475c0a6dd3ca3274dda939fc20af88d8f8c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0c8640798a4a9b874b8bac84f572d475c0a6dd3ca3274dda939fc20af88d8f8c","st":[57,960,3],"unstructured":"yes","targets":["method_input:get#/methods/get/args/properties/project_id"]},
"group#8aca72df88857ccb449c7572596b640b692b46f69c931bc276f6797f5e5560aa":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[60,950],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8aca72df88857ccb449c7572596b640b692b46f69c931bc276f6797f5e5560aa","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get#/methods/get/returns"]},
"group#0bee832b44bb712da9cac658ecb78e5fcc610106c8caa238dfb1508625abf20f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[60,940],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0bee832b44bb712da9cac658ecb78e5fcc610106c8caa238dfb1508625abf20f","st":[65,520,3],"unstructured":"yes","targets":["method_result:get#/methods/get/returns/properties/project"]},
"group#0836be9d82bd4b9fa5f90e0a5a4c4293b39384fc8bba8d8778b26cd62d62cb82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0836be9d82bd4b9fa5f90e0a5a4c4293b39384fc8bba8d8778b26cd62d62cb82","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get_context#/methods/get_context/args"]},
"group#6b7042b6f353e481c5688e197e46c72f04ad7c30a9f34be0cb11928fe18c330c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6b7042b6f353e481c5688e197e46c72f04ad7c30a9f34be0cb11928fe18c330c","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_context#/methods/get_context/args/additionalProperties"]},
"group#cad620b0b369cfeaac95338c7419c4049572fc03342840e78c10c2e6fbfd9bd9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cad620b0b369cfeaac95338c7419c4049572fc03342840e78c10c2e6fbfd9bd9","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns"]},
"group#e949570aff08b9ebd713e383d651a789b1fe124df513714b777957414e4d46d5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e949570aff08b9ebd713e383d651a789b1fe124df513714b777957414e4d46d5","st":[47,700,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope"]},
"group#dce68b9eb4d258c75b9a6df8d852fb56bbf0fc2bf70640c06d2d2e59221cb80c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"dce68b9eb4d258c75b9a6df8d852fb56bbf0fc2bf70640c06d2d2e59221cb80c","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/0"]},
"group#3aba58659132438165677767ed15f4ff159c03666fa7c6feb4ef96b9e9c3ceee":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3aba58659132438165677767ed15f4ff159c03666fa7c6feb4ef96b9e9c3ceee","st":[58,1000,2],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/1"]},
"group#12a5837033534ef9e6cb63b97abf0433eb9f281e9c28cf0c4c2da6999a1414d0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"12a5837033534ef9e6cb63b97abf0433eb9f281e9c28cf0c4c2da6999a1414d0","st":[19,750,3],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode","method_input:select_context#/methods/select_context/args/$defs/ChatMode","method_result:get_context#/methods/get_context/returns/$defs/ChatMode","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode","method_result:select_context#/methods/select_context/returns/$defs/ChatMode"]},
"group#9f2b92283f879021af3a6c65640109f810ce2bf310633c5ee4a92cec5e0d0e8b":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9f2b92283f879021af3a6c65640109f810ce2bf310633c5ee4a92cec5e0d0e8b","st":[58,1000,2],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/0","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/0","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/0"]},
"group#9e575ea7890813e31781aa3d2a9ccbbe1eccf77f3dc75d6d119608c53c1e39df":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"9e575ea7890813e31781aa3d2a9ccbbe1eccf77f3dc75d6d119608c53c1e39df","st":[58,1000,2],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/1","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/1","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/1"]},
"group#2c9dc49d9473968add15a68e787189dad342da3e3d3c9c8b66e654e07ea94dea":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"2c9dc49d9473968add15a68e787189dad342da3e3d3c9c8b66e654e07ea94dea","st":[58,1000,2],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/2","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/2","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/2","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/2","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/2"]},
"group#30fde9593a88fa89443e5421cfb02b7d0c68100b769edc4c47877c8031defca0":{"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_13420","chunk_sha256":"ad2c6b5a9077509dec141cbd8b183201698ff1e3db6f0e2995e132f48559afa4","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"action","source_fingerprint":"30fde9593a88fa89443e5421cfb02b7d0c68100b769edc4c47877c8031defca0","st":[58,1000,2],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/3","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/3","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/3","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/3","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/3"]},
"group#e2153ddce89da690a9781136591aa83b360ef20bbd70eba490fce49777f76a42":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"e2153ddce89da690a9781136591aa83b360ef20bbd70eba490fce49777f76a42","st":[3,950,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents"]},
"group#7349da70c79bb0928b110ed70a3d081a4c40688f637ee935a825adc59c3a7e96":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7349da70c79bb0928b110ed70a3d081a4c40688f637ee935a825adc59c3a7e96","st":[24,600,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents/items"]},
"group#310f6071b8cdc40a19a2857ac3f9e55f2bf5629e2d3bb7353eb6f67e37a13d77":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"310f6071b8cdc40a19a2857ac3f9e55f2bf5629e2d3bb7353eb6f67e37a13d77","st":[3,950,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes"]},
"group#8ffcbc9413dfed3d774171c89b1cd094314f3b21150e8ec92d35a0bc175cb25c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8ffcbc9413dfed3d774171c89b1cd094314f3b21150e8ec92d35a0bc175cb25c","st":[59,1000,2],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes/items"]},
"group#df1ccd854142c83288f3f49a4100a116a780a2bf2de126eba72f224a8eba4874":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"df1ccd854142c83288f3f49a4100a116a780a2bf2de126eba72f224a8eba4874","st":[47,700,3],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/authority_scope"]},
"group#c6d95779bde01a02e8f4834e89ec94ea0905c9193daec5370b08940635fff023":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c6d95779bde01a02e8f4834e89ec94ea0905c9193daec5370b08940635fff023","st":[3,950,3],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities"]},
"group#230646e97d8a2138c71406d6a2bb7e9af9b17456517737b53b76ddb8966136cc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"230646e97d8a2138c71406d6a2bb7e9af9b17456517737b53b76ddb8966136cc","st":[47,750,3],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities/items"]},
"group#e9a02215d5c4bfa2c7989900acad5b51fe85df48124fbc406a0002eb70bbde82":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9a02215d5c4bfa2c7989900acad5b51fe85df48124fbc406a0002eb70bbde82","st":[24,650,3],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/memory_namespace"]},
"group#2c66d41a16e273ed1f5753e57a1d1c588b3a574ed5b61973acd46a95b009a0d8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2c66d41a16e273ed1f5753e57a1d1c588b3a574ed5b61973acd46a95b009a0d8","st":[19,800,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/mode"]},
"group#dee1517f5dad018eaf750b2f189406dd3fc761e5cf829a6105986372943c034e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dee1517f5dad018eaf750b2f189406dd3fc761e5cf829a6105986372943c034e","st":[66,550,3],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/mode_labels/additionalProperties"]},
"group#7f133fe42fc753de1d9ebad5e927429b28aea2484724971e5fe652e5517d5925":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identity","source_fingerprint":"7f133fe42fc753de1d9ebad5e927429b28aea2484724971e5fe652e5517d5925","st":[72,900,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/principal_id"]},
"group#4ec18f78684931a4c51404f054227322b0cfe61ca7a13b407d18adbdbff7dcec":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"4ec18f78684931a4c51404f054227322b0cfe61ca7a13b407d18adbdbff7dcec","st":[57,650,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/project_id"]},
"group#7f0070086afa4af99d2a9bf350d378c10ce5a6928e51a73f28c07403009c43b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7f0070086afa4af99d2a9bf350d378c10ce5a6928e51a73f28c07403009c43b7","st":[1,950,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/read_only"]},
"group#b53470bc43d7c0379964b6baf2ee36c7a42bba2082675ac7f96bbfc306ece5a0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b53470bc43d7c0379964b6baf2ee36c7a42bba2082675ac7f96bbfc306ece5a0","st":[24,600,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/selected_agent"]},
"group#d95a2b6ba7e817d0589620eff319ba4a39bd6ce72333a0300ed1dc88d657698b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"d95a2b6ba7e817d0589620eff319ba4a39bd6ce72333a0300ed1dc88d657698b","st":[60,960,1],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/session_id"]},
"group#0f503f7289c72135c287313f8283a522412a69399fe21587880b1995073e76b5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[250,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0f503f7289c72135c287313f8283a522412a69399fe21587880b1995073e76b5","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:invite#/methods/invite/args"]},
"group#cdce1a04dfbe72a457b72be636609c75dfc3a25fa157e663699d56e31720119a":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cdce1a04dfbe72a457b72be636609c75dfc3a25fa157e663699d56e31720119a","st":[58,1000,2],"unstructured":"no","targets":["method_input:invite#/methods/invite/args/additionalProperties"]},
"group#a7f0cb9b528d7ba605a2d3db72477b32b0561851643a4fe00f925ca5cd59abee":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,1000],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"a7f0cb9b528d7ba605a2d3db72477b32b0561851643a4fe00f925ca5cd59abee","st":[60,970,3],"unstructured":"yes","targets":["method_input:invite#/methods/invite/args/properties/invited_session_id"]},
"group#f1dc1f85995403fe55870b1d41c9e17d85f109a9241abe9ca826aaa568b1ecae":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"identity_access","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"f1dc1f85995403fe55870b1d41c9e17d85f109a9241abe9ca826aaa568b1ecae","st":[57,970,3],"unstructured":"yes","targets":["method_input:invite#/methods/invite/args/properties/project_id"]},
"group#e3797ab8ecfc8f44f5fc2935405a68203b0060ce636fdfaea5c081276e05e54d":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"e3797ab8ecfc8f44f5fc2935405a68203b0060ce636fdfaea5c081276e05e54d","st":[47,780,3],"unstructured":"unresolved","targets":["method_input:invite#/methods/invite/args/properties/role"]},
"group#3608b68ddff27fdd5e62913edfd5f30b62ba83fa278e11e2348f2e4edd2d8c34":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5224","chunk_sha256":"c2a6b879c7bd2211847be3c98b58922e94cbb2347a7cebfcea5d1aaa99f771fe","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"3608b68ddff27fdd5e62913edfd5f30b62ba83fa278e11e2348f2e4edd2d8c34","st":[17,980,3],"unstructured":"no","targets":["method_input:invite#/methods/invite/args/properties/ttl_seconds"]},
"group#55bada02d7db70b90aa583fd6457e1187e75753b57b2c0819433d5de70f4122c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[10,990],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"55bada02d7db70b90aa583fd6457e1187e75753b57b2c0819433d5de70f4122c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:invite#/methods/invite/returns"]},
"group#787ce4cba5eb642e68788ed334677bad3df6517e3ce63fe48c78d3ba20cbdaca":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[50,960],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"787ce4cba5eb642e68788ed334677bad3df6517e3ce63fe48c78d3ba20cbdaca","st":[65,640,3],"unstructured":"yes","targets":["method_result:invite#/methods/invite/returns/properties/project"]},
"group#05afd081180e3e5aacd5e6bd2a2f67b60c1ea32cc8ace6bbbdd7ae7a5c98acbb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"05afd081180e3e5aacd5e6bd2a2f67b60c1ea32cc8ace6bbbdd7ae7a5c98acbb","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list#/methods/list/args"]},
"group#9061b5603eba341c5f57bf30fd785f45f045ee479ebb8cbbc12a94de8ba660ed":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9061b5603eba341c5f57bf30fd785f45f045ee479ebb8cbbc12a94de8ba660ed","st":[58,1000,2],"unstructured":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
"group#36064fa5d06a6c626a449e9a691869f7ff9d0f42cef827de27de55356023c96c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[40,970],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"36064fa5d06a6c626a449e9a691869f7ff9d0f42cef827de27de55356023c96c","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list#/methods/list/returns"]},
"group#0731a3832cd989d3bf9c1c0133c812951a15804a7fa4614dc9d668e5a881a5b6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[60,940],"pii":[210,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"0731a3832cd989d3bf9c1c0133c812951a15804a7fa4614dc9d668e5a881a5b6","st":[3,990,3],"unstructured":"yes","targets":["method_result:list#/methods/list/returns/properties/projects"]},
"group#cebb98ca53c1890a7f752cc2a65843e8d45f9fadcb7c9169ae6082e08d220f74":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[30,970],"pii":[230,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cebb98ca53c1890a7f752cc2a65843e8d45f9fadcb7c9169ae6082e08d220f74","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list#/methods/list/returns/properties/projects/items"]},
"group#bba16f3b97c1306176931048648a53ce08feaf32a6320d447b7a376dd76104e1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[30,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bba16f3b97c1306176931048648a53ce08feaf32a6320d447b7a376dd76104e1","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args"]},
"group#525b43a261e717c79185a1da0fa24c48b0307ee9b8a0966c323ec983a346b704":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"525b43a261e717c79185a1da0fa24c48b0307ee9b8a0966c323ec983a346b704","st":[19,410,3],"unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/$defs/ProjectCollection","method_input:put_document#/methods/put_document/args/$defs/ProjectCollection","method_result:list_documents#/methods/list_documents/returns/$defs/ProjectCollection","method_result:put_document#/methods/put_document/returns/$defs/ProjectCollection"]},
"group#24a2a72280c1aa9dce8216afe09e810ef7b11d2b9ff7024a8b6de54e544b475e":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"24a2a72280c1aa9dce8216afe09e810ef7b11d2b9ff7024a8b6de54e544b475e","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_documents#/methods/list_documents/args/additionalProperties"]},
"group#5e7e0d024ae4c2f63126a386385a554f41c269affd90d16302f91d5918105203":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5e7e0d024ae4c2f63126a386385a554f41c269affd90d16302f91d5918105203","st":[59,600,3],"unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/properties/collection"]},
"group#6409613d7e931afea45079c164e6451a0ab1d72cc3115d643edfaadeac8adf5b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"6409613d7e931afea45079c164e6451a0ab1d72cc3115d643edfaadeac8adf5b","st":[57,940,3],"unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/properties/project_id"]},
"group#439fcd0d92fd794c2cbb6d49336d33441ce6de3046e35bc12a579ade5a99b1b7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[50,950],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"439fcd0d92fd794c2cbb6d49336d33441ce6de3046e35bc12a579ade5a99b1b7","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns"]},
"group#9deb49ed8997e3571c52679e2e5e968dc01fffa5cdfc6af07ec71b1c5c78c37d":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[110,890],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9deb49ed8997e3571c52679e2e5e968dc01fffa5cdfc6af07ec71b1c5c78c37d","st":[65,970,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument"]},
"group#a0594c470c41246b8502bd0a8a1264180d0d8e56cb24e99560d38a0de53f6272":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[70,940],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a0594c470c41246b8502bd0a8a1264180d0d8e56cb24e99560d38a0de53f6272","st":[3,980,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents"]},
"group#445894b050f670a2a49076ed89a105b799839d6ca4570ba9c6b37305000cc8dc":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[50,960],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"445894b050f670a2a49076ed89a105b799839d6ca4570ba9c6b37305000cc8dc","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents/items"]},
"group#31ef34db81fbee66386fa6bc1e4e3c5d5dc7bfdfc92bb79ef33eb127126c62ca":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[80,920],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"31ef34db81fbee66386fa6bc1e4e3c5d5dc7bfdfc92bb79ef33eb127126c62ca","st":[65,1000,2],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args"]},
"group#0ba7cf7f77a9caf9a0727b31db124b56bd20eae2965a281ab8c355a971f0b27c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[60,940],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ba7cf7f77a9caf9a0727b31db124b56bd20eae2965a281ab8c355a971f0b27c","st":[58,1000,2],"unstructured":"no","targets":["method_input:put_document#/methods/put_document/args/additionalProperties"]},
"group#248c2780260a9c746c058f44668bb181f632b6aaa3b0c16c5924fa0ef1dac232":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"248c2780260a9c746c058f44668bb181f632b6aaa3b0c16c5924fa0ef1dac232","st":[59,750,3],"unstructured":"unresolved","targets":["method_input:put_document#/methods/put_document/args/properties/collection"]},
"group#9afdf8d82cbc5aeae4ff9df0aaa7d25100b88b2445bc8ab6fbcb2d64e9000521":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"arbitrary_content","ip":[200,810],"pii":[570,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"9afdf8d82cbc5aeae4ff9df0aaa7d25100b88b2445bc8ab6fbcb2d64e9000521","st":[15,580,3],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/content"]},
"group#2a6a8dbc9c53d30b3e31adb982699d26ee882041ba4b69626b5ec1b11e8319d0":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2a6a8dbc9c53d30b3e31adb982699d26ee882041ba4b69626b5ec1b11e8319d0","st":[57,920,3],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/document_id"]},
"group#1f1fa4719c89ecbe5879fc56da3b24f2b04d239f25464f118c2a701fb92c4cfc":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_395","chunk_sha256":"e40773e8f306609bc3942b314301faad1d0450540173c91e45cbf865a3288f6e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":790,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"1f1fa4719c89ecbe5879fc56da3b24f2b04d239f25464f118c2a701fb92c4cfc","st":[37,960,1],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/media_type"]},
"group#949e3f4802218b8a2e1d7497fddeb9ac069fcb59a056f2e9ac8b9d98f3bb2aaa":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"949e3f4802218b8a2e1d7497fddeb9ac069fcb59a056f2e9ac8b9d98f3bb2aaa","st":[57,870,3],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/project_id"]},
"group#09082c9076d617c308c87d9ffa8824cb531621963da7eae090cfa0b20ab965f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[70,930],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"09082c9076d617c308c87d9ffa8824cb531621963da7eae090cfa0b20ab965f2","st":[65,1000,2],"unstructured":"yes","targets":["method_result:put_document#/methods/put_document/returns"]},
"group#29f3540db5d111dd7e223bff5d982b018acef0103dfc3cb7e6beaf7c50dc07c8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"arbitrary_content","ip":[110,890],"pii":[440,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"29f3540db5d111dd7e223bff5d982b018acef0103dfc3cb7e6beaf7c50dc07c8","st":[65,640,3],"unstructured":"yes","targets":["method_result:put_document#/methods/put_document/returns/properties/document"]},
"group#9e4d07ec63575ac48161e89a8552d2019e9ef6a4c351042ad6cb7b449098bf3e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"9e4d07ec63575ac48161e89a8552d2019e9ef6a4c351042ad6cb7b449098bf3e","st":[65,1000,2],"unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args"]},
"group#f48a157b91fe7cdd08b38bbde768a3e01cf83e6fec052a7c39fa1d631b1fbb9f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f48a157b91fe7cdd08b38bbde768a3e01cf83e6fec052a7c39fa1d631b1fbb9f","st":[58,1000,2],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/additionalProperties"]},
"group#7dd7e8409532b69403e413364771bbe633e89f0bf779dc29ee3d7cdb69207756":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"7dd7e8409532b69403e413364771bbe633e89f0bf779dc29ee3d7cdb69207756","st":[19,800,3],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/mode"]},
"group#28c5bf80d7095b149a9e6b324c52aa4f94b9add3eb682f1b64c9569523c1c3c0":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"28c5bf80d7095b149a9e6b324c52aa4f94b9add3eb682f1b64c9569523c1c3c0","st":[57,650,3],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/project_id"]},
"group#97a5d4a7e6c0f72ac05c37a7025bceb4a28619690a2cbe35099725dd0f0f8e3b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"97a5d4a7e6c0f72ac05c37a7025bceb4a28619690a2cbe35099725dd0f0f8e3b","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns"]},
"group#ebb4049835670a5a37f203b562c254a8895ceb290fcc09265b8f1b3aae3fd611":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"ebb4049835670a5a37f203b562c254a8895ceb290fcc09265b8f1b3aae3fd611","st":[3,900,3],"unstructured":"unresolved","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents"]},
"group#a42923b804d0b9bbde7a9d27af5187e9a47c8904eac6bcc2e58ea5110573bfb6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a42923b804d0b9bbde7a9d27af5187e9a47c8904eac6bcc2e58ea5110573bfb6","st":[24,600,3],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents/items"]},
"group#30f04ece7599e791c6be2ade9a4cfc7d02529e39fbbac08f92cd1e1fb5a9ebac":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"30f04ece7599e791c6be2ade9a4cfc7d02529e39fbbac08f92cd1e1fb5a9ebac","st":[65,750,3],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/authority_scope"]},
"group#7bcee982ef4ae7f7ff121da1b271ce2dc14073e64b9a45c3e97f8f3f568cd9a9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7bcee982ef4ae7f7ff121da1b271ce2dc14073e64b9a45c3e97f8f3f568cd9a9","st":[3,900,3],"unstructured":"unresolved","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities"]},
"group#b6fc944ea84653c7415d44458632c17fc723aaf35a5b980d13b6b21e977d7d5c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b6fc944ea84653c7415d44458632c17fc723aaf35a5b980d13b6b21e977d7d5c","st":[47,850,3],"unstructured":"unresolved","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities/items"]},
"group#66ef38fc5f941452fcb3bd714f49370e17925ef37c96b62c6a5b945eab2e2066":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"66ef38fc5f941452fcb3bd714f49370e17925ef37c96b62c6a5b945eab2e2066","st":[24,600,3],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/memory_namespace"]},
"group#a0d3f43ef1658c09dad6a78e7de7d04fc204b19e66bced9e489938086706be76":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a0d3f43ef1658c09dad6a78e7de7d04fc204b19e66bced9e489938086706be76","st":[19,800,3],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/mode"]},
"group#f44f3e48f1dd4f77cd9e521f18e3a65746a60293b63e4797dc1a739281f6a1cf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f44f3e48f1dd4f77cd9e521f18e3a65746a60293b63e4797dc1a739281f6a1cf","st":[72,900,3],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/principal_id"]},
"group#f49bfc22651a7664b19a5e122e3c2ff3f107e10cc0da143cbd3004b08a408526":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f49bfc22651a7664b19a5e122e3c2ff3f107e10cc0da143cbd3004b08a408526","st":[57,650,3],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/project_id"]},
"group#b2a58beaa8ebd9c3d18a8390105455e609b178442c0a10fed391d249a652e706":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"b2a58beaa8ebd9c3d18a8390105455e609b178442c0a10fed391d249a652e706","st":[1,950,3],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/read_only"]},
"group#53a7034fd3e9c731f670937cee13cb55b3397081988644defb2bc3d19013d65d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"53a7034fd3e9c731f670937cee13cb55b3397081988644defb2bc3d19013d65d","st":[24,600,3],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/selected_agent"]},
"group#cf91175db860770395d31165bdcc536410816fc3a1cfa24b69c7a7ec2296938a":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"cf91175db860770395d31165bdcc536410816fc3a1cfa24b69c7a7ec2296938a","st":[60,960,1],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/session_id"]},
"group#565e201a6193af4213188a81ce8285c1d12d2af89f1de3d92126e4f20aea57b5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[30,980],"pii":[560,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"565e201a6193af4213188a81ce8285c1d12d2af89f1de3d92126e4f20aea57b5","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:revoke_member#/methods/revoke_member/args"]},
"group#5886e49422822dca1799010ac4b0a7cd29c1524b3ebf3c304c72dd5e27a0d018":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5886e49422822dca1799010ac4b0a7cd29c1524b3ebf3c304c72dd5e27a0d018","st":[58,1000,2],"unstructured":"no","targets":["method_input:revoke_member#/methods/revoke_member/args/additionalProperties"]},
"group#d535d129e563146970aac1f64261a19cf937d97666534b16f61f72790055eb0b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"d535d129e563146970aac1f64261a19cf937d97666534b16f61f72790055eb0b","st":[57,960,3],"unstructured":"yes","targets":["method_input:revoke_member#/methods/revoke_member/args/properties/project_id"]},
"group#a1ac1b90f0bd4e9c74ff0b89b678daf621e6fbc7177c19edc0ca03ceecec7a33":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11572","chunk_sha256":"a6cd0bbe4a4d32ac77eaf3156fc1e9e76292cacecf65d251ca2a23bbd74a7256","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"a1ac1b90f0bd4e9c74ff0b89b678daf621e6fbc7177c19edc0ca03ceecec7a33","st":[60,960,1],"unstructured":"yes","targets":["method_input:revoke_member#/methods/revoke_member/args/properties/session_id"]},
"group#ac928fa09ee0a07a547e5b0e6ac553035b5f6ae9453a07f5df71975f031c1c94":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[50,950],"pii":[710,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac928fa09ee0a07a547e5b0e6ac553035b5f6ae9453a07f5df71975f031c1c94","st":[65,1000,2],"unstructured":"yes","targets":["method_result:revoke_member#/methods/revoke_member/returns"]},
"group#1ee2032e4c9ed0081a8c3498b608e0809b7bb1780045a8c99a23c420fe6f5262":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[80,930],"pii":[210,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ee2032e4c9ed0081a8c3498b608e0809b7bb1780045a8c99a23c420fe6f5262","st":[65,630,3],"unstructured":"yes","targets":["method_result:revoke_member#/methods/revoke_member/returns/properties/project"]},
"group#ac2a65468dd21c0be4ffba39800eeb1d41badc9a20ffa5cafbe5c248c3028157":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,970],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"ac2a65468dd21c0be4ffba39800eeb1d41badc9a20ffa5cafbe5c248c3028157","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:select_agent#/methods/select_agent/args"]},
"group#670b905483db6811bc6a205c45c46a6e4466aaec53b0d9be2176fa3a23449d0f":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"670b905483db6811bc6a205c45c46a6e4466aaec53b0d9be2176fa3a23449d0f","st":[58,1000,2],"unstructured":"no","targets":["method_input:select_agent#/methods/select_agent/args/additionalProperties"]},
"group#d069918930fc345348c83837b74aa6a14f8a4b99c265e39d48a9a063de2a7a29":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d069918930fc345348c83837b74aa6a14f8a4b99c265e39d48a9a063de2a7a29","st":[57,910,3],"unstructured":"yes","targets":["method_input:select_agent#/methods/select_agent/args/properties/agent_id"]},
"group#0ae99887d0b3ab5d3115a3f1610e6951eb6ce205bcc20d68a4729fc5f0052058":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"0ae99887d0b3ab5d3115a3f1610e6951eb6ce205bcc20d68a4729fc5f0052058","st":[57,970,3],"unstructured":"yes","targets":["method_input:select_agent#/methods/select_agent/args/properties/project_id"]},
"group#a9100f597968f5fcfa7f29ca8c27f6d9c11ebad68e92319839a4511c6478da2e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[110,900],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a9100f597968f5fcfa7f29ca8c27f6d9c11ebad68e92319839a4511c6478da2e","st":[65,1000,2],"unstructured":"yes","targets":["method_result:select_agent#/methods/select_agent/returns"]},
"group#e62f33ba97b7e2f0d3afc77efa18dc3a88104c04f63b1924fa7e36f83541b82a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[220,790],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e62f33ba97b7e2f0d3afc77efa18dc3a88104c04f63b1924fa7e36f83541b82a","st":[65,540,3],"unstructured":"yes","targets":["method_result:select_agent#/methods/select_agent/returns/properties/project"]},
"group#21b89dce9a3c475bf890faa8e24f9742d886a1d9ed1b766f19e14d46dc42556e":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_440","chunk_sha256":"88731b940c0f0e31f8a8520218f0bf5f99561c3bd23765a743fb783da70ee492","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"21b89dce9a3c475bf890faa8e24f9742d886a1d9ed1b766f19e14d46dc42556e","st":[65,1000,2],"unstructured":"no","targets":["method_input:select_context#/methods/select_context/args"]},
"group#7913f118c19357d012c271a50e478fb03ad4a3520b5bc3f20dfd978221690ec0":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_440","chunk_sha256":"88731b940c0f0e31f8a8520218f0bf5f99561c3bd23765a743fb783da70ee492","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"container","source_fingerprint":"7913f118c19357d012c271a50e478fb03ad4a3520b5bc3f20dfd978221690ec0","st":[58,1000,2],"unstructured":"no","targets":["method_input:select_context#/methods/select_context/args/additionalProperties"]},
"group#e08439511612b1ef28617f13d5d3096f9ec1d9b4ec12ca06e3e732fa4d5f5455":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"action","source_fingerprint":"e08439511612b1ef28617f13d5d3096f9ec1d9b4ec12ca06e3e732fa4d5f5455","st":[19,800,3],"unstructured":"no","targets":["method_input:select_context#/methods/select_context/args/properties/mode"]},
"group#747503ad6ccf3003677b47da9830c55e2a7d1799ddb05682ddbf4b352ffd2a22":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"747503ad6ccf3003677b47da9830c55e2a7d1799ddb05682ddbf4b352ffd2a22","st":[24,600,3],"unstructured":"unresolved","targets":["method_input:select_context#/methods/select_context/args/properties/personal_namespace"]},
"group#8791c1f9b5956870eae455240c4aa673b7504dbfa2cdd3c18721b4be652f0cf8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"8791c1f9b5956870eae455240c4aa673b7504dbfa2cdd3c18721b4be652f0cf8","st":[57,650,3],"unstructured":"no","targets":["method_input:select_context#/methods/select_context/args/properties/project_id"]},
"group#b4ae075ddd5a35f5e3dafe3cb2f1edfb4f9547d1939cbf5ae25f79ced844c7ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"b4ae075ddd5a35f5e3dafe3cb2f1edfb4f9547d1939cbf5ae25f79ced844c7ec","st":[65,1000,2],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns"]},
"group#ca29c19c543c28fd3d2491e8cbe2a83bb0fb0008564f45c5e66c175a700ea3b9":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"ca29c19c543c28fd3d2491e8cbe2a83bb0fb0008564f45c5e66c175a700ea3b9","st":[3,900,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents"]},
"group#3870b89b715da185901db3fe91bdd1299721cad22f87ff2bc87b19eeda8bc16a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3870b89b715da185901db3fe91bdd1299721cad22f87ff2bc87b19eeda8bc16a","st":[24,600,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents/items"]},
"group#1fd0b4bebe4267b2ecf8193d5edbbb600c7caa6ba3c54314f986227499e577af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"1fd0b4bebe4267b2ecf8193d5edbbb600c7caa6ba3c54314f986227499e577af","st":[59,900,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/authority_scope"]},
"group#6618ce116f03ab6d45fcd0167a5c32051c7b93112492c0a945024d0e2e78f1c6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6618ce116f03ab6d45fcd0167a5c32051c7b93112492c0a945024d0e2e78f1c6","st":[3,950,3],"unstructured":"unresolved","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities"]},
"group#bde8dc434f5174409f5694fb160a453c47c2f8c8cba714eb5e9629c1f3da449f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bde8dc434f5174409f5694fb160a453c47c2f8c8cba714eb5e9629c1f3da449f","st":[47,800,3],"unstructured":"unresolved","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities/items"]},
"group#d351b8cce076c9407e72a7306ffda0fded1616455bba61e9d17a29907f3d7f39":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"configuration","source_fingerprint":"d351b8cce076c9407e72a7306ffda0fded1616455bba61e9d17a29907f3d7f39","st":[24,700,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/memory_namespace"]},
"group#e9de49f4e16530b929adf641617b820579331248bcaac64d15544a28324ca178":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e9de49f4e16530b929adf641617b820579331248bcaac64d15544a28324ca178","st":[59,900,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/mode"]},
"group#3b1a33adf27f6f88029737dc951cdc019ea7ae3a4c59e1c7f10e4921c4b36936":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"3b1a33adf27f6f88029737dc951cdc019ea7ae3a4c59e1c7f10e4921c4b36936","st":[72,950,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/principal_id"]},
"group#6c52521f87cec82ab5db1f67221eddcf5401251667b83765bdb19bae347f18f2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6c52521f87cec82ab5db1f67221eddcf5401251667b83765bdb19bae347f18f2","st":[24,750,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/project_id"]},
"group#58f3c1a0babb4d668bb8a422c17bb5a508d7300d62ee03344637ce5badb92f44":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"58f3c1a0babb4d668bb8a422c17bb5a508d7300d62ee03344637ce5badb92f44","st":[1,950,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/read_only"]},
"group#9258d45255c815b5440ba140992fa635fdf4b16f8610e461da6a96b45f5d3b6c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9258d45255c815b5440ba140992fa635fdf4b16f8610e461da6a96b45f5d3b6c","st":[24,650,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/selected_agent"]},
"group#bc3509670f523be92215364bb4a7a42672021846ec785e445367dc713ecf29b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"bc3509670f523be92215364bb4a7a42672021846ec785e445367dc713ecf29b3","st":[60,960,1],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/session_id"]}
}"####,
    }
}
// End source-owned Jev field context.

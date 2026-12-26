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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[650,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b21430a7f68143e83668595c9503ccdededfd24d88520a16d5aabc3f5a1bcba2","st":[60,960,1],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_2148","chunk_sha256":"4dbbbab514bbb4028a2b262ef522d8896bbb4cd11d82f82a9744ed9fd4020ae8","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access","pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"20baed150c42e552fcc19d9f3c7c366123dbd33655a09b1c3cfd901474cc7696","st":[47,780,3],"unstructured":"unresolved","semantic_type_hint":"permission_role"} */ pub role: ProjectRole,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ProjectInvitation {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[0,1000],"pii":[100,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"aad1d1b2cddb49f544e3b25a6b686b4d13113d4276e1e98d37fd3ab7b674fdd3","st":[57,840,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub invitation_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[0,1000],"pii":[630,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c304e3323023972756218067eeff29f8699e52bf0cc8a739e0f12ca1ddf78e3f","st":[60,1000,3],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub invited_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000],"pii":[670,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5eb006162214fdd4793851f15e88caa8865094a847c39e5a48c76fe057c7da76","st":[60,990,3],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub invited_by_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[10,1000],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41cb88c940701aba042b813d0a9abd73fd37b6295de032dc2fe388bb7da5d5bd","st":[47,780,3],"unstructured":"unresolved","semantic_type_hint":"permission_role"} */ pub role: ProjectRole,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[0,1000],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2191bcbecdb3cbdb1a289f1c214d6c878afd90aea6130cd253284005aea6eb64","st":[68,930,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Project {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f871920330526a1d6606e995769f4031507f477a2f4bceae5a0b4d8ebc70db31","st":[57,940,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub project_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"25673bd2801e423288817cd862fcae1cb40a8e1be1f56863534c579b71db9709","st":[66,910,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub title: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[0,1000],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40d3dad0e307ee9789ed197d06a957a8c90f2258b6643ed0f3054fa7e537a627","st":[60,980,3],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub owner_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f881c683310365ceaee0b4b55d1e5ee1c118ae274e630fd95b45666f6773e7e4","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub container_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"038359fc7867617b4b096ddc2d2dd587e1d628ccadc68d24e2af2142838cced8","st":[64,960,1],"unstructured":"unresolved","semantic_type_hint":"status"} */ pub status: ProjectStatus,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbb63b4b17e89a1fca7c512a634e08a0c9f564c44fdce10552c3a124de5bd662","st":[22,990,3],"unstructured":"yes","semantic_type_hint":"file_path"} */ /// D-Bus method dispatch owns the store mounted at /project in the container.
    pub persistence_path: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","ip":[10,990],"pii":[910,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d78b52b260b6614a26f8d27447955d61e9d9e6400b7e8361cde2971ed2b0862","st":[3,890,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub members: Vec<ProjectMember>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[10,990],"pii":[780,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20caa4e3b43c6ce1714ec478944b9f3b8a59fa5086d6ec934bcf7ad7c3691b16","st":[3,880,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub invitations: Vec<ProjectInvitation>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"237eb4dda504070eb955fa42bfba6f96ff6cf71a29ae182f19d24cdea9c5b8cc","st":[3,690,3],"unstructured":"yes","semantic_type_hint":"collection"} */ /// Ceiling only: effective authority also intersects the caller's exact grants.
    pub capability_ceiling: BTreeSet<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"d7ab8acab62d47260753b3b7e8e0217639b82befb650e645aeffecf7e0e1c32d","st":[3,960,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub allowed_agents: BTreeSet<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f87a209b543da021c857c87f1927047049df4991592b2bd511626e2fed1b2222","st":[57,630,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub selected_agent: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a63fbc3b6a4387d06c144dc45a505192b96704ece08a6d6bd651fe248ad5c08c","st":[68,940,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub created_at: i64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"structural_metadata","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a749ac56a2b92291950fb61396befa26b400bd7f312f3e0e4f3520c4b1b89850","st":[57,930,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub document_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[70,930],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5979e9dff7e9392fb4f9c82f6cf295e99bf613dd89f2d381c341d6d8b29d88b1","st":[59,530,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ pub collection: ProjectCollection,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"arbitrary_content","ip":[260,740],"pii":[640,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0871b177e3eb891cc85818fb03cca32c913781bdb20543f8e7bb7b69ef6a00ec","st":[15,870,3],"unstructured":"yes","semantic_type_hint":"document_content"} */ pub content: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_36d24c008e4346f14cb901ba_structured-v3_0","chunk_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/API/trestle/core/models/file_content_type.md","version_id":"ver_36d24c008e4346f14cb901ba"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ce8ed1ea1826d00729ac9669a002bc8d615d9f32823dc50017651159946630c9","st":[37,960,1],"unstructured":"unresolved","semantic_type_hint":"media_type"} */ pub media_type: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[720,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0a2399098fa48613d8a48f5499f09566e86d275a44f84d9a0d3b7313d045c3a","st":[60,970,3],"unstructured":"yes","semantic_type_hint":"session_identifier"} */ pub author_session_id: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"fc25bc41cf46a56304fac3d5dfd8494f58a7cd29b2d7936a7a118d1103018923","st":[68,880,3],"unstructured":"no","semantic_type_hint":"timestamp"} */ pub updated_at: i64,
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[30,970],"pii":[910,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13168a9a687bc964e2914400e3c2bc4ace74b59a8f2be3d94939f9e2912733b4","st":[24,480,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// Personal mode only: a user-defined sub-namespace under the principal.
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
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"identity_access","ip":[30,970],"pii":[880,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acd180247972154fa4b4cb666e7930bfba26eb0f2e1e1dab58294f6b5c8f3ce4","st":[24,510,3],"unstructured":"yes","semantic_type_hint":"unknown"} */ /// When ControlPlane is combined with personal memory (subsidiary
    /// container admin), this is the personal partition that may also be used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub personal_memory_namespace: Option<String>,
    pub read_only: bool,
    pub effective_capabilities: BTreeSet<String>,
    pub allowed_agents: BTreeSet<String>,
    pub selected_agent: Option<String>,
    #[serde(default)]
    pub authority_scope: ChatAuthorityScope,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00b1c5506391dc26ea6df00d1848a7bc74a7e0c369a3f1b052be828fa46c5e32","st":[57,800,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ /// `ctl_plane_chatbot` when this mode records reasoning episodes there.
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
        annotations_json: r####"{
"group#ece6c6c19c3c436a8e416c197f736872545bae2f7ef42b599a2037cf7929e841":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"source-review","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"producer-schema-review","secret":"unresolved","semantic_role":"collection","source_fingerprint":"ece6c6c19c3c436a8e416c197f736872545bae2f7ef42b599a2037cf7929e841","unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/mode_labels"],"st":[35,1000,2]},
"group#6d71bc4649f23ce9ea280f5d6082351ef6f776fb4db4a814b6a64635f7936c72":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"source-review","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"producer-schema-review","secret":"unresolved","semantic_role":"display_label","source_fingerprint":"6d71bc4649f23ce9ea280f5d6082351ef6f776fb4db4a814b6a64635f7936c72","unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/mode_labels/additionalProperties"],"st":[66,1000,2]},
"group#b21430a7f68143e83668595c9503ccdededfd24d88520a16d5aabc3f5a1bcba2":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[0,1000],"pii":[650,330]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b21430a7f68143e83668595c9503ccdededfd24d88520a16d5aabc3f5a1bcba2","st":[60,960,1],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/session_id","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/session_id","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/session_id","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/session_id","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/session_id"]},
"group#20baed150c42e552fcc19d9f3c7c366123dbd33655a09b1c3cfd901474cc7696":{"direct_pii":"unresolved","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_501fd17bf51db5d87b4098e1_structured-v2_2148","chunk_sha256":"4dbbbab514bbb4028a2b262ef522d8896bbb4cd11d82f82a9744ed9fd4020ae8","source_sha256":"315eab4d8dab69940b20f818f476416be8b990eb18233a0e761b3126a53da626","source_uri":"https://raw.githubusercontent.com/oscal-compass-lab/fedramp-automation/76d0473eafe60676d4acbd6cd76362092c389c46/dist/content/rev4/baselines/json/FedRAMP_rev4_MODERATE-baseline-resolved-profile_catalog.json","version_id":"ver_501fd17bf51db5d87b4098e1"}],"evidence_sufficient":"yes","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":970,"context":"identity_access","pii":[190,830]},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"20baed150c42e552fcc19d9f3c7c366123dbd33655a09b1c3cfd901474cc7696","st":[47,780,3],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/properties/role","method_result:create#/methods/create/returns/$defs/ProjectMember/properties/role","method_result:get#/methods/get/returns/$defs/ProjectMember/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectMember/properties/role","method_result:list#/methods/list/returns/$defs/ProjectMember/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/properties/role"]},
"group#aad1d1b2cddb49f544e3b25a6b686b4d13113d4276e1e98d37fd3ab7b674fdd3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[0,1000],"pii":[100,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"aad1d1b2cddb49f544e3b25a6b686b4d13113d4276e1e98d37fd3ab7b674fdd3","st":[57,840,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invitation_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invitation_id"]},
"group#c304e3323023972756218067eeff29f8699e52bf0cc8a739e0f12ca1ddf78e3f":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"identity_access","ip":[0,1000],"pii":[630,390]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c304e3323023972756218067eeff29f8699e52bf0cc8a739e0f12ca1ddf78e3f","st":[60,1000,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_session_id"]},
"group#5eb006162214fdd4793851f15e88caa8865094a847c39e5a48c76fe057c7da76":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":880,"context":"identity_access","ip":[0,1000],"pii":[670,460]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5eb006162214fdd4793851f15e88caa8865094a847c39e5a48c76fe057c7da76","st":[60,990,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/invited_by_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/invited_by_session_id"]},
"group#41cb88c940701aba042b813d0a9abd73fd37b6295de032dc2fe388bb7da5d5bd":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[10,1000],"pii":[100,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"41cb88c940701aba042b813d0a9abd73fd37b6295de032dc2fe388bb7da5d5bd","st":[47,780,3],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/role","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/role","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/role","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/role","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/role","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/role","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/role"]},
"group#2191bcbecdb3cbdb1a289f1c214d6c878afd90aea6130cd253284005aea6eb64":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[0,1000],"pii":[60,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"2191bcbecdb3cbdb1a289f1c214d6c878afd90aea6130cd253284005aea6eb64","st":[68,930,3],"unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:create#/methods/create/returns/$defs/ProjectInvitation/properties/expires_at","method_result:get#/methods/get/returns/$defs/ProjectInvitation/properties/expires_at","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation/properties/expires_at","method_result:list#/methods/list/returns/$defs/ProjectInvitation/properties/expires_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation/properties/expires_at","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation/properties/expires_at"]},
"group#f871920330526a1d6606e995769f4031507f477a2f4bceae5a0b4d8ebc70db31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"f871920330526a1d6606e995769f4031507f477a2f4bceae5a0b4d8ebc70db31","st":[57,940,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/project_id","method_result:create#/methods/create/returns/$defs/Project/properties/project_id","method_result:get#/methods/get/returns/$defs/Project/properties/project_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/project_id","method_result:list#/methods/list/returns/$defs/Project/properties/project_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/project_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/project_id"]},
"group#25673bd2801e423288817cd862fcae1cb40a8e1be1f56863534c579b71db9709":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":480,"context":"application_component"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"25673bd2801e423288817cd862fcae1cb40a8e1be1f56863534c579b71db9709","st":[66,910,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/title","method_result:create#/methods/create/returns/$defs/Project/properties/title","method_result:get#/methods/get/returns/$defs/Project/properties/title","method_result:invite#/methods/invite/returns/$defs/Project/properties/title","method_result:list#/methods/list/returns/$defs/Project/properties/title","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/title","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/title"]},
"group#40d3dad0e307ee9789ed197d06a957a8c90f2258b6643ed0f3054fa7e537a627":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[0,1000],"pii":[440,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"40d3dad0e307ee9789ed197d06a957a8c90f2258b6643ed0f3054fa7e537a627","st":[60,980,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/owner_session_id","method_result:create#/methods/create/returns/$defs/Project/properties/owner_session_id","method_result:get#/methods/get/returns/$defs/Project/properties/owner_session_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/owner_session_id","method_result:list#/methods/list/returns/$defs/Project/properties/owner_session_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/owner_session_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/owner_session_id"]},
"group#f881c683310365ceaee0b4b55d1e5ee1c118ae274e630fd95b45666f6773e7e4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f881c683310365ceaee0b4b55d1e5ee1c118ae274e630fd95b45666f6773e7e4","st":[57,920,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/container_id","method_result:create#/methods/create/returns/$defs/Project/properties/container_id","method_result:get#/methods/get/returns/$defs/Project/properties/container_id","method_result:invite#/methods/invite/returns/$defs/Project/properties/container_id","method_result:list#/methods/list/returns/$defs/Project/properties/container_id","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/container_id","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/container_id"]},
"group#038359fc7867617b4b096ddc2d2dd587e1d628ccadc68d24e2af2142838cced8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"structural_metadata","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"038359fc7867617b4b096ddc2d2dd587e1d628ccadc68d24e2af2142838cced8","st":[64,960,1],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/status","method_result:create#/methods/create/returns/$defs/Project/properties/status","method_result:get#/methods/get/returns/$defs/Project/properties/status","method_result:invite#/methods/invite/returns/$defs/Project/properties/status","method_result:list#/methods/list/returns/$defs/Project/properties/status","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/status","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/status"]},
"group#dbb63b4b17e89a1fca7c512a634e08a0c9f564c44fdce10552c3a124de5bd662":{"direct_pii":"unresolved","domain":"storage","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"infrastructure","ip":[20,980],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"dbb63b4b17e89a1fca7c512a634e08a0c9f564c44fdce10552c3a124de5bd662","st":[22,990,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/persistence_path","method_result:create#/methods/create/returns/$defs/Project/properties/persistence_path","method_result:get#/methods/get/returns/$defs/Project/properties/persistence_path","method_result:invite#/methods/invite/returns/$defs/Project/properties/persistence_path","method_result:list#/methods/list/returns/$defs/Project/properties/persistence_path","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/persistence_path","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/persistence_path"]},
"group#8d78b52b260b6614a26f8d27447955d61e9d9e6400b7e8361cde2971ed2b0862":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":720,"context":"identity_access","ip":[10,990],"pii":[910,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"8d78b52b260b6614a26f8d27447955d61e9d9e6400b7e8361cde2971ed2b0862","st":[3,890,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members","method_result:create#/methods/create/returns/$defs/Project/properties/members","method_result:get#/methods/get/returns/$defs/Project/properties/members","method_result:invite#/methods/invite/returns/$defs/Project/properties/members","method_result:list#/methods/list/returns/$defs/Project/properties/members","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members"]},
"group#20caa4e3b43c6ce1714ec478944b9f3b8a59fa5086d6ec934bcf7ad7c3691b16":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"identity_access","ip":[10,990],"pii":[780,550]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20caa4e3b43c6ce1714ec478944b9f3b8a59fa5086d6ec934bcf7ad7c3691b16","st":[3,880,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations","method_result:create#/methods/create/returns/$defs/Project/properties/invitations","method_result:get#/methods/get/returns/$defs/Project/properties/invitations","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations","method_result:list#/methods/list/returns/$defs/Project/properties/invitations","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations"]},
"group#237eb4dda504070eb955fa42bfba6f96ff6cf71a29ae182f19d24cdea9c5b8cc":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":980,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"237eb4dda504070eb955fa42bfba6f96ff6cf71a29ae182f19d24cdea9c5b8cc","st":[3,690,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling"]},
"group#d7ab8acab62d47260753b3b7e8e0217639b82befb650e645aeffecf7e0e1c32d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[20,990],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"d7ab8acab62d47260753b3b7e8e0217639b82befb650e645aeffecf7e0e1c32d","st":[3,960,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents"]},
"group#f87a209b543da021c857c87f1927047049df4991592b2bd511626e2fed1b2222":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"application_component","ip":[30,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f87a209b543da021c857c87f1927047049df4991592b2bd511626e2fed1b2222","st":[57,630,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/selected_agent","method_result:create#/methods/create/returns/$defs/Project/properties/selected_agent","method_result:get#/methods/get/returns/$defs/Project/properties/selected_agent","method_result:invite#/methods/invite/returns/$defs/Project/properties/selected_agent","method_result:list#/methods/list/returns/$defs/Project/properties/selected_agent","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/selected_agent","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/selected_agent"]},
"group#a63fbc3b6a4387d06c144dc45a505192b96704ece08a6d6bd651fe248ad5c08c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"structural_metadata","ip":[0,1000],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"time","source_fingerprint":"a63fbc3b6a4387d06c144dc45a505192b96704ece08a6d6bd651fe248ad5c08c","st":[68,940,3],"unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/created_at","method_result:create#/methods/create/returns/$defs/Project/properties/created_at","method_result:get#/methods/get/returns/$defs/Project/properties/created_at","method_result:invite#/methods/invite/returns/$defs/Project/properties/created_at","method_result:list#/methods/list/returns/$defs/Project/properties/created_at","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/created_at","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/created_at"]},
"group#a749ac56a2b92291950fb61396befa26b400bd7f312f3e0e4f3520c4b1b89850":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"structural_metadata","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identifier","source_fingerprint":"a749ac56a2b92291950fb61396befa26b400bd7f312f3e0e4f3520c4b1b89850","st":[57,930,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/document_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/document_id"]},
"group#5979e9dff7e9392fb4f9c82f6cf295e99bf613dd89f2d381c341d6d8b29d88b1":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"structural_metadata","ip":[70,930],"pii":[160,850]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5979e9dff7e9392fb4f9c82f6cf295e99bf613dd89f2d381c341d6d8b29d88b1","st":[59,530,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/collection","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/collection"]},
"group#0871b177e3eb891cc85818fb03cca32c913781bdb20543f8e7bb7b69ef6a00ec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":1000,"context":"arbitrary_content","ip":[260,740],"pii":[640,630]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"0871b177e3eb891cc85818fb03cca32c913781bdb20543f8e7bb7b69ef6a00ec","st":[15,870,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/content","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/content"]},
"group#ce8ed1ea1826d00729ac9669a002bc8d615d9f32823dc50017651159946630c9":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_36d24c008e4346f14cb901ba_structured-v3_0","chunk_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_sha256":"6eff1ef7341c4cebb675576418dd8c0b24540cafdf43cc4bfaba23d5f127ead9","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/docs/reference/API/trestle/core/models/file_content_type.md","version_id":"ver_36d24c008e4346f14cb901ba"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":830,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"ce8ed1ea1826d00729ac9669a002bc8d615d9f32823dc50017651159946630c9","st":[37,960,1],"unstructured":"unresolved","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/media_type","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/media_type"]},
"group#b0a2399098fa48613d8a48f5499f09566e86d275a44f84d9a0d3b7313d045c3a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":690,"context":"identity_access","ip":[10,1000],"pii":[720,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b0a2399098fa48613d8a48f5499f09566e86d275a44f84d9a0d3b7313d045c3a","st":[60,970,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/author_session_id","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/author_session_id"]},
"group#fc25bc41cf46a56304fac3d5dfd8494f58a7cd29b2d7936a7a118d1103018923":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_648dd804ba66bded1ca50c03_structured-v3_19","chunk_sha256":"73581eb23297a61bca0235e52fd6289a64e746bec0b4e822ac99b4aa7faf516d","source_sha256":"ed28b68c8e56cc7d39f0c6076a5d7da3e8100fbe25abf5bb731120bd34f8817e","source_uri":"https://github.com/usnistgov/OSCAL/releases/download/v1.2.3/oscal_mapping_schema.json","version_id":"ver_648dd804ba66bded1ca50c03"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":910,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"fc25bc41cf46a56304fac3d5dfd8494f58a7cd29b2d7936a7a118d1103018923","st":[68,880,3],"unstructured":"no","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument/properties/updated_at","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument/properties/updated_at"]},
"group#13168a9a687bc964e2914400e3c2bc4ace74b59a8f2be3d94939f9e2912733b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"identity_access","ip":[30,970],"pii":[910,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"13168a9a687bc964e2914400e3c2bc4ace74b59a8f2be3d94939f9e2912733b4","st":[24,480,3],"unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/personal_namespace"]},
"group#acd180247972154fa4b4cb666e7930bfba26eb0f2e1e1dab58294f6b5c8f3ce4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"identity_access","ip":[30,970],"pii":[880,440]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"acd180247972154fa4b4cb666e7930bfba26eb0f2e1e1dab58294f6b5c8f3ce4","st":[24,510,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/personal_memory_namespace","method_result:resolve_context#/methods/resolve_context/returns/properties/personal_memory_namespace","method_result:select_context#/methods/select_context/returns/properties/personal_memory_namespace"]},
"group#00b1c5506391dc26ea6df00d1848a7bc74a7e0c369a3f1b052be828fa46c5e32":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":860,"context":"application_component","ip":[30,970],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"00b1c5506391dc26ea6df00d1848a7bc74a7e0c369a3f1b052be828fa46c5e32","st":[57,800,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/recording_plugin","method_result:resolve_context#/methods/resolve_context/returns/properties/recording_plugin","method_result:select_context#/methods/select_context/returns/properties/recording_plugin"]},
"group#bc6188807a9d10a5c86815814cd5daa3e78d678a073ce80de0a6a2bc715dcbd2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"application_component","ip":[10,990],"pii":[20,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc6188807a9d10a5c86815814cd5daa3e78d678a073ce80de0a6a2bc715dcbd2","st":[1,990,3],"unstructured":"no","targets":["state#/fields/available"]},
"group#4a3757ab907a554be634f019a89c0949de2825a27eebf1f3331405d3cf4706b3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"structural_metadata","ip":[30,970],"pii":[360,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4a3757ab907a554be634f019a89c0949de2825a27eebf1f3331405d3cf4706b3","st":[65,1000,2],"unstructured":"no","targets":["method_input:accept_invite#/methods/accept_invite/args"]},
"group#136f8560a4598ea4da0100a3cf46ac74b87332ff4e16f61b07d753219e3af268":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[30,970],"pii":[120,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"136f8560a4598ea4da0100a3cf46ac74b87332ff4e16f61b07d753219e3af268","st":[58,1000,2],"unstructured":"no","targets":["method_input:accept_invite#/methods/accept_invite/args/additionalProperties"]},
"group#2fac7d300ae1406d96776eab7357f7e418ffaa866c9beb7337158802a44df0d5":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"identity_access","ip":[10,990],"pii":[190,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2fac7d300ae1406d96776eab7357f7e418ffaa866c9beb7337158802a44df0d5","st":[57,790,3],"unstructured":"yes","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/invitation_id"]},
"group#370218fadf15a2888d5a6bed69bf3f91d13280a68d90dc3d1bf4b0acd038eb59":{"direct_pii":"unresolved","domain":"application","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[10,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"370218fadf15a2888d5a6bed69bf3f91d13280a68d90dc3d1bf4b0acd038eb59","st":[57,930,3],"unstructured":"yes","targets":["method_input:accept_invite#/methods/accept_invite/args/properties/project_id"]},
"group#2ee9f86f8d95a253ec97f6c4f8a8f0c50d6124e45e765860aa5f3b4808cc9460":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"structural_metadata","ip":[70,930],"pii":[510,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2ee9f86f8d95a253ec97f6c4f8a8f0c50d6124e45e765860aa5f3b4808cc9460","st":[65,1000,2],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns"]},
"group#2c238d920cd2345bf405ee9c5d95f57cfbc16845029f4e2ebbc8003b4f7d0052":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[90,910],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"2c238d920cd2345bf405ee9c5d95f57cfbc16845029f4e2ebbc8003b4f7d0052","st":[65,980,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project","method_result:create#/methods/create/returns/$defs/Project","method_result:get#/methods/get/returns/$defs/Project","method_result:invite#/methods/invite/returns/$defs/Project","method_result:list#/methods/list/returns/$defs/Project","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project","method_result:select_agent#/methods/select_agent/returns/$defs/Project"]},
"group#498a9a21c4f34c133d219f3d0882d7028fcd3eac9e442890506ea5e8dc45aff6":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[20,990],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"498a9a21c4f34c133d219f3d0882d7028fcd3eac9e442890506ea5e8dc45aff6","st":[24,350,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/allowed_agents/items","method_result:create#/methods/create/returns/$defs/Project/properties/allowed_agents/items","method_result:get#/methods/get/returns/$defs/Project/properties/allowed_agents/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/allowed_agents/items","method_result:list#/methods/list/returns/$defs/Project/properties/allowed_agents/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/allowed_agents/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/allowed_agents/items"]},
"group#bf5d94b7cfc9ee56782396f0c712314fa1c780c0daf8b54fc35e14058f47bff3":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"identity_access","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"bf5d94b7cfc9ee56782396f0c712314fa1c780c0daf8b54fc35e14058f47bff3","st":[47,920,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:create#/methods/create/returns/$defs/Project/properties/capability_ceiling/items","method_result:get#/methods/get/returns/$defs/Project/properties/capability_ceiling/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/capability_ceiling/items","method_result:list#/methods/list/returns/$defs/Project/properties/capability_ceiling/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/capability_ceiling/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/capability_ceiling/items"]},
"group#b795cbf3dd1761ddcb1d53c0bde9a11f8bba2ecb3324fe6e9bee22e2e74d99a3":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"identity_access","ip":[30,980],"pii":[800,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b795cbf3dd1761ddcb1d53c0bde9a11f8bba2ecb3324fe6e9bee22e2e74d99a3","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/invitations/items","method_result:create#/methods/create/returns/$defs/Project/properties/invitations/items","method_result:get#/methods/get/returns/$defs/Project/properties/invitations/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/invitations/items","method_result:list#/methods/list/returns/$defs/Project/properties/invitations/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/invitations/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/invitations/items"]},
"group#cd815dd441d28ff2719ecce92626f664152ce0a3592cd619ab7ad9e2b21f1f41":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_35f5eb891275eba8d69849ee_structured-v2_155","chunk_sha256":"962a2ee24b994cc6db4f5c61ff00241314f7af52e0a578114664ce16087cc462","source_sha256":"9ada1f640b91072b96ffed1fd469cbef62fab4a4b53817088c603c2a7111f6ff","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_HIGH-baseline-resolved-profile_catalog.json","version_id":"ver_35f5eb891275eba8d69849ee"}],"evidence_sufficient":"yes","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":500,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"cd815dd441d28ff2719ecce92626f664152ce0a3592cd619ab7ad9e2b21f1f41","st":[59,1000,2],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/Project/properties/members/items","method_result:create#/methods/create/returns/$defs/Project/properties/members/items","method_result:get#/methods/get/returns/$defs/Project/properties/members/items","method_result:invite#/methods/invite/returns/$defs/Project/properties/members/items","method_result:list#/methods/list/returns/$defs/Project/properties/members/items","method_result:revoke_member#/methods/revoke_member/returns/$defs/Project/properties/members/items","method_result:select_agent#/methods/select_agent/returns/$defs/Project/properties/members/items"]},
"group#eebc6ed40e6074f30a5d051605e9bcf669a96df05ee267e8a362eae3629ade01":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"identity_access","ip":[20,980],"pii":[760,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"eebc6ed40e6074f30a5d051605e9bcf669a96df05ee267e8a362eae3629ade01","st":[65,980,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectInvitation","method_result:create#/methods/create/returns/$defs/ProjectInvitation","method_result:get#/methods/get/returns/$defs/ProjectInvitation","method_result:invite#/methods/invite/returns/$defs/ProjectInvitation","method_result:list#/methods/list/returns/$defs/ProjectInvitation","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectInvitation","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectInvitation"]},
"group#4ac6232d99bb8cdb1172051c300cddc3e181cf8147b4453eaa034826648da2cf":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"identity_access","ip":[20,980],"pii":[1150,500]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"4ac6232d99bb8cdb1172051c300cddc3e181cf8147b4453eaa034826648da2cf","st":[65,1000,3],"unstructured":"yes","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember","method_result:create#/methods/create/returns/$defs/ProjectMember","method_result:get#/methods/get/returns/$defs/ProjectMember","method_result:invite#/methods/invite/returns/$defs/ProjectMember","method_result:list#/methods/list/returns/$defs/ProjectMember","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember"]},
"group#6b505b8b4644dcca1cfd31379551d441007f4e245f2cf19f2278c36e4f1e31d7":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[30,970],"pii":[670,450]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6b505b8b4644dcca1cfd31379551d441007f4e245f2cf19f2278c36e4f1e31d7","st":[58,1000,2],"unstructured":"no","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectMember/additionalProperties","method_result:create#/methods/create/returns/$defs/ProjectMember/additionalProperties","method_result:get#/methods/get/returns/$defs/ProjectMember/additionalProperties","method_result:invite#/methods/invite/returns/$defs/ProjectMember/additionalProperties","method_result:list#/methods/list/returns/$defs/ProjectMember/additionalProperties","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectMember/additionalProperties","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectMember/additionalProperties"]},
"group#59254e3f1736c86168d3ce18db2e627a27a9ad658de14f9f9ba7d7c29eac9b0c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"identity_access","ip":[10,1000],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"59254e3f1736c86168d3ce18db2e627a27a9ad658de14f9f9ba7d7c29eac9b0c","st":[47,980,3],"unstructured":"yes","targets":["method_input:invite#/methods/invite/args/$defs/ProjectRole","method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectRole","method_result:create#/methods/create/returns/$defs/ProjectRole","method_result:get#/methods/get/returns/$defs/ProjectRole","method_result:invite#/methods/invite/returns/$defs/ProjectRole","method_result:list#/methods/list/returns/$defs/ProjectRole","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectRole","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectRole"]},
"group#83846ccb90c737bed23628c13877c6f8700518187995e4f4a2e9dc051f98eabb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"observed_state","source_fingerprint":"83846ccb90c737bed23628c13877c6f8700518187995e4f4a2e9dc051f98eabb","st":[64,960,3],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/$defs/ProjectStatus","method_result:create#/methods/create/returns/$defs/ProjectStatus","method_result:get#/methods/get/returns/$defs/ProjectStatus","method_result:invite#/methods/invite/returns/$defs/ProjectStatus","method_result:list#/methods/list/returns/$defs/ProjectStatus","method_result:revoke_member#/methods/revoke_member/returns/$defs/ProjectStatus","method_result:select_agent#/methods/select_agent/returns/$defs/ProjectStatus"]},
"group#4c8ec494ab4d37dc92c7f815acddbe5578e669a989cbb029c98b1daf9f773958":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"application_component","ip":[70,930],"pii":[450,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"4c8ec494ab4d37dc92c7f815acddbe5578e669a989cbb029c98b1daf9f773958","st":[59,580,3],"unstructured":"unresolved","targets":["method_result:accept_invite#/methods/accept_invite/returns/properties/project"]},
"group#cd8da77c24c598e142bd47510b306b0c167d1b6043a0880646ed487fbf3d7c99":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"code_schema","ip":[70,940],"pii":[320,680]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd8da77c24c598e142bd47510b306b0c167d1b6043a0880646ed487fbf3d7c99","st":[65,1000,2],"unstructured":"no","targets":["method_input:create#/methods/create/args"]},
"group#1aa1754cc96ef5dff86a309bb469c6a31ada8f2c579178a7c7ee781bdc5414e3":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"code_schema","ip":[20,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1aa1754cc96ef5dff86a309bb469c6a31ada8f2c579178a7c7ee781bdc5414e3","st":[58,1000,2],"unstructured":"no","targets":["method_input:create#/methods/create/args/additionalProperties"]},
"group#feb79dac794bbe6a965ac21ab3a7d091753dd488b0fc77ff798a8ff192deca1e":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"identity_access","ip":[20,990],"pii":[270,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"feb79dac794bbe6a965ac21ab3a7d091753dd488b0fc77ff798a8ff192deca1e","st":[3,980,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/allowed_agents"]},
"group#245e6585463ef684b9d3b3b523387a8012e28096c90de4e8b6b58fbc080d27d2":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[10,990],"pii":[130,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"245e6585463ef684b9d3b3b523387a8012e28096c90de4e8b6b58fbc080d27d2","st":[24,420,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/allowed_agents/items"]},
"group#ac2125860c273bd9a498ba65b58ddfd464c34eb9777e34d63d2dc4c6812dc0f9":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"identity_access","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ac2125860c273bd9a498ba65b58ddfd464c34eb9777e34d63d2dc4c6812dc0f9","st":[3,860,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/capability_ceiling"]},
"group#c4d762b20b94acff53c581992df25772f942233291ba9d7c6ca7e44325b77a74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"identity_access","ip":[20,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c4d762b20b94acff53c581992df25772f942233291ba9d7c6ca7e44325b77a74","st":[47,680,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/capability_ceiling/items"]},
"group#6d065b7aa6c05afe7454d5d3744d55ef59c9b01b75a913bb0649aefb6d59590d":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_4","chunk_sha256":"13b78f92eb7ac2bb90516fd80f057a0c8620035998c417b656b711b52ae3b8a3","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"6d065b7aa6c05afe7454d5d3744d55ef59c9b01b75a913bb0649aefb6d59590d","st":[66,900,3],"unstructured":"yes","targets":["method_input:create#/methods/create/args/properties/title"]},
"group#4ed3a44112fa057714c97cfbf28da98db7069e12087e86b3e738c6fb5236ed73":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"code_schema","ip":[50,960],"pii":[230,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"4ed3a44112fa057714c97cfbf28da98db7069e12087e86b3e738c6fb5236ed73","st":[65,1000,2],"unstructured":"unresolved","targets":["method_result:create#/methods/create/returns"]},
"group#44e2de7307ced186deec53ecdf41293914f9251bb026adf927dba4a78ed97c89":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"application_component","ip":[60,940],"pii":[230,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"44e2de7307ced186deec53ecdf41293914f9251bb026adf927dba4a78ed97c89","st":[65,580,3],"unstructured":"yes","targets":["method_result:create#/methods/create/returns/properties/project"]},
"group#7cc33f55c02446c4bce8deb670b6a9ac64e98b549b306af07b4829f77a9eee00":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7cc33f55c02446c4bce8deb670b6a9ac64e98b549b306af07b4829f77a9eee00","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:get#/methods/get/args"]},
"group#4b52219d8ce0c774c3f189569aaf60505d76500afaf79e21d0b4c5cdca070836":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"code_schema","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"4b52219d8ce0c774c3f189569aaf60505d76500afaf79e21d0b4c5cdca070836","st":[58,1000,2],"unstructured":"no","targets":["method_input:get#/methods/get/args/additionalProperties"]},
"group#352eb6cd58b428239bf94a42bf136d34fd9b9449d7b7739fcafa93c90a5c3137":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"structural_metadata","ip":[10,990],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"352eb6cd58b428239bf94a42bf136d34fd9b9449d7b7739fcafa93c90a5c3137","st":[57,960,3],"unstructured":"yes","targets":["method_input:get#/methods/get/args/properties/project_id"]},
"group#cabdd291735c860b96694abd387cbbb72fb478be8273d7d2e4974fbe4a1b4d15":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[60,950],"pii":[220,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cabdd291735c860b96694abd387cbbb72fb478be8273d7d2e4974fbe4a1b4d15","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get#/methods/get/returns"]},
"group#f65234dd3e8c825ea44ca1b76fb2220f7ce2859b746289387ca205697fc90319":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[60,940],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"f65234dd3e8c825ea44ca1b76fb2220f7ce2859b746289387ca205697fc90319","st":[65,520,3],"unstructured":"yes","targets":["method_result:get#/methods/get/returns/properties/project"]},
"group#d3d024275dbb9e4487df6c3fd85fb8e1b2b1a886b9f6d67dffd6dab22f211b6d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[30,970],"pii":[110,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"d3d024275dbb9e4487df6c3fd85fb8e1b2b1a886b9f6d67dffd6dab22f211b6d","st":[65,1000,2],"unstructured":"no","targets":["method_input:get_context#/methods/get_context/args"]},
"group#a7b0f14ccbef75a94f723635f468d70b8ee00be29ca1f21afbb42e4fd358cf13":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"code_schema","ip":[20,990],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a7b0f14ccbef75a94f723635f468d70b8ee00be29ca1f21afbb42e4fd358cf13","st":[58,1000,2],"unstructured":"no","targets":["method_input:get_context#/methods/get_context/args/additionalProperties"]},
"group#9ad7573c3e96749883a4697d202ee36adc455425b032d3e2824c424963eab4e6":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"code_schema","ip":[70,950],"pii":[240,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9ad7573c3e96749883a4697d202ee36adc455425b032d3e2824c424963eab4e6","st":[65,1000,2],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns"]},
"group#4f7980e4794320a3671c8e62084db37109c481f0c11ec6821a7a7927e15cc981":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[20,980],"pii":[300,710]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"4f7980e4794320a3671c8e62084db37109c481f0c11ec6821a7a7927e15cc981","st":[65,440,3],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope"]},
"group#5e180e9a529a7c086a8932e9451605135743bf53a49ab14ddeb72569fc9fa0fb":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"yes","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[590,410]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"5e180e9a529a7c086a8932e9451605135743bf53a49ab14ddeb72569fc9fa0fb","st":[58,1000,2],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/0"]},
"group#452c25a1bdae4671892c8a1159a43a18c99b4757238a59103f809170d058f0f4":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,990],"pii":[100,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"452c25a1bdae4671892c8a1159a43a18c99b4757238a59103f809170d058f0f4","st":[58,1000,2],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatAuthorityScope/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatAuthorityScope/oneOf/1"]},
"group#d9bc17438a0c38abfad47ad91b271c861ce0ca58b8e28843eb60f409956046c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"code_schema","ip":[70,940],"pii":[100,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d9bc17438a0c38abfad47ad91b271c861ce0ca58b8e28843eb60f409956046c3","st":[59,430,3],"unstructured":"unresolved","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode","method_input:select_context#/methods/select_context/args/$defs/ChatMode","method_result:get_context#/methods/get_context/returns/$defs/ChatMode","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode","method_result:select_context#/methods/select_context/returns/$defs/ChatMode"]},
"group#fc5f2e358d1d6322207acac6333291e1f546000d7f9cc604567f8863db632b5d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[60,940],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc5f2e358d1d6322207acac6333291e1f546000d7f9cc604567f8863db632b5d","st":[58,1000,2],"unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/0","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/0","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/0","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/0","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/0"]},
"group#d3710b04d1baf8ad947aa110fddd7609eb87700a15360a5800601991374aac2c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"identity_access","ip":[50,960],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"d3710b04d1baf8ad947aa110fddd7609eb87700a15360a5800601991374aac2c","st":[58,1000,2],"unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/1","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/1","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/1","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/1","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/1"]},
"group#86ba594e85651c01f73bd558e74485444deb4767d5bfe972bdccc1b41b50094f":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[90,910],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"86ba594e85651c01f73bd558e74485444deb4767d5bfe972bdccc1b41b50094f","st":[58,1000,2],"unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/2","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/2","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/2","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/2","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/2"]},
"group#73378afeef3093aabe5989309dbf55026a7d7c042097c0555cf92e6cbaa503a2":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[70,940],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"73378afeef3093aabe5989309dbf55026a7d7c042097c0555cf92e6cbaa503a2","st":[58,1000,2],"unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/$defs/ChatMode/oneOf/3","method_input:select_context#/methods/select_context/args/$defs/ChatMode/oneOf/3","method_result:get_context#/methods/get_context/returns/$defs/ChatMode/oneOf/3","method_result:resolve_context#/methods/resolve_context/returns/$defs/ChatMode/oneOf/3","method_result:select_context#/methods/select_context/returns/$defs/ChatMode/oneOf/3"]},
"group#a8aee36692b63e36ea4e95745d87e0263c0fc1ffa2bea8518e0c14e35be2b477":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":780,"context":"identity_access","ip":[20,980],"pii":[200,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a8aee36692b63e36ea4e95745d87e0263c0fc1ffa2bea8518e0c14e35be2b477","st":[3,980,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents"]},
"group#cbb5b5cef5d0178bd65ff5cb0ae0b38a57a85ddd97576467b1516ea580d2205b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[20,980],"pii":[350,640]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cbb5b5cef5d0178bd65ff5cb0ae0b38a57a85ddd97576467b1516ea580d2205b","st":[57,310,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_agents/items"]},
"group#1044d7412d4b9bf4f2be61a25f0dfde42543b3da9662f188062bf0b841413b69":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[40,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1044d7412d4b9bf4f2be61a25f0dfde42543b3da9662f188062bf0b841413b69","st":[3,940,3],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes"]},
"group#feca9d0633994ed9f7bd32a619ceceabb075fbb04e0b3f2938dc6995ecf7cf54":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[40,960],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"feca9d0633994ed9f7bd32a619ceceabb075fbb04e0b3f2938dc6995ecf7cf54","st":[59,1000,2],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/allowed_modes/items"]},
"group#727bf2bf5c8b13e646965b2f3c4c150f04467208ceb356ed57fb96476920d9d7":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":910,"context":"identity_access","ip":[20,990],"pii":[350,650]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"727bf2bf5c8b13e646965b2f3c4c150f04467208ceb356ed57fb96476920d9d7","st":[65,510,3],"unstructured":"unresolved","targets":["method_result:get_context#/methods/get_context/returns/properties/authority_scope"]},
"group#e05d3d77f4ac29c910e05ea69aae2bf1502076b2d1feae0d4ba3e1f50ce7d283":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[10,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e05d3d77f4ac29c910e05ea69aae2bf1502076b2d1feae0d4ba3e1f50ce7d283","st":[3,920,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities"]},
"group#ba663503547aa41ede7f04db99618486ad31a852f0368134fab6254a6e9ba9f4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"identity_access","ip":[10,990],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ba663503547aa41ede7f04db99618486ad31a852f0368134fab6254a6e9ba9f4","st":[47,590,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/effective_capabilities/items"]},
"group#df97de245e6ee79f4d15cca403d6c4e945b7ffa521d29863d844665af9317522":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":260,"context":"structural_metadata","ip":[40,960],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"df97de245e6ee79f4d15cca403d6c4e945b7ffa521d29863d844665af9317522","st":[24,600,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/memory_namespace"]},
"group#ca0aeeb33608a2c4cd533296d3c558bdfd10c1b514b308681c5ca2df074fa3b4":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":510,"context":"application_component","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"ca0aeeb33608a2c4cd533296d3c558bdfd10c1b514b308681c5ca2df074fa3b4","st":[59,470,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/mode"]},
"group#bec93217cc22d27a17a738dbcae1e3ae1d491c2cfbf6b41eceef4bef54ea9be1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[1290,350]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"bec93217cc22d27a17a738dbcae1e3ae1d491c2cfbf6b41eceef4bef54ea9be1","st":[72,970,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/principal_id"]},
"group#063e48b38b20f99a9368c0cb3c2f7df92771a3d6f38fd71ddb4037562b9895c3":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"structural_metadata","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"063e48b38b20f99a9368c0cb3c2f7df92771a3d6f38fd71ddb4037562b9895c3","st":[57,960,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/project_id"]},
"group#05490539c84db7bb06d4b712a4a07fca7b7946e4f01d487489b10ec11f4bfe37":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[0,1000],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"05490539c84db7bb06d4b712a4a07fca7b7946e4f01d487489b10ec11f4bfe37","st":[1,1000,3],"unstructured":"no","targets":["method_result:get_context#/methods/get_context/returns/properties/read_only"]},
"group#a5f5c32b6b097e632b8add038ea6cd6a1d356cca43bf58cd21818c8c5515f00f":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":900,"context":"application_component","ip":[20,980],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a5f5c32b6b097e632b8add038ea6cd6a1d356cca43bf58cd21818c8c5515f00f","st":[57,540,3],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/selected_agent"]},
"group#058c0ed15dd6fb09756b07c91fff4391af1a22ed69de8291ebea253485a62442":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":530,"context":"structural_metadata","ip":[10,990],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"058c0ed15dd6fb09756b07c91fff4391af1a22ed69de8291ebea253485a62442","st":[60,960,1],"unstructured":"yes","targets":["method_result:get_context#/methods/get_context/returns/properties/session_id"]},
"group#8bf66dca4bbd77051c9e2c81e403a9c32563ff1af5f4bd07e7baa2856e699c40":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[10,990],"pii":[250,770]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8bf66dca4bbd77051c9e2c81e403a9c32563ff1af5f4bd07e7baa2856e699c40","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:invite#/methods/invite/args"]},
"group#1223c6158b267986447aaaf492ed82dad9f70b507da510845a433c56768f709b":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[20,980],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1223c6158b267986447aaaf492ed82dad9f70b507da510845a433c56768f709b","st":[58,1000,2],"unstructured":"no","targets":["method_input:invite#/methods/invite/args/additionalProperties"]},
"group#628342ada092161c8c275c8e3ed53290d2f904cc7fa250ace82108aec90b6cf9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,1000],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"628342ada092161c8c275c8e3ed53290d2f904cc7fa250ace82108aec90b6cf9","st":[60,970,3],"unstructured":"yes","targets":["method_input:invite#/methods/invite/args/properties/invited_session_id"]},
"group#2a7e196a69773a4f9fb3cd7893e9680b6f9122b71ca65d0d1e93c9ef72c323b9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"identity_access","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2a7e196a69773a4f9fb3cd7893e9680b6f9122b71ca65d0d1e93c9ef72c323b9","st":[57,970,3],"unstructured":"yes","targets":["method_input:invite#/methods/invite/args/properties/project_id"]},
"group#eae1c025dc41fa6e02dc816f3987cadcefca2ce4519b2b219db1971d88132c0c":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":960,"context":"identity_access","ip":[10,990],"pii":[50,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"eae1c025dc41fa6e02dc816f3987cadcefca2ce4519b2b219db1971d88132c0c","st":[47,780,3],"unstructured":"unresolved","targets":["method_input:invite#/methods/invite/args/properties/role"]},
"group#dff0419007c2300498813d156374f653c3571e25fcff3e92fd20ddf865d9df6d":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_1b13b976f8a7fa5a91d8ad04_structured-v2_5224","chunk_sha256":"c2a6b879c7bd2211847be3c98b58922e94cbb2347a7cebfcea5d1aaa99f771fe","source_sha256":"64ca6b4161de51ab6af098a7d101d326f14c95e1abf721396cd8a049e8115eeb","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_1b13b976f8a7fa5a91d8ad04"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"time","source_fingerprint":"dff0419007c2300498813d156374f653c3571e25fcff3e92fd20ddf865d9df6d","st":[17,980,3],"unstructured":"no","targets":["method_input:invite#/methods/invite/args/properties/ttl_seconds"]},
"group#7bf90fc349dc689223c79450ff87036e3b41ec9bffd1f681e641442f8b2d321d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":460,"context":"structural_metadata","ip":[10,990],"pii":[380,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7bf90fc349dc689223c79450ff87036e3b41ec9bffd1f681e641442f8b2d321d","st":[65,1000,2],"unstructured":"yes","targets":["method_result:invite#/methods/invite/returns"]},
"group#f8994ea3f8e694cc3eb9de9f79a90ed4ae7c10fcaf78f99e350cd52fb5e70828":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":580,"context":"application_component","ip":[50,960],"pii":[150,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f8994ea3f8e694cc3eb9de9f79a90ed4ae7c10fcaf78f99e350cd52fb5e70828","st":[65,640,3],"unstructured":"yes","targets":["method_result:invite#/methods/invite/returns/properties/project"]},
"group#f41599e05db77870146745872a608119ff915d4845b9e2b44ed6d34e4bbc8764":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[30,970],"pii":[210,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f41599e05db77870146745872a608119ff915d4845b9e2b44ed6d34e4bbc8764","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:list#/methods/list/args"]},
"group#bc548ec244834cdd6c9bd9b52e3a2368c4b705ea272ab2650377aed21c46b4e9":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":640,"context":"code_schema","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bc548ec244834cdd6c9bd9b52e3a2368c4b705ea272ab2650377aed21c46b4e9","st":[58,1000,2],"unstructured":"no","targets":["method_input:list#/methods/list/args/additionalProperties"]},
"group#cd85af764ecd9414731486f614380b81b0a8853b36cbd7aa0fc189c916b6a808":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[40,970],"pii":[200,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"cd85af764ecd9414731486f614380b81b0a8853b36cbd7aa0fc189c916b6a808","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list#/methods/list/returns"]},
"group#422f090da62ae50bf1a1dc59c85ce746ffc6d9165c882df30eeefb908cc6fb3c":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"application_component","ip":[60,940],"pii":[210,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"422f090da62ae50bf1a1dc59c85ce746ffc6d9165c882df30eeefb908cc6fb3c","st":[3,990,3],"unstructured":"yes","targets":["method_result:list#/methods/list/returns/properties/projects"]},
"group#cbb320a3f1d82dd87865908a9df7f48d128f595d89840af9f195fc6aeb9dc238":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[30,970],"pii":[230,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cbb320a3f1d82dd87865908a9df7f48d128f595d89840af9f195fc6aeb9dc238","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list#/methods/list/returns/properties/projects/items"]},
"group#40aeb9e2cc39070be0fc1bd4e38927422ab58ccbb9d93eaff8cb9ffcc239da11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":410,"context":"structural_metadata","ip":[30,970],"pii":[150,860]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"40aeb9e2cc39070be0fc1bd4e38927422ab58ccbb9d93eaff8cb9ffcc239da11","st":[65,1000,2],"unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args"]},
"group#dd3e2e820a53d0be7975cc4d450bf07e1b8cf273b388bfcbbdae31b0fa81c077":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":490,"context":"structural_metadata","ip":[20,980],"pii":[100,910]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"dd3e2e820a53d0be7975cc4d450bf07e1b8cf273b388bfcbbdae31b0fa81c077","st":[19,410,3],"unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/$defs/ProjectCollection","method_input:put_document#/methods/put_document/args/$defs/ProjectCollection","method_result:list_documents#/methods/list_documents/returns/$defs/ProjectCollection","method_result:put_document#/methods/put_document/returns/$defs/ProjectCollection"]},
"group#1ada539419b85c7d677f2a375efaeaf01a31a4f468d264857ca053e50d510459":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":760,"context":"code_schema","ip":[30,980],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ada539419b85c7d677f2a375efaeaf01a31a4f468d264857ca053e50d510459","st":[58,1000,2],"unstructured":"no","targets":["method_input:list_documents#/methods/list_documents/args/additionalProperties"]},
"group#90f7e002f2e00a670cd070c1190240f5c646ab153be0c14c55c270d9596e579c":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":600,"context":"structural_metadata","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"90f7e002f2e00a670cd070c1190240f5c646ab153be0c14c55c270d9596e579c","st":[59,600,3],"unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/properties/collection"]},
"group#2a68100ae912dcb95ee15f4e910f66f9bf20369280f25026581bc30c57f20da8":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[10,990],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"2a68100ae912dcb95ee15f4e910f66f9bf20369280f25026581bc30c57f20da8","st":[57,940,3],"unstructured":"yes","targets":["method_input:list_documents#/methods/list_documents/args/properties/project_id"]},
"group#e49e0bfbf79314efba4cd3805b2c4c5950d453a53d72cba29e99ec69012e13e4":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":440,"context":"structural_metadata","ip":[50,950],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"e49e0bfbf79314efba4cd3805b2c4c5950d453a53d72cba29e99ec69012e13e4","st":[65,1000,2],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns"]},
"group#243cb9f25f9d8470508cee75b66a8e64e5169501da34c384d91f57fdb925de32":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":770,"context":"code_schema","ip":[110,890],"pii":[210,800]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"243cb9f25f9d8470508cee75b66a8e64e5169501da34c384d91f57fdb925de32","st":[65,970,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/$defs/ProjectDocument","method_result:put_document#/methods/put_document/returns/$defs/ProjectDocument"]},
"group#55ae30bb84d3cabc09b34e187c216eff9293fe45b3f9f2f9c7a82d259d9e4e77":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":480,"context":"structural_metadata","ip":[70,940],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"55ae30bb84d3cabc09b34e187c216eff9293fe45b3f9f2f9c7a82d259d9e4e77","st":[3,980,3],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents"]},
"group#bb2ee6da79cce241a23d6a90a1ac021c3128355fc8642334f0c32301da6d0557":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":290,"context":"code_schema","ip":[50,960],"pii":[140,870]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"bb2ee6da79cce241a23d6a90a1ac021c3128355fc8642334f0c32301da6d0557","st":[59,1000,2],"unstructured":"yes","targets":["method_result:list_documents#/methods/list_documents/returns/properties/documents/items"]},
"group#f9e7d509afffa1364dedfa7583862db02c7db5aa974f1dc07b99aa422dfb8448":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[80,920],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"f9e7d509afffa1364dedfa7583862db02c7db5aa974f1dc07b99aa422dfb8448","st":[65,1000,2],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args"]},
"group#75654b6419c7b3f9b808d59f7a0c7e546112ec98199fc4d9650a19260d785fbb":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":710,"context":"code_schema","ip":[60,940],"pii":[180,820]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"75654b6419c7b3f9b808d59f7a0c7e546112ec98199fc4d9650a19260d785fbb","st":[58,1000,2],"unstructured":"no","targets":["method_input:put_document#/methods/put_document/args/additionalProperties"]},
"group#740f7f19b975fd027b5e2e45fdf57789374cb5059eea5dc985bc4e216cee8b08":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"structural_metadata","ip":[40,960],"pii":[80,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"740f7f19b975fd027b5e2e45fdf57789374cb5059eea5dc985bc4e216cee8b08","st":[59,750,3],"unstructured":"unresolved","targets":["method_input:put_document#/methods/put_document/args/properties/collection"]},
"group#6706553172c9556fa93a608792b710a57ac496bc789fb7dfb4f19f1cd8f66a86":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"arbitrary_content","ip":[200,810],"pii":[570,570]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"content","source_fingerprint":"6706553172c9556fa93a608792b710a57ac496bc789fb7dfb4f19f1cd8f66a86","st":[15,580,3],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/content"]},
"group#fc4442f1eb62c232d6d1da6b2a1bce2a823924c7522b1a06ffe54424c8d768ad":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"structural_metadata","ip":[20,980],"pii":[60,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fc4442f1eb62c232d6d1da6b2a1bce2a823924c7522b1a06ffe54424c8d768ad","st":[57,920,3],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/document_id"]},
"group#10f11e98ee82264eea03e930ab77a5329b218313f3e6f0d6c0c6bb49fcf99f9c":{"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_395","chunk_sha256":"e40773e8f306609bc3942b314301faad1d0450540173c91e45cbf865a3288f6e","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":790,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"10f11e98ee82264eea03e930ab77a5329b218313f3e6f0d6c0c6bb49fcf99f9c","st":[37,960,1],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/media_type"]},
"group#179c59d4b3662e43582d0b3e5c55b9b8b605b16de8c9624dce7b39e649732b74":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":670,"context":"structural_metadata","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"179c59d4b3662e43582d0b3e5c55b9b8b605b16de8c9624dce7b39e649732b74","st":[57,870,3],"unstructured":"yes","targets":["method_input:put_document#/methods/put_document/args/properties/project_id"]},
"group#6578483a7c4482187d4b555d09f00c73eebbc591c39a85f88e42c8e71f6648a8":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"structural_metadata","ip":[70,930],"pii":[280,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"6578483a7c4482187d4b555d09f00c73eebbc591c39a85f88e42c8e71f6648a8","st":[65,1000,2],"unstructured":"yes","targets":["method_result:put_document#/methods/put_document/returns"]},
"group#b3d5170cf023e883d8f8ae315d84f4010b924139ae3a5b0b398818b02878e499":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"arbitrary_content","ip":[110,890],"pii":[440,560]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3d5170cf023e883d8f8ae315d84f4010b924139ae3a5b0b398818b02878e499","st":[65,640,3],"unstructured":"yes","targets":["method_result:put_document#/methods/put_document/returns/properties/document"]},
"group#573868f84670a064abd66a4d828c67abd4c027d586cc89fdec43bf5c1c015019":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":430,"context":"code_schema","ip":[30,970],"pii":[220,790]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"573868f84670a064abd66a4d828c67abd4c027d586cc89fdec43bf5c1c015019","st":[65,1000,2],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args"]},
"group#6446d183f6764deb0ee29dc3fe5d63016b13872cb7daf16db865aae3795a9874":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6446d183f6764deb0ee29dc3fe5d63016b13872cb7daf16db865aae3795a9874","st":[58,1000,2],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/additionalProperties"]},
"group#5f11c752fcd5cae7bc5a7de9dbd8f6fdb7b5474086040c4bcc19cc91e24a815d":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":280,"context":"application_component","ip":[20,980],"pii":[30,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5f11c752fcd5cae7bc5a7de9dbd8f6fdb7b5474086040c4bcc19cc91e24a815d","st":[59,850,3],"unstructured":"no","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/mode"]},
"group#6f98a03fa6b3164f99848e9108fd345ace66ff59f992c18db4a6a51cd41cc141":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"structural_metadata","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f98a03fa6b3164f99848e9108fd345ace66ff59f992c18db4a6a51cd41cc141","st":[57,870,3],"unstructured":"yes","targets":["method_input:resolve_context#/methods/resolve_context/args/properties/project_id"]},
"group#00997931b143a1a2a47cce8e97135367d4f84f3ea01ba29cf611065441966d78":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[30,970],"pii":[560,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"00997931b143a1a2a47cce8e97135367d4f84f3ea01ba29cf611065441966d78","st":[65,1000,2],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns"]},
"group#7638b3c4563cc18c43b2dc9b67627798dd3e76305273049f49d98762ed98b63e":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":890,"context":"identity_access","ip":[10,990],"pii":[480,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7638b3c4563cc18c43b2dc9b67627798dd3e76305273049f49d98762ed98b63e","st":[3,950,3],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents"]},
"group#378bca083edae302a03ea0c6ed7220280a4ae527b94a63c5ba5490d18322eba0":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":570,"context":"identity_access","ip":[10,990],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"378bca083edae302a03ea0c6ed7220280a4ae527b94a63c5ba5490d18322eba0","st":[57,490,3],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/allowed_agents/items"]},
"group#580a63a5c53f2d9612bf1a107ba2adcd96837e400d0253132a2918f11a79d776":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[240,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"580a63a5c53f2d9612bf1a107ba2adcd96837e400d0253132a2918f11a79d776","st":[59,570,3],"unstructured":"unresolved","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/authority_scope"]},
"group#2339706e001217cabe72217777fe5013f9cf1cfaab8d5206f6f1ccba308dd0af":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":920,"context":"identity_access","ip":[10,990],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"2339706e001217cabe72217777fe5013f9cf1cfaab8d5206f6f1ccba308dd0af","st":[3,770,3],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities"]},
"group#27dd0a03dcfea79a20f5ef5743649f000cc409948d5432667359309a9babd9b7":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":840,"context":"identity_access","ip":[20,980],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"27dd0a03dcfea79a20f5ef5743649f000cc409948d5432667359309a9babd9b7","st":[47,920,3],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/effective_capabilities/items"]},
"group#15007f0460dd2a0022c608f45fd8fee25e2d3c98641637a2fa26f1d81d221e95":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"application_component","ip":[40,970],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"15007f0460dd2a0022c608f45fd8fee25e2d3c98641637a2fa26f1d81d221e95","st":[24,490,3],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/memory_namespace"]},
"group#fb3477d3bcb61df32b2051fa840688488d08c7e2048a0d254903ecb1baeb0794":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"application_component","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"fb3477d3bcb61df32b2051fa840688488d08c7e2048a0d254903ecb1baeb0794","st":[59,580,3],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/mode"]},
"group#1dd269f4d79630bd9c4be227f8e656326cc4a9c6008a4c693a3429313fda7cc1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":970,"context":"identity_access","ip":[10,1000],"pii":[1220,380]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"1dd269f4d79630bd9c4be227f8e656326cc4a9c6008a4c693a3429313fda7cc1","st":[72,970,3],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/principal_id"]},
"group#295c97f84257a0d5275d130872a0c3bd2f05c08fe6d1d515108b25b5de5dc044":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"structural_metadata","ip":[40,970],"pii":[70,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"295c97f84257a0d5275d130872a0c3bd2f05c08fe6d1d515108b25b5de5dc044","st":[57,900,3],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/project_id"]},
"group#e97d8ecebc10526e90b1bed677600b6a4f92c3672b51cfe9daecc8cf14b8ee01":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_1850","chunk_sha256":"0d8cae8c677b666767b984edd7e825d771b277a43d4249ab0ddffc05c79a9a27","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"e97d8ecebc10526e90b1bed677600b6a4f92c3672b51cfe9daecc8cf14b8ee01","st":[1,1000,3],"unstructured":"no","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/read_only"]},
"group#bf2aafa1ede42ce0fc32fe013371544126c3dfdb6027cad92512b98ce2d9eaaf":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[30,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bf2aafa1ede42ce0fc32fe013371544126c3dfdb6027cad92512b98ce2d9eaaf","st":[57,640,3],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/selected_agent"]},
"group#d56f084208b026e4faadcd06ba8e0a5d634ea1cbc9dd7e5ec8f7a2fc62a1a06e":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_a4bf287e6c75ef47a792e631_structured-v2_2043","chunk_sha256":"3abcfc12c4a2bf6beb00cd9f651b9c7ff9e0341e55d2a458af77762c78697f5a","source_sha256":"9324021d5d88aeb4ba8f52dd225321bbc64ccc52af0270f9c1b26f1be18ed8ea","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.6.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_a4bf287e6c75ef47a792e631"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"structural_metadata"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"d56f084208b026e4faadcd06ba8e0a5d634ea1cbc9dd7e5ec8f7a2fc62a1a06e","st":[60,960,1],"unstructured":"yes","targets":["method_result:resolve_context#/methods/resolve_context/returns/properties/session_id"]},
"group#8a7882dd0fce52ab2ef677c2fe0f665f6e34b1ce1558b718efe526a7ae2aa144":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":390,"context":"code_schema","ip":[30,980],"pii":[560,430]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"8a7882dd0fce52ab2ef677c2fe0f665f6e34b1ce1558b718efe526a7ae2aa144","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:revoke_member#/methods/revoke_member/args"]},
"group#bb57cf853ebddd696779937d709fef924edf244bab74608b5a0af7808c34fbec":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"code_schema","ip":[10,990],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"bb57cf853ebddd696779937d709fef924edf244bab74608b5a0af7808c34fbec","st":[58,1000,2],"unstructured":"no","targets":["method_input:revoke_member#/methods/revoke_member/args/additionalProperties"]},
"group#1e2cc5a14f61d95629dc50ebc1dfbabb680619187aa0680f7c833b0a92504841":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"code_schema","ip":[10,990],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"1e2cc5a14f61d95629dc50ebc1dfbabb680619187aa0680f7c833b0a92504841","st":[57,960,3],"unstructured":"yes","targets":["method_input:revoke_member#/methods/revoke_member/args/properties/project_id"]},
"group#f69f14421e28ed018f11d116b3bc40828cb4041d79dcb718fd5e1867b9cc6c51":{"direct_pii":"no","domain":"identity_access","evidence":[{"chunk_id":"chk_ver_f22e7af6a63b7e63846c6dd2_structured-v2_11572","chunk_sha256":"a6cd0bbe4a4d32ac77eaf3156fc1e9e76292cacecf65d251ca2a23bbd74a7256","source_sha256":"81cf2de45ede9aef3de7ce09d65ea9d32f662c483bbf916f6e346292b22f7763","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/refs/tags/v1.3.0/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json","version_id":"ver_f22e7af6a63b7e63846c6dd2"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"f69f14421e28ed018f11d116b3bc40828cb4041d79dcb718fd5e1867b9cc6c51","st":[60,960,1],"unstructured":"yes","targets":["method_input:revoke_member#/methods/revoke_member/args/properties/session_id"]},
"group#5b9562f0009944866e797edc284e6bdd91aea47dae0507ad9beb6ab4e74a10e5":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"code_schema","ip":[50,950],"pii":[710,590]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5b9562f0009944866e797edc284e6bdd91aea47dae0507ad9beb6ab4e74a10e5","st":[65,1000,2],"unstructured":"yes","targets":["method_result:revoke_member#/methods/revoke_member/returns"]},
"group#1d7af97c8a8019d4d46754f9e01ad5d333105caffd940f0bb77b6ef14452881b":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":470,"context":"application_component","ip":[80,930],"pii":[210,810]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1d7af97c8a8019d4d46754f9e01ad5d333105caffd940f0bb77b6ef14452881b","st":[65,630,3],"unstructured":"yes","targets":["method_result:revoke_member#/methods/revoke_member/returns/properties/project"]},
"group#a384dc70d39dc8751ecfb1bd57a0171aead400a96f85c62bc2a7caf3008517dc":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"code_schema","ip":[30,970],"pii":[120,900]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"a384dc70d39dc8751ecfb1bd57a0171aead400a96f85c62bc2a7caf3008517dc","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:select_agent#/methods/select_agent/args"]},
"group#1a37a9a640998c6abb6b7fa35ee4b6bfbdf8ac6fde7eabee3028e06f581ab197":{"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":610,"context":"code_schema","ip":[30,970],"pii":[40,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1a37a9a640998c6abb6b7fa35ee4b6bfbdf8ac6fde7eabee3028e06f581ab197","st":[58,1000,2],"unstructured":"no","targets":["method_input:select_agent#/methods/select_agent/args/additionalProperties"]},
"group#b9993ef576e4eb93c91db0a77b04ae4576d4e80848f83c1510580dd20b03fdda":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","ip":[20,990],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b9993ef576e4eb93c91db0a77b04ae4576d4e80848f83c1510580dd20b03fdda","st":[57,910,3],"unstructured":"yes","targets":["method_input:select_agent#/methods/select_agent/args/properties/agent_id"]},
"group#cbb9468c23989fc0fae9e93cb26feec2eed5c7a9c4404659eba6ff412dc16d11":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":320,"context":"structural_metadata","ip":[20,980],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"cbb9468c23989fc0fae9e93cb26feec2eed5c7a9c4404659eba6ff412dc16d11","st":[57,970,3],"unstructured":"yes","targets":["method_input:select_agent#/methods/select_agent/args/properties/project_id"]},
"group#7dfc265e7018ef1615cacc25366b913aa9e719e45c9124c941698777784264df":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[110,900],"pii":[270,730]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7dfc265e7018ef1615cacc25366b913aa9e719e45c9124c941698777784264df","st":[65,1000,2],"unstructured":"yes","targets":["method_result:select_agent#/methods/select_agent/returns"]},
"group#0ce554a919da0bc2f9a657349527f08e83e33e7a01d37dd8a663ca1e9fcf42cb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":620,"context":"application_component","ip":[220,790],"pii":[110,890]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0ce554a919da0bc2f9a657349527f08e83e33e7a01d37dd8a663ca1e9fcf42cb","st":[65,540,3],"unstructured":"yes","targets":["method_result:select_agent#/methods/select_agent/returns/properties/project"]},
"group#fdace33a9109693833dc08e104aad642d1f000c2ab557d20bd3603cdb02af2f9":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":540,"context":"code_schema","ip":[60,940],"pii":[400,610]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"fdace33a9109693833dc08e104aad642d1f000c2ab557d20bd3603cdb02af2f9","st":[65,1000,2],"unstructured":"unresolved","targets":["method_input:select_context#/methods/select_context/args"]},
"group#a141158d1399a36a1062cb8204b8ed56d879f0613166643ee01e1918ac840e31":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":680,"context":"code_schema","ip":[50,950],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"a141158d1399a36a1062cb8204b8ed56d879f0613166643ee01e1918ac840e31","st":[58,1000,2],"unstructured":"no","targets":["method_input:select_context#/methods/select_context/args/additionalProperties"]},
"group#6f07e552ac94ac9801d3a830d2b53f4ca1cb86e6e0edac6f67380374ce629b21":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":300,"context":"code_schema","ip":[30,970],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"6f07e552ac94ac9801d3a830d2b53f4ca1cb86e6e0edac6f67380374ce629b21","st":[59,760,3],"unstructured":"no","targets":["method_input:select_context#/methods/select_context/args/properties/mode"]},
"group#b3836c7985e1d2a9f8ed66f15e6d85d205539063de662973619322f2d70ed50d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":220,"context":"code_schema","ip":[50,950],"pii":[790,540]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"b3836c7985e1d2a9f8ed66f15e6d85d205539063de662973619322f2d70ed50d","st":[24,590,3],"unstructured":"yes","targets":["method_input:select_context#/methods/select_context/args/properties/personal_namespace"]},
"group#9fb9ce3de02b225f22c755a884c86a32c2be27e3e66c82e2ed8f378c5fb0e80a":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":330,"context":"code_schema","ip":[40,960],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"9fb9ce3de02b225f22c755a884c86a32c2be27e3e66c82e2ed8f378c5fb0e80a","st":[57,960,3],"unstructured":"yes","targets":["method_input:select_context#/methods/select_context/args/properties/project_id"]},
"group#7522da68df7263acbb04aff8d82ec589f54609b20a23e4dd74d57a3009e67487":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":400,"context":"structural_metadata","ip":[50,960],"pii":[470,530]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"container","source_fingerprint":"7522da68df7263acbb04aff8d82ec589f54609b20a23e4dd74d57a3009e67487","st":[65,1000,2],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns"]},
"group#0a479b9d0a0b58129b7bee80a9720f1d6ae4ebc8f53568955ef2645c4efce9dc":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":630,"context":"identity_access","ip":[20,980],"pii":[370,620]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"0a479b9d0a0b58129b7bee80a9720f1d6ae4ebc8f53568955ef2645c4efce9dc","st":[3,950,3],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents"]},
"group#08e8416450594e25f134307f21ddaef3483ea65230ccbf07eb810dfda8786c51":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":590,"context":"identity_access","ip":[30,980],"pii":[260,760]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08e8416450594e25f134307f21ddaef3483ea65230ccbf07eb810dfda8786c51","st":[57,760,3],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/allowed_agents/items"]},
"group#a07d0ff1bf7b7c154f13c6c6f63d1aada2ade366bc8cae19c9376e965a096037":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":940,"context":"identity_access","ip":[10,990],"pii":[220,780]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"policy","source_fingerprint":"a07d0ff1bf7b7c154f13c6c6f63d1aada2ade366bc8cae19c9376e965a096037","st":[65,480,3],"unstructured":"unresolved","targets":["method_result:select_context#/methods/select_context/returns/properties/authority_scope"]},
"group#20dadbb29cfbf2ec4b45c3eff49bbb54e9c5ccefd397456b5d4f2020b30a07eb":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":930,"context":"identity_access","ip":[20,980],"pii":[80,930]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"20dadbb29cfbf2ec4b45c3eff49bbb54e9c5ccefd397456b5d4f2020b30a07eb","st":[3,730,3],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities"]},
"group#e68efaf43271a4532970517e4b03bfb2eea15c7cf9d517d0db79794c486301ea":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":810,"context":"identity_access","ip":[30,980],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e68efaf43271a4532970517e4b03bfb2eea15c7cf9d517d0db79794c486301ea","st":[47,840,3],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/effective_capabilities/items"]},
"group#16b324da3b29a54a315eeeb232cecbadb145d038d9c7c89a94afe4a7ccde8425":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":370,"context":"application_component","ip":[50,950],"pii":[260,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"16b324da3b29a54a315eeeb232cecbadb145d038d9c7c89a94afe4a7ccde8425","st":[24,490,3],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/memory_namespace"]},
"group#7d93b24c4f81d062e525deb0e8f256c96b74de4e62aefb34982dd6457d1ff881":{"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","ip":[20,980],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7d93b24c4f81d062e525deb0e8f256c96b74de4e62aefb34982dd6457d1ff881","st":[59,450,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/mode"]},
"group#8dc6d9fc82af61ce45e86b3f5fa1e6f11ed898859ca37e086b3b8d58ad5b7da1":{"direct_pii":"unresolved","domain":"identity_access","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":990,"context":"identity_access","ip":[0,1000],"pii":[1430,300]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"identity","source_fingerprint":"8dc6d9fc82af61ce45e86b3f5fa1e6f11ed898859ca37e086b3b8d58ad5b7da1","st":[72,940,3],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/principal_id"]},
"group#08684bef7422be04b8bcf99010677b8769ec075533e0aa6dbb74cfe6f5354f93":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[30,970],"pii":[120,880]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"08684bef7422be04b8bcf99010677b8769ec075533e0aa6dbb74cfe6f5354f93","st":[57,930,3],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/project_id"]},
"group#63cff10cba12a4bc2de6f45679969f5720d2f44553b6d4c721dcd9d2f8536d8f":{"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_253e1c534eadebef74e71a75_structured-v2_1850","chunk_sha256":"0d8cae8c677b666767b984edd7e825d771b277a43d4249ab0ddffc05c79a9a27","source_sha256":"d387f35fdfd8e7dae996ca345fbc2e21807ec131df29502279a95ec2c66bac24","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/v1.0.0/nist.gov/SP800-53/rev4/json/NIST_SP-800-53_rev4_catalog.json","version_id":"ver_253e1c534eadebef74e71a75"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"routing":{"confidence":880,"context":"identity_access"},"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"policy","source_fingerprint":"63cff10cba12a4bc2de6f45679969f5720d2f44553b6d4c721dcd9d2f8536d8f","st":[1,990,3],"unstructured":"no","targets":["method_result:select_context#/methods/select_context/returns/properties/read_only"]},
"group#e4b32cfa7e4e1daade452ee1756f6f9a1277b2912ba2689f685dee6667f4c658":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":660,"context":"application_component","ip":[60,940],"pii":[180,830]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"e4b32cfa7e4e1daade452ee1756f6f9a1277b2912ba2689f685dee6667f4c658","st":[57,740,3],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/selected_agent"]},
"group#5d14a214a693148650c4eab5d5da8df9f46ca63052f2b2bbcf2d76b6bbfd425d":{"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":500,"context":"structural_metadata","ip":[20,990],"pii":[240,750]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"5d14a214a693148650c4eab5d5da8df9f46ca63052f2b2bbcf2d76b6bbfd425d","st":[60,960,1],"unstructured":"yes","targets":["method_result:select_context#/methods/select_context/returns/properties/session_id"]}
}"####,
    }
}
// End source-owned Jev field context.

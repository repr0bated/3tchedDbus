//! Public authoring documentation imported into the json_render sealed schema.
//! Runtime readers consume the pinned blob; they never read these source files.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const FORMAT: &str = "threetched-ui-authoring-v1";
const INSTRUCTIONS: &str =
    include_str!("../../../../deploy/config/threetched-skills/default/ui-authoring/SKILL.md");
const SOURCES: &str =
    include_str!("../../../../deploy/config/threetched-skills/default/ui-authoring/sources.json");

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuthoringDocument {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"36c88202cadc37fbea73e5a6b90c5966c7e4ac4d9ba155cd81fcec84aa2b3057","unstructured":"yes"} */ /// Stable relative reference identifier, never a runtime file path.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-path@v1"))]
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_fd9a0b4cef798d0217e1701d_structured-v3_31","chunk_sha256":"3d5f6404a76911535c75b4505fe57131edba216178f80180c9186e8886adc194","source_sha256":"9dabcd5445380d403372eca035563a4d76b407f59658489ad4d057d78a074e90","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/docs/content/demos/csx/baseline-reviewer/catalog-with-profile-ui.sef.json","version_id":"ver_fd9a0b4cef798d0217e1701d"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"055d83cb38faea82ba67d2556382b060f26d1202bf267795fb5c6610b7fe7866","unstructured":"yes"} */ /// Public upstream documentation or source reference. Any runtime link
    /// adaptations are recorded alongside the original upstream digest.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-content@v1"))]
    pub content: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_30","chunk_sha256":"f76c39069e13384ff4a8a907e1986c7305ad6c56a79cd619e29274977622c57e","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e0fabad7884a5b5d1db6645706bd14514a8fe4354ffeba89bc344ae63a89ef9b","unstructured":"yes"} */ /// Public upstream repository owning this reference.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-repository@v1"))]
    pub repository: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_30","chunk_sha256":"f76c39069e13384ff4a8a907e1986c7305ad6c56a79cd619e29274977622c57e","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"d6117908c67d8a31be835e45c47a03c54f764db217f7f7fc239722d52608eeeb","unstructured":"yes"} */ /// Exact upstream commit at capture, not a deployment assertion.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-revision@v1"))]
    pub revision: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_30","chunk_sha256":"f76c39069e13384ff4a8a907e1986c7305ad6c56a79cd619e29274977622c57e","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"529b370c074f3d9b7a9e2797c19c28a2db225e276e4b66ad112310827fec73cf","unstructured":"yes"} */ /// Path inside the upstream repository at that revision.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-source-path@v1"))]
    pub source_path: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_390","chunk_sha256":"43fd0a98b017b50cd20cf5eb6ec2051b644c4af791b461714f7338120dc67649","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"72f5545bc59aa03fb698d5a5ed09288c9339f3bc55b55795eac61a81fa4fe311","unstructured":"unresolved"} */ /// Captured content digest checked when preparing the schema.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-sha256@v1"))]
    pub sha256: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"audit","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"evidence","source_fingerprint":"b2fcac80c895f05411a1cbe2d723f8b2b290ef615e9cac6a12ec3f4cf21b5630","unstructured":"yes"} */ /// Original upstream bytes when the runtime copy has adapted links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-upstream-sha256@v1"))]
    pub upstream_sha256: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"7aec229b4d00e4e0c03f92a855fac6013f6c5db7f6cee42c9b0a0852754c1833","unstructured":"yes"} */ /// Description of the packaging-only changes to this document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-adaptation@v1"))]
    pub adaptation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UiAuthoring {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_21","chunk_sha256":"21c4c28f63df28a19eea90d1eb65a1e78fc3ff3632cfe1e0d3c44cdbb584f416","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"13299c8ae7e56aa888bb04a5db1fd1b8ab034a6678f26a0fb2be619496063483","unstructured":"yes"} */ /// Version of this public documentation envelope.
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.authoring-format@v1"))]
    pub format: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ef68181848e5d07d4463fdee5f082afc095a1e5fc2d727bf2a9e41c221406aa","unstructured":"yes"} */ /// The canonical UI-authoring skill. Reading it does not grant tools.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-instructions@v1"))]
    pub instructions: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"f5893bbcbb984e7fa2016b5c57f09c2318679ab1da76bcd50aeaadb075ebcbfb","unstructured":"yes"} */ /// All retained skill entrypoints and the shared reference set for every
    /// mode; supporting documents are selected through an admitted reader.
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.authoring-prompt-paths@v1"))]
    pub prompt_document_paths: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_6edb3e231dde9fe1f96b5994_structured-v3_0","chunk_sha256":"d7679dce24d1fc32fab919de2793fad6897a76cce8654ebc87c0d4844cf538d0","source_sha256":"55323a1f9de36d55395ff94f45c1ec39ae2b5e4ccf5d1a304b4d198a4a46a528","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/baseline-reviewer/catalog-with-profile-ui2.sef.json","version_id":"ver_6edb3e231dde9fe1f96b5994"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"91edd80384cdbfc79028675cfc939c70c2e867d4369b8ae00d130dcc6d530152","unstructured":"yes"} */ /// Public references pinned to the captured application versions.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-documents@v1"))]
    pub documents: Vec<AuthoringDocument>,
}

#[derive(Deserialize)]
struct Sources {
    format: String,
    files: Vec<Source>,
}

#[derive(Deserialize)]
struct Source {
    path: String,
    repository: String,
    commit: String,
    source_path: String,
    sha256: String,
    #[serde(default)]
    upstream_sha256: Option<String>,
    #[serde(default)]
    adaptation: Option<String>,
}

macro_rules! reference {
    ($path:literal) => {
        (
            concat!("references/upstream/", $path),
            include_str!(concat!(
                "../../../../deploy/config/threetched-skills/default/ui-authoring/references/upstream/",
                $path
            )),
        )
    };
}

macro_rules! skill {
    ($name:literal) => {
        (
            concat!("skills/", $name, "/SKILL.md"),
            include_str!(concat!(
                "../../../../deploy/config/threetched-skills/default/",
                $name,
                "/SKILL.md"
            )),
        )
    };
}

const DOCUMENTS: &[(&str, &str)] = &[
    reference!("json-render/svelte-guide.md"),
    reference!("json-render/catalog-types.ts"),
    reference!("json-render/renderer.ts"),
    reference!("json-render/schema.ts"),
    reference!("json-render/LICENSE"),
    reference!("svelte/runes.md"),
    reference!("svelte/state.md"),
    reference!("svelte/derived.md"),
    reference!("svelte/props.md"),
    reference!("svelte/markup.md"),
    reference!("svelte/render.md"),
    reference!("svelte/context.md"),
    reference!("svelte/lifecycle.md"),
    reference!("svelte/LICENSE.md"),
    reference!("kit/routing.md"),
    reference!("kit/adapter-static.md"),
    reference!("kit/single-page-apps.md"),
    reference!("kit/shallow-routing.md"),
    reference!("kit/LICENSE"),
    reference!("vite/build.md"),
    reference!("vite/env-and-mode.md"),
    reference!("vite/assets.md"),
    reference!("vite/LICENSE"),
    reference!("svelte-ai-tools/LICENSE"),
    skill!("svelte-code-writer"),
    skill!("vite"),
    skill!("core"),
    skill!("remotion"),
    skill!("remotion-best-practices"),
    skill!("web-design-guidelines"),
    skill!("building-components"),
    skill!("ai-sdk"),
    skill!("ai-elements"),
    skill!("streamdown"),
];

impl Default for UiAuthoring {
    fn default() -> Self {
        let sources: Sources = serde_json::from_str(SOURCES)
            .expect("the captured UI documentation manifest must parse");
        assert_eq!(sources.format, "3tched-ui-authoring-sources/1");
        assert_eq!(sources.files.len(), DOCUMENTS.len());
        let mut documents = Vec::with_capacity(DOCUMENTS.len());
        for &(path, content) in DOCUMENTS {
            let matching: Vec<_> = sources
                .files
                .iter()
                .filter(|item| item.path == path)
                .collect();
            assert_eq!(
                matching.len(),
                1,
                "one provenance record required for {path}"
            );
            let source = matching[0];
            assert_eq!(
                source.upstream_sha256.is_some(),
                source.adaptation.is_some()
            );
            if let Some(hash) = &source.upstream_sha256 {
                assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
            }
            if let Some(note) = &source.adaptation {
                assert!(!note.trim().is_empty() && note.len() <= 1024);
            }
            assert_eq!(
                format!("{:x}", Sha256::digest(content.as_bytes())),
                source.sha256,
                "captured UI reference changed without provenance update: {path}"
            );
            documents.push(AuthoringDocument {
                path: path.into(),
                content: content.into(),
                repository: source.repository.clone(),
                revision: source.commit.clone(),
                source_path: source.source_path.clone(),
                sha256: source.sha256.clone(),
                upstream_sha256: source.upstream_sha256.clone(),
                adaptation: source.adaptation.clone(),
            });
        }
        let guide = Self {
            format: FORMAT.into(),
            instructions: INSTRUCTIONS.into(),
            prompt_document_paths: [
                "references/upstream/json-render/svelte-guide.md",
                "references/upstream/svelte/runes.md",
                "references/upstream/svelte/render.md",
                "references/upstream/kit/adapter-static.md",
                "references/upstream/vite/assets.md",
                "skills/svelte-code-writer/SKILL.md",
                "skills/vite/SKILL.md",
                "skills/core/SKILL.md",
                "skills/remotion/SKILL.md",
                "skills/remotion-best-practices/SKILL.md",
                "skills/web-design-guidelines/SKILL.md",
                "skills/building-components/SKILL.md",
                "skills/ai-sdk/SKILL.md",
                "skills/ai-elements/SKILL.md",
                "skills/streamdown/SKILL.md",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            documents,
        };
        assert!(guide.instructions.len() <= 16 * 1024);
        assert!(guide.documents.len() <= 40);
        assert!(
            guide
                .documents
                .iter()
                .map(|doc| doc.content.len())
                .sum::<usize>()
                <= 256 * 1024
        );
        let prompt_bytes = guide
            .prompt_document_paths
            .iter()
            .map(|path| {
                guide
                    .documents
                    .iter()
                    .find(|doc| &doc.path == path)
                    .expect("prompt reference must exist in sealed documents")
                    .content
                    .len()
            })
            .sum::<usize>()
            + guide.instructions.len();
        assert!(prompt_bytes <= 96 * 1024);
        guide
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_defaults_retain_document_provenance_and_all_requested_skills() {
        let schema = super::super::json_render_schema();
        let seed = crate::projection_seed_state_from_schema(&schema);
        let state: super::super::JsonRenderState =
            simd_json::serde::from_owned_value(seed).unwrap();
        assert_eq!(state.ui_authoring.format, FORMAT);
        assert_eq!(state.ui_authoring.instructions, INSTRUCTIONS);
        assert_eq!(state.ui_authoring.documents.len(), DOCUMENTS.len());
        for doc in &state.ui_authoring.documents {
            assert_eq!(doc.revision.len(), 40);
            assert_eq!(
                format!("{:x}", Sha256::digest(doc.content.as_bytes())),
                doc.sha256
            );
        }
        assert!(
            state.ui_authoring.prompt_document_paths.len() < state.ui_authoring.documents.len()
        );
        for &(path, _) in DOCUMENTS
            .iter()
            .filter(|(path, _)| path.starts_with("skills/"))
        {
            assert!(
                state
                    .ui_authoring
                    .prompt_document_paths
                    .iter()
                    .any(|selected| selected == path)
            );
        }
        assert!(schema.fields["ui_authoring"].read_only);
    }
}

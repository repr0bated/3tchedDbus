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
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"1c0aaa1868b255504ad31989f6b215c26903c766273e1a876e0c7649f05e893c","st":[57,750,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ /// Stable relative reference identifier, never a runtime file path.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-path@v1"))]
    pub path: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"ad907b6dafd2115291f3d7fbfae607f744ac72171db125c5d143f25a9de6690e","st":[15,800,3],"unstructured":"no","semantic_type_hint":"document_content"} */ /// Public upstream documentation or source reference. Any runtime link
    /// adaptations are recorded alongside the original upstream digest.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-content@v1"))]
    pub content: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"2326df45f8cc38316d1809ab4e282c2e110e4a6a06dc5e714577d8fd7af4f12b","st":[57,700,3],"unstructured":"no","semantic_type_hint":"resource_identifier"} */ /// Public upstream repository owning this reference.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-repository@v1"))]
    pub repository: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"2c053918cf62dd5b9228d0a7538838a114b4e0aedc1b517c0f128668c47b0984","st":[76,850,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Exact upstream commit at capture, not a deployment assertion.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-revision@v1"))]
    pub revision: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"6c2416c33e66d0e68a611d2bd2457e4e0e8527c6f7f60483ea5e703056a8e6ae","st":[22,850,3],"unstructured":"no","semantic_type_hint":"file_path"} */ /// Path inside the upstream repository at that revision.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-source-path@v1"))]
    pub source_path: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_ea67b73902df68053fc810de_structured-v3_2","chunk_sha256":"2dd74dd8f1152878e8a118fa4678899bf6183b2414b811b93009e2be7fb7165c","source_sha256":"1eca2bb40dd3e1a9e30293e24f56bb78c2472605001d918d280d293132fd5b2e","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle-demos/55275d2e5b29d672c74d78eefecfd53d2d46d6d5/ssp_author_demo/test_system/au/au-3.md","version_id":"ver_ea67b73902df68053fc810de"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"1b519ca264638aad57acf94f99129882b62aa4d50cf886d73da3a236c66aefd3","st":[26,960,1],"unstructured":"no","semantic_type_hint":"hash_digest"} */ /// Captured content digest checked when preparing the schema.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-document-sha256@v1"))]
    pub sha256: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"audit","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"de079fce254bda69e837a211e948c5bb55d4042a5b59e85df59d86fe5ad43337","st":[26,950,3],"unstructured":"no","semantic_type_hint":"hash_digest"} */ /// Original upstream bytes when the runtime copy has adapted links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-upstream-sha256@v1"))]
    pub upstream_sha256: Option<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"evidence","source_fingerprint":"a65a8f59f5ed3e7ccfa301de6a7f1cd29a996d169eaf5ec8baab1b7de00cfbe3","st":[14,900,3],"unstructured":"yes","semantic_type_hint":"description"} */ /// Description of the packaging-only changes to this document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-adaptation@v1"))]
    pub adaptation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UiAuthoring {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"unresolved","source_fingerprint":"e02c5ad3973715e02633e03da5957804a842dfc0d3b6e125197b1b6bb3f3c026","st":[76,850,3],"unstructured":"no","semantic_type_hint":"version"} */ /// Version of this public documentation envelope.
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.authoring-format@v1"))]
    pub format: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_d5bab68ca342a45d64340ade_structured-v3_127","chunk_sha256":"da3e8e850c11045a6e1e81e67d064f9e4b0a5d7b7f70a6f09434c0d93107af3c","source_sha256":"d2d60c631913c95ec9f4520d419ae20af023a8296079a6b3258ad399dd0c94b5","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-tools/3bce753b76b5e200777697021a77f8dee42b2300/csx/validator/generators/oscal_complete_metaschema-COMPOSED.xml","version_id":"ver_d5bab68ca342a45d64340ade"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"7b3e939e6b1e4d8bf0d1a1076ccfbc74554c99621156114642961432a07f20d4","st":[15,750,3],"unstructured":"yes","semantic_type_hint":"document_content"} */ /// The canonical UI-authoring skill. Reading it does not grant tools.
    #[schemars(extend("x-oscal-subid" = "src.software.plugin.json-render.authoring-instructions@v1"))]
    pub instructions: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"ai_agent","evidence":[{"chunk_id":"chk_ver_26ccf2ae225542509077c822_structured-v3_0","chunk_sha256":"68321b3c58b812c3188c0048e03602b108178e61114bdbb5fda8ed31dc387ea6","source_sha256":"68321b3c58b812c3188c0048e03602b108178e61114bdbb5fda8ed31dc387ea6","source_uri":"https://raw.githubusercontent.com/usnistgov/oscal-content/f0de6d8d8c059d374f15e0ae07508d82e370fc1d/src/nist.gov/SP800-171/rev3/xml/readme.md","version_id":"ver_26ccf2ae225542509077c822"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"9d3886df242107a116fa15d64df5a7dbe9becf83114cc0b0ba3072d67c3c95ff","st":[3,900,3],"unstructured":"unresolved","semantic_type_hint":"collection"} */ /// All retained skill entrypoints and the shared reference set for every
    /// mode; supporting documents are selected through an admitted reader.
    #[schemars(extend("x-oscal-subid" = "sch.software.plugin.json-render.authoring-prompt-paths@v1"))]
    pub prompt_document_paths: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"unresolved","evidence":[{"chunk_id":"chk_ver_8a7c1cd4af7964e33b9b6e46_structured-v3_8","chunk_sha256":"81a463ba7ea8c64773ad709cefad9457bc883742e5ad1a7857a349cdaf032321","source_sha256":"5b8f6f9b8117bb42ad8466d11d1695f0be9cc31350c2a3aea770614d96d70d3f","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_mapping_schema.json","version_id":"ver_8a7c1cd4af7964e33b9b6e46"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"cheaper-inference/deepseek-v4.1-flash-1214","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"reference","source_fingerprint":"13c01cd0e530e5d349a44c054c88d9e4d708409a7a9e2aec4ddbb8b3bfb522ed","st":[3,900,3],"unstructured":"unresolved","semantic_type_hint":"collection"} */ /// Public references pinned to the captured application versions.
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

//! Model-agnostic intent taxonomy for the private Gemma workspace.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

const MAX_TAGS: usize = 256;
const MAX_KEYWORDS: usize = 64;
const MAX_TEXT_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GemmaTaxonomy {
    pub revision: u64,
    pub tags: BTreeMap<String, GemmaTag>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GemmaTag {
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_f6780474c73e60d4cb3c9aa6_structured-v3_357","chunk_sha256":"728e4e3cd277ddfc724556d35c04bfe533f50d7f474657f455f8445cac486446","source_sha256":"6bc872788f9237e3687e3434353a233b71ed54d7092ab4502f2dab56d1855ad6","source_uri":"https://pages.nist.gov/OSCAL-Reference/models/v1.2.3/mapping/json-reference/","version_id":"ver_f6780474c73e60d4cb3c9aa6"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"identifier","source_fingerprint":"fb6a16359d159bb6223cafeda99b816d047945bbdcbe77a726f45b87b99da86c","st":[57,790,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"software","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":310,"context":"code_schema","ip":[30,970],"pii":[60,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"3c9e8c1cf8f285ccd45d5c5b6a1aa8d3f419df1bb3a85926d279bac8e03c3a7a","st":[66,900,3],"unstructured":"yes","semantic_type_hint":"text"} */ pub label: String,
    /* x-3tched-field-context: {"direct_pii":"no","domain":"software","evidence":[{"chunk_id":"chk_ver_489314cd0f2450476711cec5_structured-v3_40","chunk_sha256":"6f66baf4da8d0f37ec7bdafc6454eaae01d7e247b31e5030cb7a632dd1e45c39","source_sha256":"f53c67f5f64cc49c9b3512834d2baa2f8da841cf2cc0c361e6d77ecce0f3d077","source_uri":"https://raw.githubusercontent.com/oscal-compass/compliance-trestle/ebd4da3f4758b74f4536c2b6e176a2740c573cf1/release-schemas/oscal_complete_schema.json","version_id":"ver_489314cd0f2450476711cec5"}],"evidence_sufficient":"yes","linkable_pii":"no","model":"jev-1.16.0","proprietary_ip":"no","restricted":"no","review_required":true,"rubric":"field-context-grounded-v3-shared","secret":"no","semantic_role":"content","source_fingerprint":"5c87b18fdde7c36430eaecaf60dfc66a462910e545e39c8a971e5801d6141853","st":[14,960,1],"unstructured":"yes","semantic_type_hint":"description"} */ #[serde(default)]
    pub description: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":380,"context":"application_component","ip":[40,970],"pii":[90,920]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"c307d52bb99fa107227177e01e44c19786d5a718598e581d33c031a1afbbb7c3","st":[3,1000,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub keywords: Vec<String>,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":420,"context":"code_schema","ip":[50,950],"pii":[50,960]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"1ebfc29aeb87d6dc08549d02099b683f4a54ab41e9ca65f303177e221e45a427","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ #[serde(default)]
    pub perspectives: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClassifyInput {
    pub text: String,
    #[serde(default = "default_limit")]
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TagMatch {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":360,"context":"structural_metadata","ip":[30,970],"pii":[40,970]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"reference","source_fingerprint":"a73f98ced90ec7649fa4a5f951c56bfef242343a90ce6df6228a852c90627f5d","st":[57,920,3],"unstructured":"yes","semantic_type_hint":"resource_identifier"} */ pub tag_id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":230,"context":"code_schema","ip":[20,990],"pii":[20,990]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"c94d19e1b9abbcc148e229cddfb9fb93e02df8e50e56b8cd509c52b6e94dedc3","st":[36,550,3],"unstructured":"no","semantic_type_hint":"unknown"} */ pub score: u32,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"ai_agent","evidence":[],"evidence_sufficient":"unresolved","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":270,"context":"code_schema","ip":[30,970],"pii":[70,940]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"cba2da0e48d9be665738b23df809c83dc74172097355efcb0cb965ac18012e63","st":[3,990,3],"unstructured":"yes","semantic_type_hint":"collection"} */ pub matched_keywords: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClassifyOutput {
    pub taxonomy_revision: u64,
    pub classification: Option<String>,
    pub matches: Vec<TagMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListTaxonomyInput {}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerspectiveSummary {
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":520,"context":"structural_metadata","ip":[20,980],"pii":[50,950]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"unresolved","source_fingerprint":"45209d103f41f98ae62a98f1849447c035af96a88ce5074d759056a3cdc8f567","st":[24,660,3],"unstructured":"yes","semantic_type_hint":"generic_identifier"} */ pub id: String,
    /* x-3tched-field-context: {"direct_pii":"unresolved","domain":"unresolved","evidence":[],"evidence_sufficient":"no","linkable_pii":"unresolved","model":"jev-1.16.0","proprietary_ip":"unresolved","restricted":"unresolved","review_required":true,"routing":{"confidence":340,"context":"structural_metadata","ip":[10,990],"pii":[30,980]},"rubric":"field-context-grounded-v3-shared","secret":"unresolved","semantic_role":"measurement","source_fingerprint":"bad361a9bc3d9df54f9e1c4a846a4f535571f5ac38601e7247976993b489c60c","st":[8,980,3],"unstructured":"no","semantic_type_hint":"count"} */ pub tag_count: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListPerspectivesOutput {
    pub taxonomy_revision: u64,
    pub perspectives: Vec<PerspectiveSummary>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListTagsOutput {
    pub taxonomy_revision: u64,
    pub tags: Vec<GemmaTag>,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterTagInput {
    pub expected_taxonomy_revision: u64,
    pub tag: GemmaTag,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RegisterTagOutput {
    pub taxonomy_revision: u64,
    pub created: bool,
    pub tag: GemmaTag,
}

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalyzeIntentInput {
    pub text: String,
    #[serde(default = "default_limit")]
    pub limit: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AnalyzeIntentOutput {
    pub taxonomy_revision: u64,
    pub intent: Option<String>,
    pub matches: Vec<TagMatch>,
    pub perspectives: Vec<String>,
}

fn default_limit() -> u32 {
    8
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

pub fn validate_taxonomy(taxonomy: &GemmaTaxonomy) -> Result<()> {
    ensure!(
        taxonomy.tags.len() <= MAX_TAGS,
        "Gemma taxonomy exceeds tag capacity"
    );
    for (id, tag) in &taxonomy.tags {
        validate_tag(tag)?;
        ensure!(id == &tag.id, "Gemma taxonomy key differs from tag id");
    }
    Ok(())
}

pub fn validate_tag(tag: &GemmaTag) -> Result<()> {
    ensure!(valid_id(&tag.id), "Gemma tag id is invalid");
    ensure!(
        !tag.label.trim().is_empty() && tag.label.len() <= 128,
        "Gemma tag label is invalid"
    );
    ensure!(
        tag.description.len() <= 2048,
        "Gemma tag description is too large"
    );
    ensure!(
        !tag.keywords.is_empty() && tag.keywords.len() <= MAX_KEYWORDS,
        "Gemma tag requires 1..=64 keywords"
    );
    let mut keywords = BTreeSet::new();
    for keyword in &tag.keywords {
        ensure!(
            !keyword.trim().is_empty()
                && keyword.trim() == keyword
                && keyword.len() <= 128
                && !keyword.chars().any(char::is_control),
            "Gemma tag keyword is invalid"
        );
        ensure!(
            keywords.insert(keyword.to_lowercase()),
            "Gemma tag repeats a keyword"
        );
    }
    ensure!(
        tag.perspectives.len() <= 16,
        "Gemma tag has too many perspectives"
    );
    let mut perspectives = BTreeSet::new();
    for perspective in &tag.perspectives {
        ensure!(valid_id(perspective), "Gemma perspective id is invalid");
        ensure!(
            perspectives.insert(perspective),
            "Gemma tag repeats a perspective"
        );
    }
    Ok(())
}

pub fn register_tag(
    taxonomy: &mut GemmaTaxonomy,
    input: RegisterTagInput,
) -> Result<RegisterTagOutput> {
    validate_taxonomy(taxonomy)?;
    validate_tag(&input.tag)?;
    ensure!(
        taxonomy.revision == input.expected_taxonomy_revision,
        "stale Gemma taxonomy revision"
    );
    let created = !taxonomy.tags.contains_key(&input.tag.id);
    ensure!(
        !created || taxonomy.tags.len() < MAX_TAGS,
        "Gemma taxonomy tag capacity reached"
    );
    taxonomy.revision = taxonomy
        .revision
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("Gemma taxonomy revision overflow"))?;
    taxonomy
        .tags
        .insert(input.tag.id.clone(), input.tag.clone());
    Ok(RegisterTagOutput {
        taxonomy_revision: taxonomy.revision,
        created,
        tag: input.tag,
    })
}

pub fn list_tags(taxonomy: &GemmaTaxonomy) -> Result<ListTagsOutput> {
    validate_taxonomy(taxonomy)?;
    Ok(ListTagsOutput {
        taxonomy_revision: taxonomy.revision,
        tags: taxonomy.tags.values().cloned().collect(),
    })
}

pub fn list_perspectives(taxonomy: &GemmaTaxonomy) -> Result<ListPerspectivesOutput> {
    validate_taxonomy(taxonomy)?;
    let mut counts = BTreeMap::<String, u32>::new();
    for tag in taxonomy.tags.values() {
        for perspective in &tag.perspectives {
            *counts.entry(perspective.clone()).or_default() += 1;
        }
    }
    Ok(ListPerspectivesOutput {
        taxonomy_revision: taxonomy.revision,
        perspectives: counts
            .into_iter()
            .map(|(id, tag_count)| PerspectiveSummary { id, tag_count })
            .collect(),
    })
}

fn matches(taxonomy: &GemmaTaxonomy, text: &str, limit: u32) -> Result<Vec<TagMatch>> {
    validate_taxonomy(taxonomy)?;
    ensure!(
        !text.trim().is_empty() && text.len() <= MAX_TEXT_BYTES,
        "Gemma input text must be 1..=65536 bytes"
    );
    ensure!(
        (1..=64).contains(&limit),
        "Gemma result limit must be 1..=64"
    );
    let normalized = text.to_lowercase();
    let mut matches = taxonomy
        .tags
        .values()
        .filter_map(|tag| {
            let matched_keywords: Vec<_> = tag
                .keywords
                .iter()
                .filter(|keyword| normalized.contains(&keyword.to_lowercase()))
                .cloned()
                .collect();
            (!matched_keywords.is_empty()).then(|| TagMatch {
                tag_id: tag.id.clone(),
                score: u32::try_from(matched_keywords.len()).unwrap_or(u32::MAX),
                matched_keywords,
            })
        })
        .collect::<Vec<_>>();
    matches.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| left.tag_id.cmp(&right.tag_id))
    });
    matches.truncate(limit as usize);
    Ok(matches)
}

pub fn classify(taxonomy: &GemmaTaxonomy, input: ClassifyInput) -> Result<ClassifyOutput> {
    let matches = matches(taxonomy, &input.text, input.limit)?;
    Ok(ClassifyOutput {
        taxonomy_revision: taxonomy.revision,
        classification: matches.first().map(|entry| entry.tag_id.clone()),
        matches,
    })
}

pub fn analyze_intent(
    taxonomy: &GemmaTaxonomy,
    input: AnalyzeIntentInput,
) -> Result<AnalyzeIntentOutput> {
    let matches = matches(taxonomy, &input.text, input.limit)?;
    let perspectives = matches
        .iter()
        .filter_map(|entry| taxonomy.tags.get(&entry.tag_id))
        .flat_map(|tag| tag.perspectives.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(AnalyzeIntentOutput {
        taxonomy_revision: taxonomy.revision,
        intent: matches.first().map(|entry| entry.tag_id.clone()),
        matches,
        perspectives,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag(id: &str, keywords: &[&str], perspectives: &[&str]) -> GemmaTag {
        GemmaTag {
            id: id.into(),
            label: id.into(),
            description: String::new(),
            keywords: keywords.iter().map(|value| (*value).into()).collect(),
            perspectives: perspectives.iter().map(|value| (*value).into()).collect(),
        }
    }

    #[test]
    fn registered_taxonomy_drives_deterministic_classification_and_intent() {
        let mut taxonomy = GemmaTaxonomy::default();
        register_tag(
            &mut taxonomy,
            RegisterTagInput {
                expected_taxonomy_revision: 0,
                tag: tag("deploy", &["release", "deploy"], &["operational"]),
            },
        )
        .unwrap();
        register_tag(
            &mut taxonomy,
            RegisterTagInput {
                expected_taxonomy_revision: 1,
                tag: tag("review", &["review"], &["analytical"]),
            },
        )
        .unwrap();
        let result = classify(
            &taxonomy,
            ClassifyInput {
                text: "Review the release before deploy".into(),
                limit: 8,
            },
        )
        .unwrap();
        assert_eq!(result.classification.as_deref(), Some("deploy"));
        let intent = analyze_intent(
            &taxonomy,
            AnalyzeIntentInput {
                text: "review release".into(),
                limit: 8,
            },
        )
        .unwrap();
        assert_eq!(intent.perspectives, vec!["analytical", "operational"]);
    }

    #[test]
    fn invalid_or_stale_registration_never_mutates_taxonomy() {
        let mut taxonomy = GemmaTaxonomy::default();
        let before = taxonomy.clone();
        assert!(
            register_tag(
                &mut taxonomy,
                RegisterTagInput {
                    expected_taxonomy_revision: 1,
                    tag: tag("deploy", &["deploy"], &[]),
                },
            )
            .is_err()
        );
        assert_eq!(taxonomy, before);
    }
}

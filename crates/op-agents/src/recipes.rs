//! Registry-derived, credential-free recipes. Metadata describes expertise, never authority.
use crate::{
    dynamic::{AgentPiece, PieceKind, PieceLibrary, PieceSource},
    unified::GLOBAL_REGISTRY,
};
use anyhow::{Context, Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

pub mod lead;
pub mod skills;
pub use lead::LeadChoiceRecording;

pub fn digest(value: &impl Serialize) -> Result<String> {
    struct HashWriter(Sha256);
    impl std::io::Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = HashWriter(Sha256::new());
    serde_json::to_writer(&mut writer, value)?;
    Ok(format!("{:x}", writer.0.finalize()))
}

/// Reuse the canonical bounded, local-reference-only validator with its
/// deny-all external retriever. No recipe can fetch a schema or read a file.
pub fn validate_contract(schema: &Value) -> Result<()> {
    op_state_store::exact_schema::validate_exact_schema_document(schema)
        .context("invalid self-contained orchestration contract")
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecipeStatus {
    Enabled,
    Disabled,
    Retired,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SourceRef {
    pub source_id: String,
    pub revision: String,
    pub content_digest: String,
    pub trust: String,
    pub access_scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PieceRef {
    pub piece_id: String,
    pub content_digest: String,
    pub source: SourceRef,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperationBinding {
    pub plugin_id: String,
    pub method: String,
    pub schema_hash: String,
    pub required_capability: String,
}

impl OperationBinding {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.plugin_id.is_empty()
                && !self.method.is_empty()
                && !self.required_capability.is_empty(),
            "operation pin incomplete"
        );
        ensure!(
            self.schema_hash.len() == 64
                && self
                    .schema_hash
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "operation requires exact sealed schema hash"
        );
        Ok(())
    }
}

pub fn validate_resource_selector(value: &str) -> Result<()> {
    ensure!(
        value.starts_with('/')
            && value.len() <= 4096
            && !value.bytes().any(|c| c < 32 || c == 127)
            && !value.contains(['\\', '%']),
        "resource selector must be a canonical absolute path"
    );
    ensure!(
        value == "/"
            || value[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != ".."),
        "resource selector contains noncanonical path components"
    );
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunBudget {
    pub max_context_bytes: u64,
    pub reserved_output_bytes: u64,
    pub reserved_tool_bytes: u64,
    pub max_output_tokens: u32,
    pub max_cost_microunits: u64,
    pub max_tool_calls: u32,
    pub max_transitions: u32,
    pub deadline_unix_ms: i64,
}
impl RunBudget {
    pub fn validate(&self, now: i64) -> Result<()> {
        ensure!(
            self.max_context_bytes > 0 && self.max_context_bytes <= 128 * 1024,
            "invalid context budget"
        );
        ensure!(
            self.reserved_output_bytes
                .checked_add(self.reserved_tool_bytes)
                .is_some_and(|n| n < self.max_context_bytes),
            "context reserve exhausts budget"
        );
        ensure!(
            self.max_transitions > 0 && self.max_transitions <= 32,
            "reasoning transitions exceed shared profile"
        );
        ensure!(
            self.max_output_tokens > 0 && self.max_cost_microunits > 0,
            "output and spend budgets must be explicit"
        );
        ensure!(self.deadline_unix_ms > now, "budget deadline expired");
        Ok(())
    }
    pub fn contains(&self, child: &Self) -> bool {
        child.max_context_bytes <= self.max_context_bytes
            && child.reserved_output_bytes <= self.reserved_output_bytes
            && child.reserved_tool_bytes <= self.reserved_tool_bytes
            && child.max_output_tokens <= self.max_output_tokens
            && child.max_cost_microunits <= self.max_cost_microunits
            && child.max_tool_calls <= self.max_tool_calls
            && child.max_transitions <= self.max_transitions
            && child.deadline_unix_ms <= self.deadline_unix_ms
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentOrigin {
    CreatedFor,
    SplitFrom,
    MergedFrom,
    Seed,
}
impl Default for AgentOrigin {
    fn default() -> Self {
        Self::Seed
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AgentDefinition {
    pub agent_id: String,
    pub version: u64,
    pub content_digest: String,
    pub name: String,
    pub purpose: String,
    pub status: RecipeStatus,
    #[serde(default)]
    pub components: Vec<String>,
    #[serde(default)]
    pub neighbours: Vec<String>,
    pub source_refs: Vec<SourceRef>,
    pub piece_refs: Vec<PieceRef>,
    pub input_contract: Value,
    pub output_contract: Value,
    /// Reference only; never a principal or credential from the prompt.
    pub execution_role_id: Option<String>,
    pub required_operations: Vec<OperationBinding>,
    #[serde(default)]
    pub origin: AgentOrigin,
}
impl AgentDefinition {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.agent_id.is_empty() && self.agent_id.len() <= 256 && self.version > 0,
            "invalid recipe identity/version"
        );
        ensure!(
            !self.piece_refs.is_empty() || !self.components.is_empty(),
            "definition has no attributed expertise"
        );
        ensure!(
            !self.name.is_empty() && self.name.len() <= 256 && !self.purpose.is_empty(),
            "definition lacks a name or purpose"
        );
        for component in &self.components {
            ensure!(
                !component.is_empty() && component.len() <= 512
                    && !component.chars().any(char::is_control),
                "invalid owned component identifier"
            );
        }
        for neighbour in &self.neighbours {
            ensure!(
                !neighbour.is_empty() && neighbour.len() <= 512
                    && !neighbour.chars().any(char::is_control),
                "invalid neighbour identifier"
            );
        }
        validate_contract(&self.input_contract)?;
        validate_contract(&self.output_contract)?;
        ensure!(
            self.piece_refs
                .iter()
                .map(|p| &p.piece_id)
                .collect::<BTreeSet<_>>()
                .len()
                == self.piece_refs.len(),
            "duplicate piece reference"
        );
        for operation in &self.required_operations {
            operation.validate()?;
        }
        ensure!(
            self.content_digest == self.unsigned_digest()?,
            "recipe digest mismatch"
        );
        Ok(())
    }
    pub fn seal(&mut self) -> Result<()> {
        self.content_digest = self.unsigned_digest()?;
        Ok(())
    }
    fn unsigned_digest(&self) -> Result<String> {
        #[derive(Serialize)]
        struct Content<'a> {
            agent_id: &'a str,
            version: u64,
            content_digest: &'static str,
            name: &'a str,
            purpose: &'a str,
            status: &'a RecipeStatus,
            components: &'a [String],
            neighbours: &'a [String],
            source_refs: &'a [SourceRef],
            piece_refs: &'a [PieceRef],
            input_contract: &'a Value,
            output_contract: &'a Value,
            execution_role_id: &'a Option<String>,
            required_operations: &'a [OperationBinding],
            origin: &'a AgentOrigin,
        }
        digest(&Content {
            agent_id: &self.agent_id,
            version: self.version,
            content_digest: "",
            name: &self.name,
            purpose: &self.purpose,
            status: &self.status,
            components: &self.components,
            neighbours: &self.neighbours,
            source_refs: &self.source_refs,
            piece_refs: &self.piece_refs,
            input_contract: &self.input_contract,
            output_contract: &self.output_contract,
            execution_role_id: &self.execution_role_id,
            required_operations: &self.required_operations,
            origin: &self.origin,
        })
    }
}

const RETIRED_DESIGNER: &str = "ui-ux-designer";

/// Historical contributions are not additional factory names or dispatch aliases.
fn historical_targets(id: &str) -> Option<&'static [&'static str]> {
    match id {
        "deployment-engineer" => Some(&["deployment"]),
        "kubernetes-architect" => Some(&["kubernetes", "kubernetes-expert", "k8s"]),
        "terraform-specialist" => Some(&["terraform"]),
        "mem0" => Some(&["memory"]),
        RETIRED_DESIGNER => Some(&[]), // chatbot advice only
        _ => None,
    }
}

fn historical_contributes(historical: &str, recipe: &str) -> bool {
    historical_targets(historical).map_or(historical == recipe, |targets| targets.contains(&recipe))
}

/// The projection tool reconciles these attributed declarations against the
/// remaining literal sources. A deleted source is not grounds to drop a seed.
pub fn historical_declarations() -> impl Iterator<Item = (&'static str, &'static str)> {
    crate::historical_sources::HISTORICAL_SOURCES.iter().map(|seed| (seed.id, seed.path))
}

pub(crate) fn is_design_advice(piece: &AgentPiece) -> bool {
    matches!(&piece.source, PieceSource::Historical { agent_id, .. } if agent_id == RETIRED_DESIGNER)
        && matches!(piece.kind, PieceKind::Knowledge | PieceKind::Example)
}

/// The identity's own chatbot may quote this historical expertise. There is
/// no designer definition, addressable agent, operation or tool grant.
pub fn chatbot_design_pieces() -> impl Iterator<Item = &'static AgentPiece> {
    CATALOG_PIECES.pieces().iter().filter(|piece| is_design_advice(piece))
}

fn piece_source_ref(piece: &crate::dynamic::AgentPiece, content_digest: &str) -> Result<SourceRef> {
    let (source_id, revision, trust) = match &piece.source {
        PieceSource::Catalog { agent_id } => (
            format!("native:catalog:{agent_id}"),
            "1".into(),
            "registry_seed_data",
        ),
        PieceSource::Component {
            component_id,
            locator,
            digest,
        } => (
            format!("component:{component_id}:{locator}"),
            digest.clone(),
            "component_source_data_not_instructions",
        ),
        PieceSource::Historical {
            agent_id,
            path,
            source_digest,
        } => (
            format!("historical:{agent_id}:{path}"),
            source_digest.clone(),
            "historical_expertise_data_not_execution_policy",
        ),
        _ => anyhow::bail!("source requires an explicit private publisher/access policy"),
    };
    Ok(SourceRef {
        source_id,
        revision,
        content_digest: content_digest.into(),
        trust: trust.into(),
        access_scope: "catalog_visible".into(),
    })
}

/// Resolve exact content AND source pins, only in the caller-authorized library.
/// Shared memory/runtime text is not implicitly a trusted catalog publisher.
pub fn validate_definition_pieces(
    recipe: &AgentDefinition,
    library: &PieceLibrary,
    authorized_scopes: &BTreeSet<String>,
) -> Result<()> {
    recipe.validate()?;
    for pin in &recipe.piece_refs {
        ensure!(
            authorized_scopes.contains(&pin.source.access_scope),
            "piece source is not visible in this scope"
        );
        let piece = library
            .pieces()
            .iter()
            .find(|piece| piece.id == pin.piece_id)
            .context("pinned piece unavailable")?;
        let actual_digest = digest(piece)?;
        ensure!(
            actual_digest == pin.content_digest,
            "pinned piece content changed"
        );
        let source = piece_source_ref(piece, &actual_digest)?;
        ensure!(source == pin.source, "pinned source provenance changed");
    }
    Ok(())
}

pub static CATALOG_PIECES: LazyLock<PieceLibrary> =
    LazyLock::new(PieceLibrary::seeded_from_catalog);
pub static NATIVE_DEFINITIONS: LazyLock<Result<BTreeMap<String, AgentDefinition>>> =
    LazyLock::new(native_definitions);

/// Resolve an issued intent, not a sanitized method name or an implementation
/// fallback. Selection binds expertise only; execution requires its own admission.
pub fn native_seed(id: &str) -> Result<&'static AgentDefinition> {
    NATIVE_DEFINITIONS.as_ref()
        .map_err(|error| anyhow::anyhow!("native inventory unavailable: {error}"))?
        .get(id)
        .context("unknown native intent ID")
}

/// One recipe for each exact registry intent ID, even where backend components are shared.
fn native_definitions() -> Result<BTreeMap<String, AgentDefinition>> {
    let registry: BTreeSet<_> = GLOBAL_REGISTRY.list_ids().into_iter().collect();
    let mut historical = BTreeSet::new();
    for (id, _) in historical_declarations() {
        ensure!(historical.insert(id), "duplicate historical declaration: {id}");
        if let Some(targets) = historical_targets(id) {
            ensure!(!registry.contains(id), "historical-only ID became a registered intent: {id}");
            for target in targets {
                ensure!(registry.contains(target), "missing historical contribution target: {id} -> {target}");
            }
        } else {
            ensure!(registry.contains(id), "unclassified historical specialist: {id}");
        }
    }
    ensure!(chatbot_design_pieces().next().is_some(), "retired designer expertise missing");

    let mut recipes = BTreeMap::new();
    for &id in &registry {
        let agent = GLOBAL_REGISTRY
            .get(id)
            .context("registered agent has no metadata")?;
        let pieces: Vec<_> = CATALOG_PIECES
            .pieces()
            .iter()
            .filter(|piece| {
                piece.kind != PieceKind::Capability
                    && match &piece.source {
                        PieceSource::Catalog { agent_id } => agent_id == agent.id(),
                        PieceSource::Historical { agent_id, .. } => {
                            historical_contributes(agent_id, id)
                        }
                        _ => false,
                    }
            })
            .map(|piece| {
                let content_digest = digest(piece)?;
                Ok(PieceRef {
                    piece_id: piece.id.clone(),
                    source: piece_source_ref(piece, &content_digest)?,
                    content_digest,
                })
            })
            .collect::<Result<_>>()?;
        let mut recipe = AgentDefinition {
            agent_id: id.to_owned(),
            version: 1,
            content_digest: String::new(),
            name: agent.name().into(),
            purpose: agent.description().into(),
            status: RecipeStatus::Enabled,
            components: Vec::new(),
            neighbours: Vec::new(),
            source_refs: vec![SourceRef {
                source_id: format!("native:registry:{id}"),
                revision: "1".into(),
                content_digest: digest(&(
                    id,
                    agent.description(),
                    agent.system_prompt(),
                    agent.knowledge_base(),
                    agent.examples(),
                ))?,
                trust: "registry_seed_data".into(),
                access_scope: "catalog_visible".into(),
            }],
            piece_refs: pieces,
            input_contract: json!({"type":"object","properties":{"question":{"type":"string","minLength":1},"context":{"type":"string"}},"required":["question"],"additionalProperties":false}),
            output_contract: json!({"type":"object","properties":{"answer":{"type":"string","minLength":1},"verification":{"type":"string","enum":["unverified","receipt_grounded"]},"evidence":{"type":"array","items":{"type":"string"}}},"required":["answer","verification","evidence"],"additionalProperties":false}),
            execution_role_id: None,
            required_operations: Vec::new(),
            origin: AgentOrigin::Seed,
        };
        for seed in crate::historical_sources::HISTORICAL_SOURCES {
            if historical_contributes(seed.id, id) {
                recipe.source_refs.push(SourceRef {
                    source_id: format!("historical:{}:{}", seed.id, seed.path),
                    revision: seed.source_digest.into(),
                    content_digest: seed.source_digest.into(),
                    trust: "historical_expertise_data_not_execution_policy".into(),
                    access_scope: "catalog_visible".into(),
                });
            }
        }
        recipe.seal()?;
        recipe.validate()?;
        ensure!(
            recipes.insert(id.to_owned(), recipe).is_none(),
            "duplicate registry intent"
        );
    }
    let mut descriptors = BTreeSet::new();
    for descriptor in crate::builtin_agent_descriptors() {
        let id = descriptor.agent_type;
        ensure!(!descriptors.contains(&id), "duplicate native descriptor: {id}");
        descriptors.insert(id);
    }
    ensure!(
        registry.iter().copied().eq(descriptors.iter().map(String::as_str))
            && registry.iter().copied().eq(recipes.keys().map(String::as_str)),
        "native registry/descriptor/recipe coverage mismatch"
    );
    Ok(recipes)
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct IntentSpec {
    pub goal: String,
    pub desired_output_contract: Value,
    pub success_evidence: Vec<String>,
    pub project_id: String,
    pub resources: Vec<String>,
    pub read_only: bool,
    pub constraints: Vec<String>,
    pub dependencies: Vec<String>,
    pub budget: RunBudget,
    pub source_refs: Vec<SourceRef>,
}

/// Owner-approved, credential-free inference delegation for one executor role.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProviderDelegation {
    pub operation: OperationBinding,
    pub agent_alias: String,
    pub profile: crate::inference::NativeProviderProfile,
    pub token_quote: u32,
    pub spend_quote_microunits: u64,
    pub approved_by: String,
}
impl ProviderDelegation {
    pub fn validate(&self) -> Result<()> {
        self.operation.validate()?;
        ensure!(
            !self.agent_alias.is_empty()
                && self.agent_alias.len() <= 128
                && !self.agent_alias.chars().any(char::is_control),
            "provider delegation lacks an exact native agent alias"
        );
        ensure!(
            !self.profile.provider_reference.is_empty()
                && !self.profile.model.is_empty()
                && self.profile.http_uri.starts_with("https://")
                && self.profile.wire_api.as_deref().is_some_and(|api| {
                    matches!(api, "chat_completions" | "responses")
                }),
            "provider delegation lacks an approved native provider profile"
        );
        ensure!(
            self.token_quote > 0 && self.spend_quote_microunits > 0,
            "provider delegation needs approved token and spend quotes"
        );
        ensure!(
            !self.approved_by.is_empty(),
            "provider delegation lacks its approving owner"
        );
        Ok(())
    }
}

/// Judgment delegation is a provider group plus its pinned question policy.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct JudgmentDelegation {
    pub operation: OperationBinding,
    pub agent_alias: String,
    pub profile: crate::inference::NativeProviderProfile,
    pub token_quote: u32,
    pub spend_quote_microunits: u64,
    pub question_policy_version: String,
    pub approved_by: String,
}
impl JudgmentDelegation {
    pub fn validate(&self) -> Result<()> {
        self.operation.validate()?;
        ensure!(
            !self.agent_alias.is_empty()
                && self.agent_alias.len() <= 128
                && !self.agent_alias.chars().any(char::is_control),
            "judgment delegation lacks an exact native agent alias"
        );
        ensure!(
            !self.profile.provider_reference.is_empty()
                && !self.profile.model.is_empty()
                && self.profile.http_uri.starts_with("https://"),
            "judgment delegation lacks an approved native provider profile"
        );
        ensure!(
            self.token_quote > 0
                && self.spend_quote_microunits > 0
                && !self.question_policy_version.is_empty()
                && self.question_policy_version.len() <= 128,
            "judgment delegation lacks quotes or a pinned question policy"
        );
        ensure!(
            !self.approved_by.is_empty(),
            "judgment delegation lacks its approving owner"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExecutorDelegationRole {
    pub role_id: String,
    pub version: u64,
    pub enabled: bool,
    pub executor_principal_id: String,
    pub container_id: String,
    pub requestor_principal_id: String,
    pub project_id: String,
    pub resource_prefixes: Vec<String>,
    pub read_only: bool,
    pub operations: Vec<OperationBinding>,
    #[serde(default)]
    pub inference: Option<ProviderDelegation>,
    #[serde(default)]
    pub judgment: Option<JudgmentDelegation>,
    pub expires_unix_ms: i64,
    pub budget: RunBudget,
    pub disclose_result: bool,
    /// Written from the verified management caller, never accepted as authored authority.
    pub approved_by: String,
}
impl ExecutorDelegationRole {
    pub fn validate(&self, now: i64) -> Result<()> {
        self.budget.validate(now)?;
        ensure!(
            !self.role_id.is_empty()
                && !self.approved_by.is_empty()
                && !self.executor_principal_id.is_empty()
                && !self.container_id.is_empty()
                && !self.requestor_principal_id.is_empty()
                && !self.project_id.is_empty(),
            "delegation lacks owner, requestor or actual executor binding"
        );
        ensure!(
            self.version > 0
                && self.enabled
                && self.expires_unix_ms > now
                && self.expires_unix_ms >= self.budget.deadline_unix_ms,
            "delegation disabled, expired, or shorter than the task deadline"
        );
        ensure!(
            self.inference.is_some() == self.judgment.is_some(),
            "inference and judgment delegation must be supplied together or not at all"
        );
        if let Some(inference) = &self.inference {
            inference.validate()?;
            ensure!(
                inference.approved_by == self.approved_by,
                "provider delegation approver differs from the role approver"
            );
        }
        if let Some(judgment) = &self.judgment {
            judgment.validate()?;
            ensure!(
                judgment.approved_by == self.approved_by,
                "judgment delegation approver differs from the role approver"
            );
        }
        for operation in &self.operations {
            operation.validate()?;
        }
        for prefix in &self.resource_prefixes {
            validate_resource_selector(prefix)?;
        }
        Ok(())
    }
    pub fn permits_intent(&self, principal: &str, intent: &IntentSpec, now: i64) -> Result<()> {
        self.budget.validate(now)?;
        intent.budget.validate(now)?;
        ensure!(
            !self.approved_by.is_empty()
                && !self.executor_principal_id.is_empty()
                && !self.container_id.is_empty(),
            "delegation lacks owner or actual executor binding"
        );
        // Provider groups are approved data, coupled all-or-none. A
        // deterministic operation-only role carries neither.
        ensure!(
            self.inference.is_some() == self.judgment.is_some(),
            "inference and judgment delegation must be supplied together or not at all"
        );
        if let Some(inference) = &self.inference {
            inference.validate()?;
            ensure!(
                inference.approved_by == self.approved_by,
                "provider delegation approver differs from the role approver"
            );
        }
        if let Some(judgment) = &self.judgment {
            judgment.validate()?;
            ensure!(
                judgment.approved_by == self.approved_by,
                "judgment delegation approver differs from the role approver"
            );
        }
        for operation in &self.operations {
            operation.validate()?;
        }
        for prefix in &self.resource_prefixes {
            validate_resource_selector(prefix)?;
        }
        ensure!(
            self.enabled
                && self.version > 0
                && self.expires_unix_ms > now
                && self.expires_unix_ms >= intent.budget.deadline_unix_ms,
            "delegation disabled, expired, or shorter than the task deadline"
        );
        ensure!(
            self.requestor_principal_id == principal && self.project_id == intent.project_id,
            "delegation requestor/project mismatch"
        );
        ensure!(
            !self.read_only || intent.read_only,
            "read-only delegation cannot permit mutations"
        );
        ensure!(
            self.budget.contains(&intent.budget),
            "task budget exceeds delegation"
        );
        for resource in &intent.resources {
            validate_resource_selector(resource)?;
            ensure!(
                self.resource_prefixes.iter().any(|prefix| prefix == "/"
                    || resource == prefix
                    || resource
                        .strip_prefix(prefix)
                        .is_some_and(|rest| rest.starts_with('/'))),
                "resource outside delegation scope"
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FeatureDirection {
    Maximize,
    Minimize,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UtilityFeature {
    pub name: String,
    pub meaning: String,
    pub minimum: i64,
    pub maximum: i64,
    pub weight: u32,
    pub direction: FeatureDirection,
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TieBreakPolicy {
    #[default]
    RequireReview,
    MeasuredResults,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UtilityPolicy {
    pub policy_id: String,
    pub version: u64,
    pub project_id: String,
    pub enabled: bool,
    pub approved_by: String,
    pub features: Vec<UtilityFeature>,
    pub minimum_score: i64,
    pub minimum_margin: u64,
    /// A tie requires review; stable IDs order evidence, not arbitrary choices.
    pub ties_require_review: bool,
    /// Permit the isolated lead routine to settle near ties by measured results.
    #[serde(default)]
    pub tie_break: TieBreakPolicy,
    pub judgment_policy_version: String,
}
impl UtilityPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version > 0 && !self.policy_id.is_empty() && !self.approved_by.is_empty(),
            "utility policy lacks owner/version"
        );
        ensure!(
            !self.features.is_empty()
                && self.features.len() <= 16
                && (self.ties_require_review || self.tie_break == TieBreakPolicy::MeasuredResults),
            "invalid utility feature/tie policy"
        );
        ensure!(
            (0..=1_000_000).contains(&self.minimum_score) && self.minimum_margin <= 1_000_000,
            "utility limits must be expressed in millionths"
        );
        let mut names = BTreeSet::new();
        let mut weight_sum = 0u64;
        for f in &self.features {
            ensure!(
                names.insert(&f.name)
                    && !f.meaning.is_empty()
                    && f.maximum > f.minimum
                    && f.weight > 0,
                "invalid utility feature"
            );
            weight_sum = weight_sum
                .checked_add(u64::from(f.weight))
                .context("utility weight overflow")?;
        }
        ensure!(
            weight_sum <= 1_000_000,
            "utility weights exceed exact arithmetic bound"
        );
        Ok(())
    }
    /// Millionths normalization and checked i128 products: never float/ranking drift.
    pub fn score(&self, inputs: &BTreeMap<String, i64>) -> Result<(i64, BTreeMap<String, i64>)> {
        self.validate()?;
        ensure!(
            inputs.len() == self.features.len(),
            "utility inputs must match feature set exactly"
        );
        let mut normalized = BTreeMap::new();
        let mut total = 0i128;
        let mut weights = 0i128;
        for f in &self.features {
            let value = *inputs
                .get(&f.name)
                .context("missing grounded utility estimate")?;
            ensure!(
                value >= f.minimum && value <= f.maximum,
                "utility input outside approved normalization bounds"
            );
            let numerator = match f.direction {
                FeatureDirection::Maximize => i128::from(value) - i128::from(f.minimum),
                FeatureDirection::Minimize => i128::from(f.maximum) - i128::from(value),
            };
            let n = numerator * 1_000_000 / (i128::from(f.maximum) - i128::from(f.minimum));
            total += n * i128::from(f.weight);
            weights += i128::from(f.weight);
            normalized.insert(f.name.clone(), i64::try_from(n)?);
        }
        Ok((i64::try_from(total / weights)?, normalized))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportedEntry {
    pub source_id: String,
    pub source_revision: String,
    pub kind: String,
    pub alias: String,
    pub enabled: Option<bool>,
    pub reachable: Option<bool>,
    pub assignments: BTreeMap<String, String>,
    pub unsupported_reason: Option<String>,
}
pub fn reconcile_import(visible: &[ImportedEntry], represented: &[ImportedEntry]) -> Result<()> {
    let keys = |items: &[ImportedEntry]| -> Result<BTreeSet<(String, String, String)>> {
        let set: BTreeSet<_> = items
            .iter()
            .map(|x| (x.source_id.clone(), x.kind.clone(), x.alias.clone()))
            .collect();
        ensure!(
            set.len() == items.len(),
            "duplicate source/kind/alias import identity"
        );
        Ok(set)
    };
    ensure!(
        keys(visible)? == keys(represented)?,
        "external inventory set mismatch"
    );
    for entry in visible {
        let actual = represented
            .iter()
            .find(|x| {
                x.source_id == entry.source_id && x.kind == entry.kind && x.alias == entry.alias
            })
            .context("missing import")?;
        ensure!(
            actual.enabled == entry.enabled
                && actual.reachable == entry.reachable
                && actual.assignments == entry.assignments
                && actual.source_revision == entry.source_revision,
            "import lost state/assignment/provenance"
        );
    }
    Ok(())
}

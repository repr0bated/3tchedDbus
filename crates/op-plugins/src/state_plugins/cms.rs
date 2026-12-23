//! Native schema-defined CMS. Generated business blueprints are data, not code.
//! Private CMS state is persisted by the runtime's Cozo document owner.
use super::plugin_scaffold_helpers::method_decl_from_schemars_with_output;
use anyhow::{Result, bail};
use async_trait::async_trait;
use op_state::{ApplyResult, Checkpoint, PluginCapabilities, StateDiff, StatePlugin};
use op_state_store::{CapabilityDecl, PluginSchema, SideEffect};
use serde::{Deserialize, Serialize};
use simd_json::OwnedValue;

macro_rules! record {
    ($(#[$meta:meta])* $name:ident { $($fields:tt)* }) => {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
        #[serde(deny_unknown_fields)]
        $(#[$meta])*
        pub struct $name { $($fields)* }
    }
}
macro_rules! choices {
    ($name:ident { $($variants:tt)* }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variants)* }
    }
}
choices!(SourceKind {
    GoogleDrive,
    Library,
    Repository,
    Artifact
});
choices!(Visibility { Private, Public });
choices!(FieldKind {
    Text,
    Integer,
    Boolean,
    Decimal,
    Date,
    Choice,
    Reference,
    FileHandle
});
choices!(EditorialStatus {
    Draft,
    InReview,
    Approved,
    Rejected,
    Published,
    Archived
});
choices!(ReviewDecision { Approve, Reject });
record!(BusinessSource { pub kind: SourceKind, pub reference: String, pub sha256: Option<String> });
record!(BusinessCandidate { pub id: String, pub title: String, pub description: String, pub source: BusinessSource });
record!(#[doc = "A cited candidate mapping, not a compliance determination."] ControlReference { pub framework: String, pub control_id: String, pub source_uri: String, pub source_sha256: String });
record!(FieldDefinition {
    pub id: String, pub label: String, pub kind: FieldKind, pub required: bool,
    pub visibility: Visibility, pub choices: Vec<String>, pub reference_type: Option<String>,
    pub control_references: Vec<ControlReference>,
});
record!(ContentType { pub id: String, pub label: String, pub fields: Vec<FieldDefinition> });
record!(BusinessDefinition { pub source_sha256: String, pub content_types: Vec<ContentType>, pub control_references: Vec<ControlReference> });
record!(#[doc = "A reference to the admitted runtime request, not a completed ledger receipt."] RequestReference { pub operation_id: String, pub request_event_hash: String });
record!(Blueprint {
    pub candidate: BusinessCandidate, pub revision: u64, pub definition: Option<BusinessDefinition>,
    pub status: EditorialStatus, pub request: RequestReference,
});
record!(Site {
    pub id: String, pub title: String, pub blueprint_id: String, pub blueprint_revision: u64,
    pub definition: BusinessDefinition, pub request: RequestReference,
});
record!(FileHandle { pub handle: String, pub sha256: String });
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum FieldValue {
    Text(String),
    Integer(i64),
    Boolean(bool),
    Decimal(String),
    Date(String),
    Choice(String),
    Reference(String),
    FileHandle(FileHandle),
}
record!(FieldAssignment { pub field_id: String, pub value: FieldValue });
record!(EntryVersion { pub revision: u64, pub status: EditorialStatus, pub fields: Vec<FieldAssignment>, pub request: RequestReference });
record!(Entry { pub id: String, pub content_type: String, pub current: EntryVersion, pub published_revision: Option<u64> });
record!(PublishedEntry { pub id: String, pub content_type: String, pub revision: u64, pub fields: Vec<FieldAssignment> });
record!(RegisterBusinessesInput { pub candidates: Vec<BusinessCandidate> });
record!(RegisterBusinessesOutput { pub blueprints: Vec<Blueprint> });
record!(DefineBusinessInput { pub id: String, pub expected_revision: u64, pub definition: BusinessDefinition });
record!(ReviewBusinessInput { pub id: String, pub expected_revision: u64, pub decision: ReviewDecision });
record!(BusinessInput { pub id: String });
record!(BusinessOutput { pub blueprint: Blueprint });
record!(PageInput { pub offset: usize, pub limit: usize });
record!(BusinessListOutput { pub blueprints: Vec<Blueprint>, pub total: usize, pub next_offset: Option<usize> });
record!(CreateSiteInput { pub id: String, pub title: String, pub blueprint_id: String, pub blueprint_revision: u64 });
record!(SiteInput { pub site_id: String });
record!(SiteOutput { pub site: Site });
record!(SiteListOutput { pub sites: Vec<Site>, pub total: usize, pub next_offset: Option<usize> });
record!(PutEntryInput { pub site_id: String, pub id: String, pub content_type: String, pub expected_revision: u64, pub fields: Vec<FieldAssignment> });
record!(EntryInput { pub site_id: String, pub id: String });
record!(EntryRevisionInput { pub site_id: String, pub id: String, pub expected_revision: u64 });
record!(ReviewEntryInput { pub site_id: String, pub id: String, pub expected_revision: u64, pub decision: ReviewDecision });
record!(EntryOutput { pub entry: Entry });
record!(EntryPageInput { pub site_id: String, pub offset: usize, pub limit: usize });
record!(EntryListOutput { pub entries: Vec<Entry>, pub total: usize, pub next_offset: Option<usize> });
record!(VersionListOutput { pub versions: Vec<EntryVersion> });
record!(PublishedOutput { pub entry: PublishedEntry });
#[derive(Debug, Clone, Default, Serialize, Deserialize, schemars::JsonSchema)]
pub struct CmsState {
    pub available: bool,
}

pub struct CmsPlugin;
#[async_trait]
impl StatePlugin for CmsPlugin {
    fn name(&self) -> &str {
        "cms"
    }
    fn version(&self) -> &str {
        "1.0.0"
    }
    fn schema(&self) -> Option<PluginSchema> {
        Some(cms_schema().subsidiary(|capability| {
            matches!(
                capability,
                "cms.read"
                    | "cms.define"
                    | "cms.review"
                    | "cms.write"
                    | "cms.publish"
                    | "cms.read_published"
            )
        }))
    }
    async fn calculate_diff(&self, _: &OwnedValue, _: &OwnedValue) -> Result<StateDiff> {
        bail!("use authenticated CMS methods")
    }
    async fn apply_state(&self, _: &StateDiff) -> Result<ApplyResult> {
        bail!("use authenticated CMS methods")
    }
    async fn verify_state(&self, _: &OwnedValue) -> Result<bool> {
        bail!("CMS state is private; use authenticated reads")
    }
    async fn create_checkpoint(&self) -> Result<Checkpoint> {
        bail!("CMS exposes immutable entry versions, not unscoped checkpoints")
    }
    async fn rollback(&self, _: &Checkpoint) -> Result<()> {
        bail!("use a new reviewed CMS revision")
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
pub fn cms_schema() -> PluginSchema {
    let root = serde_json::to_value(schemars::schema_for!(CmsState)).expect("CMS schema");
    let mut schema = super::schemars_adapter::plugin_schema_from_json(
        "cms",
        "1.0.0",
        "Business blueprint selection, typed content definitions, Cozo-backed entries and editorial publication",
        &root,
    );
    schema.category = "workspace".into();
    schema.display_name = Some("Content Management".into());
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
                        "{}.service.cms.{}@v1",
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
        "register_businesses",
        RegisterBusinessesInput,
        RegisterBusinessesOutput,
        Mutation,
        "cms.define"
    );
    method!(
        "define_business",
        DefineBusinessInput,
        BusinessOutput,
        Mutation,
        "cms.define"
    );
    method!(
        "review_business",
        ReviewBusinessInput,
        BusinessOutput,
        Mutation,
        "cms.review"
    );
    method!(
        "get_business",
        BusinessInput,
        BusinessOutput,
        Read,
        "cms.read"
    );
    method!(
        "list_businesses",
        PageInput,
        BusinessListOutput,
        Read,
        "cms.read"
    );
    method!(
        "create_site",
        CreateSiteInput,
        SiteOutput,
        Mutation,
        "cms.write"
    );
    method!("get_site", SiteInput, SiteOutput, Read, "cms.read");
    method!("list_sites", PageInput, SiteListOutput, Read, "cms.read");
    method!(
        "put_entry",
        PutEntryInput,
        EntryOutput,
        Mutation,
        "cms.write"
    );
    method!(
        "submit_entry",
        EntryRevisionInput,
        EntryOutput,
        Mutation,
        "cms.write"
    );
    method!(
        "review_entry",
        ReviewEntryInput,
        EntryOutput,
        Mutation,
        "cms.review"
    );
    method!(
        "publish_entry",
        EntryRevisionInput,
        EntryOutput,
        Mutation,
        "cms.publish"
    );
    method!(
        "archive_entry",
        EntryRevisionInput,
        EntryOutput,
        Mutation,
        "cms.publish"
    );
    method!("get_entry", EntryInput, EntryOutput, Read, "cms.read");
    method!(
        "list_entries",
        EntryPageInput,
        EntryListOutput,
        Read,
        "cms.read"
    );
    method!(
        "list_entry_versions",
        EntryInput,
        VersionListOutput,
        Read,
        "cms.read"
    );
    method!(
        "get_published_entry",
        EntryInput,
        PublishedOutput,
        Read,
        "cms.read_published"
    );
    for id in [
        "cms.read",
        "cms.define",
        "cms.review",
        "cms.write",
        "cms.publish",
        "cms.read_published",
    ] {
        schema.capabilities.insert(
            id.into(),
            CapabilityDecl {
                id: id.into(),
                description: format!("{id}; owner-bound CMS operation"),
            },
        );
    }
    schema
}
inventory::submit! {
    crate::default_registry::PluginReg::new("cms", |_ctx| std::sync::Arc::new(CmsPlugin))
}

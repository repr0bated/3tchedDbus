//! Fixed CMS domain transitions. The only persistence is RuntimeDocuments.
use super::{cms::*, runtime_documents::RuntimeDocuments};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

const MAX_DOCUMENT: usize = 8 * 1024 * 1024;
const MAX_BLUEPRINTS: usize = 4096;
const MAX_SITES: usize = 256;
const MAX_ENTRIES_PER_SITE: usize = 4096;
const MAX_VERSIONS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CmsOwner {
    pub principal_id: String,
    pub session_id: String,
    pub session_genesis: String,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    blueprints: BTreeMap<String, Blueprint>,
    sites: BTreeMap<String, Site>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entries {
    entries: BTreeMap<String, StoredEntry>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEntry {
    content_type: String,
    versions: Vec<EntryVersion>,
    published_revision: Option<u64>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    format: u32,
    owner: CmsOwner,
    state: T,
}

pub struct CmsMethods {
    documents: Arc<RuntimeDocuments>,
    owner: CmsOwner,
    request: RequestReference,
    revalidate: Arc<dyn Fn() -> Result<()> + Send + Sync>,
}
fn id(value: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 96
            && value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'),
        "invalid CMS identifier"
    );
    Ok(())
}
fn text(value: &str, max: usize) -> Result<()> {
    ensure!(
        !value.trim().is_empty() && value.len() <= max && !value.contains('\0'),
        "invalid CMS text"
    );
    Ok(())
}
fn digest(value: &str) -> Result<()> {
    ensure!(
        value.len() == 64
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "expected lowercase SHA-256"
    );
    Ok(())
}
impl ControlReference {
    pub fn validate(&self) -> Result<()> {
        text(&self.framework, 128)?;
        text(&self.control_id, 128)?;
        text(&self.source_uri, 2048)?;
        digest(&self.source_sha256)
    }
}
fn controls(values: &[ControlReference]) -> Result<()> {
    ensure!(values.len() <= 128, "too many control references");
    for c in values {
        c.validate()?;
    }
    Ok(())
}
fn validate_candidate(c: &BusinessCandidate) -> Result<()> {
    id(&c.id)?;
    text(&c.title, 256)?;
    text(&c.description, 4096)?;
    text(&c.source.reference, 2048)?;
    if let Some(hash) = &c.source.sha256 {
        digest(hash)?;
    }
    Ok(())
}
fn validate_definition(d: &BusinessDefinition) -> Result<()> {
    digest(&d.source_sha256)?;
    controls(&d.control_references)?;
    ensure!(
        !d.content_types.is_empty() && d.content_types.len() <= 64,
        "invalid content type count"
    );
    let mut types = BTreeSet::new();
    for ty in &d.content_types {
        id(&ty.id)?;
        text(&ty.label, 256)?;
        ensure!(types.insert(ty.id.as_str()), "duplicate content type");
        ensure!(
            !ty.fields.is_empty() && ty.fields.len() <= 128,
            "invalid field count"
        );
        let mut fields = BTreeSet::new();
        for f in &ty.fields {
            id(&f.id)?;
            text(&f.label, 256)?;
            controls(&f.control_references)?;
            ensure!(fields.insert(f.id.as_str()), "duplicate content field");
            ensure!(f.choices.len() <= 128, "too many choices");
            if f.kind == FieldKind::Choice {
                ensure!(!f.choices.is_empty(), "choice field has no choices");
                let mut seen = BTreeSet::new();
                for c in &f.choices {
                    text(c, 256)?;
                    ensure!(seen.insert(c), "duplicate choice");
                }
            } else {
                ensure!(f.choices.is_empty(), "unexpected choices");
            }
            if f.kind == FieldKind::Reference {
                let target = f
                    .reference_type
                    .as_deref()
                    .context("reference field needs a type")?;
                id(target)?;
                ensure!(
                    d.content_types.iter().any(|t| t.id == target),
                    "unknown reference target"
                );
            } else {
                ensure!(f.reference_type.is_none(), "unexpected reference target");
            }
            ensure!(
                !(f.visibility == Visibility::Public
                    && matches!(f.kind, FieldKind::Reference | FieldKind::FileHandle)),
                "public references and file handles require an explicit disclosure projection"
            );
        }
    }
    Ok(())
}
fn candidate_type<'a>(site: &'a Site, kind: &str) -> Result<&'a ContentType> {
    site.definition
        .content_types
        .iter()
        .find(|t| t.id == kind)
        .context("unknown content type")
}
fn validate_fields(ty: &ContentType, fields: &[FieldAssignment], store: &Entries) -> Result<()> {
    ensure!(fields.len() <= ty.fields.len(), "too many content values");
    let mut seen = BTreeSet::new();
    for assignment in fields {
        ensure!(
            seen.insert(assignment.field_id.as_str()),
            "duplicate field value"
        );
        let f = ty
            .fields
            .iter()
            .find(|f| f.id == assignment.field_id)
            .context("undefined content field")?;
        match (&f.kind, &assignment.value) {
            (FieldKind::Text, FieldValue::Text(v)) => text(v, 65536)?,
            (FieldKind::Integer, FieldValue::Integer(_))
            | (FieldKind::Boolean, FieldValue::Boolean(_)) => (),
            (FieldKind::Decimal, FieldValue::Decimal(v)) => {
                let n = v.strip_prefix('-').unwrap_or(v);
                let mut parts = n.split('.');
                let whole = parts.next().unwrap_or("");
                let frac = parts.next();
                ensure!(
                    v.len() <= 64
                        && !whole.is_empty()
                        && whole.bytes().all(|b| b.is_ascii_digit())
                        && frac
                            .is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()))
                        && parts.next().is_none(),
                    "invalid decimal"
                );
            }
            (FieldKind::Date, FieldValue::Date(v)) => {
                let parsed =
                    chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").context("invalid date")?;
                ensure!(
                    parsed.format("%Y-%m-%d").to_string() == *v,
                    "expected canonical date"
                );
            }
            (FieldKind::Choice, FieldValue::Choice(v)) => {
                ensure!(f.choices.contains(v), "unknown choice")
            }
            (FieldKind::Reference, FieldValue::Reference(v)) => {
                id(v)?;
                let target = store.entries.get(v).context("unknown entry reference")?;
                ensure!(
                    f.reference_type.as_deref() == Some(target.content_type.as_str())
                        && target.current()?.status != EditorialStatus::Archived,
                    "invalid entry reference"
                );
            }
            (FieldKind::FileHandle, FieldValue::FileHandle(v)) => {
                text(&v.handle, 2048)?;
                digest(&v.sha256)?;
            }
            _ => bail!("content value does not match field type"),
        }
    }
    for f in &ty.fields {
        ensure!(
            !f.required || seen.contains(f.id.as_str()),
            "required content field missing"
        );
    }
    Ok(())
}
fn page<T: Clone>(
    values: impl Iterator<Item = T>,
    total: usize,
    offset: usize,
    limit: usize,
) -> Result<(Vec<T>, Option<usize>)> {
    ensure!(
        (1..=100).contains(&limit) && offset <= total,
        "invalid CMS page"
    );
    let items: Vec<T> = values.skip(offset).take(limit).collect();
    let end = offset + items.len();
    Ok((items, (end < total).then_some(end)))
}
impl StoredEntry {
    fn current(&self) -> Result<&EntryVersion> {
        self.versions.last().context("entry has no revision")
    }
    fn projection(&self, id: String) -> Result<Entry> {
        Ok(Entry {
            id,
            content_type: self.content_type.clone(),
            current: self.current()?.clone(),
            published_revision: self.published_revision,
        })
    }
    fn append(
        &mut self,
        expected: u64,
        status: EditorialStatus,
        fields: Vec<FieldAssignment>,
        request: RequestReference,
    ) -> Result<()> {
        ensure!(
            self.current()?.revision == expected && self.versions.len() < MAX_VERSIONS,
            "entry revision conflict or history limit"
        );
        self.versions.push(EntryVersion {
            revision: expected.checked_add(1).context("revision overflow")?,
            status,
            fields,
            request,
        });
        Ok(())
    }
}
impl CmsMethods {
    pub fn new(
        documents: Arc<RuntimeDocuments>,
        owner: CmsOwner,
        request: RequestReference,
        revalidate: Arc<dyn Fn() -> Result<()> + Send + Sync>,
    ) -> Self {
        Self {
            documents,
            owner,
            request,
            revalidate,
        }
    }
    fn key(&self, site: Option<&str>) -> Result<String> {
        if let Some(s) = site {
            id(s)?;
        }
        let hash = Sha256::digest(serde_json::to_vec(&("cms-v1", &self.owner, site))?);
        Ok(format!("cms:{hash:x}"))
    }
    fn decode<T: Default + serde::de::DeserializeOwned>(
        value: Option<serde_json::Value>,
        owner: &CmsOwner,
    ) -> Result<T> {
        match value {
            None => Ok(T::default()),
            Some(value) => {
                let envelope: Envelope<T> =
                    serde_json::from_value(value).context("invalid CMS document")?;
                ensure!(
                    envelope.format == 1 && envelope.owner == *owner,
                    "CMS owner mismatch"
                );
                Ok(envelope.state)
            }
        }
    }
    async fn read<T: Default + serde::de::DeserializeOwned>(
        &self,
        site: Option<&str>,
    ) -> Result<T> {
        let key = self.key(site)?;
        let value = self.documents.read_durable(&key).await?.map(|r| r.document);
        Self::decode(value, &self.owner)
    }
    async fn change<T, R, F>(&self, site: Option<&str>, change: F) -> Result<R>
    where
        T: Default + Serialize + serde::de::DeserializeOwned + Send + 'static,
        R: Send + 'static,
        F: FnOnce(&mut T, RequestReference) -> Result<R> + Send + 'static,
    {
        let key = self.key(site)?;
        let owner = self.owner.clone();
        let request = self.request.clone();
        let revalidate = self.revalidate.clone();
        let (_, output) = self
            .documents
            .update_with_result(&key, move |old| {
                revalidate()?;
                let mut state: T = Self::decode(old, &owner)?;
                let output = change(&mut state, request)?;
                let value = serde_json::to_value(Envelope {
                    format: 1,
                    owner,
                    state,
                })?;
                ensure!(
                    serde_json::to_vec(&value)?.len() <= MAX_DOCUMENT,
                    "CMS document capacity reached"
                );
                Ok((value, output))
            })
            .await?;
        Ok(output)
    }
    pub async fn register_businesses(
        &self,
        input: RegisterBusinessesInput,
    ) -> Result<RegisterBusinessesOutput> {
        self.change(None, move |state: &mut Registry, request| {
            ensure!(
                !input.candidates.is_empty() && input.candidates.len() <= 100,
                "invalid registration batch"
            );
            let mut ids = BTreeSet::new();
            let mut blueprints = Vec::new();
            for c in input.candidates {
                validate_candidate(&c)?;
                ensure!(ids.insert(c.id.clone()), "duplicate candidate");
                if let Some(existing) = state.blueprints.get(&c.id) {
                    ensure!(
                        existing.candidate == c,
                        "candidate ID already belongs to different source"
                    );
                    blueprints.push(existing.clone());
                    continue;
                }
                ensure!(
                    state.blueprints.len() < MAX_BLUEPRINTS,
                    "business catalog capacity reached"
                );
                let b = Blueprint {
                    candidate: c.clone(),
                    revision: 1,
                    definition: None,
                    status: EditorialStatus::Draft,
                    request: request.clone(),
                };
                state.blueprints.insert(c.id, b.clone());
                blueprints.push(b);
            }
            Ok(RegisterBusinessesOutput { blueprints })
        })
        .await
    }
    pub async fn define_business(&self, input: DefineBusinessInput) -> Result<BusinessOutput> {
        self.change(None, move |state: &mut Registry, request| {
            validate_definition(&input.definition)?;
            let b = state
                .blueprints
                .get_mut(&input.id)
                .context("unknown business")?;
            ensure!(
                b.revision == input.expected_revision,
                "business revision conflict"
            );
            if let Some(hash) = &b.candidate.source.sha256 {
                ensure!(
                    *hash == input.definition.source_sha256,
                    "definition source hash mismatch"
                );
            }
            b.revision = b.revision.checked_add(1).context("revision overflow")?;
            b.definition = Some(input.definition);
            b.status = EditorialStatus::InReview;
            b.request = request;
            Ok(BusinessOutput {
                blueprint: b.clone(),
            })
        })
        .await
    }
    pub async fn review_business(&self, input: ReviewBusinessInput) -> Result<BusinessOutput> {
        self.change(None, move |state: &mut Registry, request| {
            let b = state
                .blueprints
                .get_mut(&input.id)
                .context("unknown business")?;
            ensure!(
                b.revision == input.expected_revision
                    && b.status == EditorialStatus::InReview
                    && b.definition.is_some(),
                "business not eligible for review"
            );
            b.revision = b.revision.checked_add(1).context("revision overflow")?;
            b.status = match input.decision {
                ReviewDecision::Approve => EditorialStatus::Approved,
                ReviewDecision::Reject => EditorialStatus::Rejected,
            };
            b.request = request;
            Ok(BusinessOutput {
                blueprint: b.clone(),
            })
        })
        .await
    }
    pub async fn get_business(&self, input: BusinessInput) -> Result<BusinessOutput> {
        let state: Registry = self.read(None).await?;
        Ok(BusinessOutput {
            blueprint: state
                .blueprints
                .get(&input.id)
                .context("unknown business")?
                .clone(),
        })
    }
    pub async fn list_businesses(&self, input: PageInput) -> Result<BusinessListOutput> {
        let state: Registry = self.read(None).await?;
        let total = state.blueprints.len();
        let (blueprints, next_offset) = page(
            state.blueprints.into_values(),
            total,
            input.offset,
            input.limit,
        )?;
        Ok(BusinessListOutput {
            blueprints,
            total,
            next_offset,
        })
    }
    pub async fn create_site(&self, input: CreateSiteInput) -> Result<SiteOutput> {
        self.change(None, move |state: &mut Registry, request| {
            id(&input.id)?;
            text(&input.title, 256)?;
            ensure!(
                !state.sites.contains_key(&input.id) && state.sites.len() < MAX_SITES,
                "site already exists or capacity reached"
            );
            let b = state
                .blueprints
                .get(&input.blueprint_id)
                .context("unknown business")?;
            ensure!(
                b.revision == input.blueprint_revision && b.status == EditorialStatus::Approved,
                "approved blueprint revision required"
            );
            let site = Site {
                id: input.id.clone(),
                title: input.title,
                blueprint_id: input.blueprint_id,
                blueprint_revision: b.revision,
                definition: b.definition.clone().context("missing definition")?,
                request,
            };
            state.sites.insert(input.id, site.clone());
            Ok(SiteOutput { site })
        })
        .await
    }
    pub async fn get_site(&self, input: SiteInput) -> Result<SiteOutput> {
        let state: Registry = self.read(None).await?;
        Ok(SiteOutput {
            site: state
                .sites
                .get(&input.site_id)
                .context("unknown site")?
                .clone(),
        })
    }
    pub async fn list_sites(&self, input: PageInput) -> Result<SiteListOutput> {
        let state: Registry = self.read(None).await?;
        let total = state.sites.len();
        let (sites, next_offset) =
            page(state.sites.into_values(), total, input.offset, input.limit)?;
        Ok(SiteListOutput {
            sites,
            total,
            next_offset,
        })
    }
    pub async fn put_entry(&self, input: PutEntryInput) -> Result<EntryOutput> {
        let site = self
            .get_site(SiteInput {
                site_id: input.site_id.clone(),
            })
            .await?
            .site;
        let key = input.site_id.clone();
        self.change(Some(&key), move |state: &mut Entries, request| {
            id(&input.id)?;
            let ty = candidate_type(&site, &input.content_type)?;
            validate_fields(ty, &input.fields, state)?;
            if let Some(e) = state.entries.get_mut(&input.id) {
                ensure!(
                    e.content_type == input.content_type
                        && e.current()?.status != EditorialStatus::Archived,
                    "entry type or status cannot be changed"
                );
                e.append(
                    input.expected_revision,
                    EditorialStatus::Draft,
                    input.fields,
                    request,
                )?;
                Ok(EntryOutput {
                    entry: e.projection(input.id)?,
                })
            } else {
                ensure!(
                    input.expected_revision == 0 && state.entries.len() < MAX_ENTRIES_PER_SITE,
                    "entry revision conflict or capacity reached"
                );
                let e = StoredEntry {
                    content_type: input.content_type,
                    versions: vec![EntryVersion {
                        revision: 1,
                        status: EditorialStatus::Draft,
                        fields: input.fields,
                        request,
                    }],
                    published_revision: None,
                };
                let entry = e.projection(input.id.clone())?;
                state.entries.insert(input.id, e);
                Ok(EntryOutput { entry })
            }
        })
        .await
    }
    async fn transition(
        &self,
        input: EntryRevisionInput,
        status: EditorialStatus,
    ) -> Result<EntryOutput> {
        let site = self
            .get_site(SiteInput {
                site_id: input.site_id.clone(),
            })
            .await?
            .site;
        let key = input.site_id.clone();
        self.change(Some(&key), move |state: &mut Entries, request| {
            let e = state.entries.get(&input.id).context("unknown entry")?;
            let current = e.current()?;
            ensure!(
                match status {
                    EditorialStatus::InReview => current.status == EditorialStatus::Draft,
                    EditorialStatus::Approved | EditorialStatus::Rejected =>
                        current.status == EditorialStatus::InReview,
                    EditorialStatus::Published => current.status == EditorialStatus::Approved,
                    EditorialStatus::Archived => current.status != EditorialStatus::Archived,
                    _ => false,
                },
                "invalid editorial transition"
            );
            let fields = current.fields.clone();
            if status != EditorialStatus::Archived {
                validate_fields(candidate_type(&site, &e.content_type)?, &fields, state)?;
            }
            if status == EditorialStatus::Archived {
                for (other_id, other) in &state.entries {
                    if other_id != &input.id && other.current()?.status != EditorialStatus::Archived
                    {
                        ensure!(
                            !other.current()?.fields.iter().any(
                                |f| matches!(&f.value, FieldValue::Reference(v) if v == &input.id)
                            ),
                            "active entry refers to this entry"
                        );
                    }
                }
            }
            let e = state.entries.get_mut(&input.id).context("unknown entry")?;
            e.append(input.expected_revision, status, fields, request)?;
            if status == EditorialStatus::Published {
                e.published_revision = Some(e.current()?.revision);
            }
            if status == EditorialStatus::Archived {
                // Prevent archival of an entry while another active entry refers to it.
                e.published_revision = None;
            }
            Ok(EntryOutput {
                entry: e.projection(input.id)?,
            })
        })
        .await
    }
    pub async fn submit_entry(&self, input: EntryRevisionInput) -> Result<EntryOutput> {
        self.transition(input, EditorialStatus::InReview).await
    }
    pub async fn review_entry(&self, input: ReviewEntryInput) -> Result<EntryOutput> {
        let status = match input.decision {
            ReviewDecision::Approve => EditorialStatus::Approved,
            ReviewDecision::Reject => EditorialStatus::Rejected,
        };
        self.transition(
            EntryRevisionInput {
                site_id: input.site_id,
                id: input.id,
                expected_revision: input.expected_revision,
            },
            status,
        )
        .await
    }
    pub async fn publish_entry(&self, input: EntryRevisionInput) -> Result<EntryOutput> {
        self.transition(input, EditorialStatus::Published).await
    }
    pub async fn archive_entry(&self, input: EntryRevisionInput) -> Result<EntryOutput> {
        self.transition(input, EditorialStatus::Archived).await
    }
    async fn entries(&self, site: &str) -> Result<Entries> {
        self.get_site(SiteInput {
            site_id: site.into(),
        })
        .await?;
        self.read(Some(site)).await
    }
    pub async fn get_entry(&self, input: EntryInput) -> Result<EntryOutput> {
        let entries = self.entries(&input.site_id).await?;
        Ok(EntryOutput {
            entry: entries
                .entries
                .get(&input.id)
                .context("unknown entry")?
                .projection(input.id)?,
        })
    }
    pub async fn list_entries(&self, input: EntryPageInput) -> Result<EntryListOutput> {
        let state = self.entries(&input.site_id).await?;
        let total = state.entries.len();
        ensure!(
            (1..=100).contains(&input.limit) && input.offset <= total,
            "invalid CMS page"
        );
        let entries = state
            .entries
            .iter()
            .skip(input.offset)
            .take(input.limit)
            .map(|(id, e)| e.projection(id.clone()))
            .collect::<Result<Vec<_>>>()?;
        let end = input.offset + entries.len();
        Ok(EntryListOutput {
            entries,
            total,
            next_offset: (end < total).then_some(end),
        })
    }
    pub async fn list_entry_versions(&self, input: EntryInput) -> Result<VersionListOutput> {
        let state = self.entries(&input.site_id).await?;
        Ok(VersionListOutput {
            versions: state
                .entries
                .get(&input.id)
                .context("unknown entry")?
                .versions
                .clone(),
        })
    }
    pub async fn get_published_entry(&self, input: EntryInput) -> Result<PublishedOutput> {
        let site = self
            .get_site(SiteInput {
                site_id: input.site_id.clone(),
            })
            .await?
            .site;
        let state: Entries = self.read(Some(&input.site_id)).await?;
        let e = state.entries.get(&input.id).context("unknown entry")?;
        let revision = e.published_revision.context("entry not published")?;
        let version = e
            .versions
            .iter()
            .find(|v| v.revision == revision && v.status == EditorialStatus::Published)
            .context("published revision missing")?;
        let ty = candidate_type(&site, &e.content_type)?;
        let fields = version
            .fields
            .iter()
            .filter(|value| {
                ty.fields
                    .iter()
                    .any(|f| f.id == value.field_id && f.visibility == Visibility::Public)
            })
            .cloned()
            .collect();
        Ok(PublishedOutput {
            entry: PublishedEntry {
                id: input.id,
                content_type: e.content_type.clone(),
                revision,
                fields,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use op_cozo_store::CozoGraphShuttle;

    fn owner(id: &str) -> CmsOwner {
        CmsOwner {
            principal_id: id.into(),
            session_id: id.into(),
            session_genesis: "genesis".into(),
        }
    }
    fn methods(store: Arc<RuntimeDocuments>, id: &str) -> CmsMethods {
        CmsMethods::new(
            store,
            owner(id),
            RequestReference {
                operation_id: "request".into(),
                request_event_hash: "event".into(),
            },
            Arc::new(|| Ok(())),
        )
    }
    fn field(id: &str, visibility: Visibility) -> FieldDefinition {
        FieldDefinition {
            id: id.into(),
            label: id.into(),
            kind: FieldKind::Text,
            required: true,
            visibility,
            choices: vec![],
            reference_type: None,
            control_references: vec![],
        }
    }
    fn entry_input() -> EntryInput {
        EntryInput {
            site_id: "site".into(),
            id: "article".into(),
        }
    }
    fn revision(rev: u64) -> EntryRevisionInput {
        EntryRevisionInput {
            site_id: "site".into(),
            id: "article".into(),
            expected_revision: rev,
        }
    }
    #[tokio::test]
    async fn native_cms_persistence_editorial_redaction_and_owner_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cozo");
        let store = Arc::new(RuntimeDocuments::new(
            CozoGraphShuttle::new_persistent_private(path.clone()).unwrap(),
        ));
        let cms = methods(store.clone(), "owner");
        let hash = "a".repeat(64);
        cms.register_businesses(RegisterBusinessesInput {
            candidates: vec![BusinessCandidate {
                id: "shop".into(),
                title: "Shop".into(),
                description: "Industry blueprint".into(),
                source: BusinessSource {
                    kind: SourceKind::Artifact,
                    reference: "fixture".into(),
                    sha256: Some(hash.clone()),
                },
            }],
        })
        .await
        .unwrap();
        let definition = BusinessDefinition {
            source_sha256: hash,
            content_types: vec![ContentType {
                id: "article".into(),
                label: "Article".into(),
                fields: vec![
                    field("headline", Visibility::Public),
                    field("internal", Visibility::Private),
                ],
            }],
            control_references: vec![],
        };
        let draft = cms
            .define_business(DefineBusinessInput {
                id: "shop".into(),
                expected_revision: 1,
                definition,
            })
            .await
            .unwrap()
            .blueprint;
        let create = CreateSiteInput {
            id: "site".into(),
            title: "Site".into(),
            blueprint_id: "shop".into(),
            blueprint_revision: draft.revision,
        };
        assert!(cms.create_site(create.clone()).await.is_err());
        let approved = cms
            .review_business(ReviewBusinessInput {
                id: "shop".into(),
                expected_revision: draft.revision,
                decision: ReviewDecision::Approve,
            })
            .await
            .unwrap()
            .blueprint;
        cms.create_site(CreateSiteInput {
            blueprint_revision: approved.revision,
            ..create
        })
        .await
        .unwrap();
        let input = PutEntryInput {
            site_id: "site".into(),
            id: "article".into(),
            content_type: "article".into(),
            expected_revision: 0,
            fields: vec![
                FieldAssignment {
                    field_id: "headline".into(),
                    value: FieldValue::Text("Visible".into()),
                },
                FieldAssignment {
                    field_id: "internal".into(),
                    value: FieldValue::Text("Private".into()),
                },
            ],
        };
        let mut invalid = input.clone();
        invalid.fields[0].value = FieldValue::Integer(7);
        assert!(cms.put_entry(invalid).await.is_err());
        let draft = cms.put_entry(input.clone()).await.unwrap().entry;
        assert!(
            cms.publish_entry(revision(draft.current.revision))
                .await
                .is_err()
        );
        assert!(cms.put_entry(input.clone()).await.is_err());
        assert!(cms.get_published_entry(entry_input()).await.is_err());
        let submitted = cms
            .submit_entry(revision(draft.current.revision))
            .await
            .unwrap()
            .entry;
        let approved = cms
            .review_entry(ReviewEntryInput {
                site_id: "site".into(),
                id: "article".into(),
                expected_revision: submitted.current.revision,
                decision: ReviewDecision::Approve,
            })
            .await
            .unwrap()
            .entry;
        let published = cms
            .publish_entry(revision(approved.current.revision))
            .await
            .unwrap()
            .entry;
        let public = cms.get_published_entry(entry_input()).await.unwrap().entry;
        assert_eq!(public.fields.len(), 1);
        assert_eq!(public.fields[0].field_id, "headline");
        let mut edit = input;
        edit.expected_revision = published.current.revision;
        edit.fields[0].value = FieldValue::Text("New draft".into());
        let updated = cms.put_entry(edit).await.unwrap().entry;
        assert_eq!(
            cms.get_published_entry(entry_input()).await.unwrap().entry,
            public
        );
        let stranger = methods(store.clone(), "stranger");
        assert!(stranger.get_entry(entry_input()).await.is_err());
        assert_eq!(
            stranger
                .list_businesses(PageInput {
                    offset: 0,
                    limit: 10
                })
                .await
                .unwrap()
                .total,
            0
        );
        drop(stranger);
        drop(cms);
        drop(store);
        let reopened = methods(
            Arc::new(RuntimeDocuments::new(
                CozoGraphShuttle::new_persistent_private(path).unwrap(),
            )),
            "owner",
        );
        assert_eq!(
            reopened.get_entry(entry_input()).await.unwrap().entry,
            updated
        );
        assert_eq!(
            reopened
                .get_published_entry(entry_input())
                .await
                .unwrap()
                .entry,
            public
        );
        assert_eq!(
            reopened
                .list_entry_versions(entry_input())
                .await
                .unwrap()
                .versions
                .len(),
            5
        );
        reopened
            .archive_entry(revision(updated.current.revision))
            .await
            .unwrap();
        assert!(reopened.get_published_entry(entry_input()).await.is_err());
    }
}
#[cfg(test)]
#[test]
fn native_cms_all_methods_have_typed_contracts() {
    let schema = cms_schema();
    assert_eq!(schema.methods.len(), 17);
    for (name, method) in &schema.methods {
        let returns = method
            .returns
            .as_ref()
            .expect("method must declare typed output");
        let rendered = serde_json::to_string(returns).unwrap();
        assert!(
            !rendered.contains("AckOutput"),
            "{name} must not use an acknowledgement"
        );
        assert!(
            rendered.contains("properties"),
            "{name} output must specify fields"
        );
        assert!(
            serde_json::to_string(&method.args)
                .unwrap()
                .contains("properties")
        );
        assert!(method.required_capability.is_some());
        assert!(method.subid.ends_with("@v1"));
    }
}

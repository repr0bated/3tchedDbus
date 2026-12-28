//! CMS methods use the admitted owner, private Cozo documents and exact grants.
use crate::{
    core::BackendStateUpdate,
    runtime::{BackendContext, BackendOutcome, RuntimeError},
};
use anyhow::Result;
use op_plugins::state_plugins::{
    cms::*,
    cms_methods::{CmsMethods, CmsOwner},
};
use op_state_store::SideEffect;
use serde_json::Value;
use std::sync::Arc;

/// Only structural names and enum choices from the caller's granted output
/// contracts. Never include examples, record values or editorial actions.
pub(super) fn render_contract(schema: &op_state_store::PluginSchema, reads: &[String]) -> Vec<String> {
    use simd_json::prelude::{ValueAsContainer, ValueAsScalar, ValueObjectAccess};
    use std::collections::BTreeMap;

    let mut types = BTreeMap::new();
    for method in reads.iter().filter_map(|read| read.strip_prefix("cms.")) {
        let Some(output) = schema.methods.get(method).and_then(|decl| decl.returns.as_ref()) else { continue };
        let Some(definitions) = output.get("$defs").or_else(|| output.get("definitions"))
            .and_then(|defs| defs.as_object()) else { continue };
        for (name, definition) in definitions {
            if name == "RequestReference" || types.contains_key(name) { continue; }
            let members = if let Some(fields) = definition.get("properties").and_then(|v| v.as_object()) {
                let mut names: Vec<_> = fields.keys().map(String::as_str).collect();
                names.sort_unstable();
                names.join(",")
            } else if let Some(values) = definition.get("enum").and_then(|v| v.as_array()) {
                values.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join("|")
            } else {
                continue;
            };
            types.insert(name, format!("{name}({members})"));
        }
    }
    types.into_values().collect()
}

pub(super) fn supports(method: &str) -> bool {
    matches!(
        method,
        "register_businesses"
            | "define_business"
            | "review_business"
            | "get_business"
            | "list_businesses"
            | "create_site"
            | "get_site"
            | "list_sites"
            | "put_entry"
            | "submit_entry"
            | "review_entry"
            | "publish_entry"
            | "archive_entry"
            | "get_entry"
            | "list_entries"
            | "list_entry_versions"
            | "get_published_entry"
    )
}
async fn require_human(ctx: &BackendContext<'_>) -> Result<(), RuntimeError> {
    if !ctx.caller.direct_cms_editorial_decision() {
        return Err(RuntimeError::denied(
            "CMS editorial decisions require a direct human caller",
        ));
    }
    let store = ctx.runtime.identity_store().clone();
    let session = ctx.caller.session_id.clone();
    let genesis = ctx.caller.session_genesis.clone();
    let principal = ctx.caller.principal_id.clone();
    let human = tokio::task::spawn_blocking(move || -> Result<bool> {
        let revision = store.read_identity_revision(&session)?;
        Ok(revision.record.is_some_and(|r| {
            r.active
                && r.principal_kind.as_deref() == Some("human")
                && r.session_genesis == genesis
                && op_identity::session::derive_principal_id(&r.wireguard_pubkey) == principal
        }))
    })
    .await
    .map_err(RuntimeError::from)?
    .map_err(RuntimeError::before_effect)?;
    if !human {
        return Err(RuntimeError::denied(
            "CMS review or publication requires a live human identity",
        ));
    }
    Ok(())
}
pub(super) async fn dispatch(
    ctx: &BackendContext<'_>,
    method: &str,
    args: &Value,
) -> Result<BackendOutcome, RuntimeError> {
    let mutation = matches!(ctx.declaration.side_effect, SideEffect::Mutation);
    if matches!(
        method,
        "review_business" | "review_entry" | "publish_entry" | "archive_entry"
    ) {
        require_human(ctx).await?;
    }
    ctx.caller
        .authority
        .revalidate()
        .await
        .map_err(|e| RuntimeError::denied(e.to_string()))?;
    let documents = crate::runtime::subsidiary::documents(ctx).await?;
    let authority = ctx.caller.authority.clone();
    let handle = tokio::runtime::Handle::current();
    let methods = CmsMethods::new(
        documents,
        CmsOwner {
            principal_id: ctx.caller.principal_id.clone(),
            session_id: ctx.caller.session_id.clone(),
            session_genesis: ctx.caller.session_genesis.clone(),
        },
        RequestReference {
            operation_id: ctx.operation_id.to_string(),
            request_event_hash: ctx.request_event_hash.clone(),
        },
        Arc::new(move || handle.block_on(authority.revalidate()).map_err(Into::into)),
    );
    macro_rules! invoke {
        ($method:ident, $input:ty, $output:ty) => {{
            let input: $input = serde_json::from_value(args.clone()).map_err(|_| {
                RuntimeError::before_effect(anyhow::anyhow!("invalid typed CMS input"))
            })?;
            let output: $output = methods
                .$method(input)
                .await
                .map_err(|e| super::domain_error(e, mutation))?;
            serde_json::to_value(output).map_err(|e| super::domain_error(e.into(), mutation))?
        }};
    }
    let result = match method {
        "register_businesses" => invoke!(
            register_businesses,
            RegisterBusinessesInput,
            RegisterBusinessesOutput
        ),
        "define_business" => invoke!(define_business, DefineBusinessInput, BusinessOutput),
        "review_business" => invoke!(review_business, ReviewBusinessInput, BusinessOutput),
        "get_business" => invoke!(get_business, BusinessInput, BusinessOutput),
        "list_businesses" => invoke!(list_businesses, PageInput, BusinessListOutput),
        "create_site" => invoke!(create_site, CreateSiteInput, SiteOutput),
        "get_site" => invoke!(get_site, SiteInput, SiteOutput),
        "list_sites" => invoke!(list_sites, PageInput, SiteListOutput),
        "put_entry" => invoke!(put_entry, PutEntryInput, EntryOutput),
        "submit_entry" => invoke!(submit_entry, EntryRevisionInput, EntryOutput),
        "review_entry" => invoke!(review_entry, ReviewEntryInput, EntryOutput),
        "publish_entry" => invoke!(publish_entry, EntryRevisionInput, EntryOutput),
        "archive_entry" => invoke!(archive_entry, EntryRevisionInput, EntryOutput),
        "get_entry" => invoke!(get_entry, EntryInput, EntryOutput),
        "list_entries" => invoke!(list_entries, EntryPageInput, EntryListOutput),
        "list_entry_versions" => invoke!(list_entry_versions, EntryInput, VersionListOutput),
        "get_published_entry" => invoke!(get_published_entry, EntryInput, PublishedOutput),
        _ => return Err(RuntimeError::unsupported("unknown CMS method")),
    };
    if !mutation {
        ctx.caller
            .authority
            .revalidate()
            .await
            .map_err(|e| RuntimeError::denied(e.to_string()))?;
    }
    Ok(BackendOutcome {
        result,
        state: BackendStateUpdate::Unchanged,
        scope: super::private_scope(ctx),
        additional: Vec::new(),
        guard: None,
    })
}

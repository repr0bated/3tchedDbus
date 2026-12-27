//! Direct capability assignments only. Membership and resource bindings have
//! separate owners and are never accepted as input or replaced by this editor.
use std::{collections::HashSet, path::Path};

use anyhow::{Context, Result, ensure};
use op_plugins::state_plugins::elevation::{
    AUTHORIZE_CAPABILITY, CHANGE_GRANT, GRANT_ACTION, GrantCapability, GrantChange, GrantResult,
    GrantSubject, GrantView, PLUGIN_ID, READ_CAPABILITY,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    admission::{GrantSnapshot, grant_projection_paths, read_grant_snapshot},
    grant_document::capabilities_for_principal,
    grant_store::{DEFAULT_SOURCE, lock_source, replace_locked},
    runtime::{Runtime, VerifiedCaller},
    sealed_schema_reader::read_manifest_pinned_catalog,
};

fn strings<'a>(entry: &'a Value, field: &str) -> impl Iterator<Item = &'a str> {
    entry[field].as_array().into_iter().flatten().filter_map(Value::as_str)
}

fn privileged(group: &str) -> bool {
    matches!(group, "$ROOT" | "$SUPERADMIN")
}

fn administrator(doc: &Value, actor: &str) -> Result<HashSet<String>> {
    let held = capabilities_for_principal(doc, actor);
    ensure!(strings(&doc[actor], "groups").any(privileged)
        && held.contains(READ_CAPABILITY) && held.contains(AUTHORIZE_CAPABILITY),
        "grant administration requires ROOT or SUPERADMIN and both elevation grants");
    Ok(held)
}

fn editable(doc: &Value, actor: &str, target: &str) -> bool {
    doc.get(target).is_some() && actor != target && !privileged(target)
        && !strings(&doc[actor], "groups").any(|group| group == target)
        && !strings(&doc[target], "groups").any(privileged)
        && !strings(&doc[target], "groups").any(|group| group == "$EXECUTION-AGENT")
        && target != "$EXECUTION-AGENT"
}

fn delegation(held: &HashSet<String>, cap: &str) -> bool {
    held.contains(cap) && !matches!(cap, READ_CAPABILITY | AUTHORIZE_CAPABILITY)
}

fn generation(snapshot: &GrantSnapshot) -> String {
    blake3::Hash::from_bytes(snapshot.generation).to_hex().to_string()
}

fn require_direct(caller: &VerifiedCaller) -> Result<()> {
    ensure!(caller.direct_user_action() && caller.authority.approval_subject().is_some(),
        "grant administration requires a direct container request");
    Ok(())
}

pub(crate) async fn inspect(runtime: &Runtime, caller: &VerifiedCaller) -> Result<Value> {
    require_direct(caller)?;
    let actor = caller.principal_id.clone();
    let dir = runtime.catalog_dir().to_owned();
    let view = tokio::task::spawn_blocking(move || -> Result<Value> {
        let snapshot = read_grant_snapshot()?;
        let doc = &snapshot.document;
        let held = administrator(doc, &actor)?;
        let subjects = doc.as_object().context("missing grant entries")?.iter().map(|(id, entry)| GrantSubject {
            id: id.clone(),
            alias: entry["display_alias"].as_str().unwrap_or_default().into(),
            groups: strings(entry, "groups").map(String::from).collect(),
            direct: strings(entry, "capabilities").map(String::from).collect(),
            editable: editable(doc, &actor, id),
        }).collect();
        let catalog = read_manifest_pinned_catalog(&dir)?;
        let mut capabilities = Vec::new();
        for (plugin, document) in catalog.plugins {
            let schema = document.schema;
            for (id, cap) in schema.capabilities {
                capabilities.push(GrantCapability {
                    plugin: plugin.clone(),
                    description: cap.description,
                    purpose: schema.purpose.subid.clone(),
                    subsidiary: schema.purpose.subsidiary.get(&id) == Some(&true),
                    delegable: delegation(&held, &id),
                    id,
                });
            }
        }
        capabilities.sort_unstable_by(|a, b| (&a.id, &a.plugin).cmp(&(&b.id, &b.plugin)));
        Ok(serde_json::to_value(GrantView {
            generation: generation(&snapshot), catalog: catalog.catalog_hash, subjects, capabilities,
        })?)
    }).await??;
    caller.authority.revalidate().await?;
    Ok(view)
}

fn edit(snapshot: &mut GrantSnapshot, actor: &str, input: &GrantChange, declared: bool) -> Result<Vec<u8>> {
    ensure!(generation(snapshot) == input.generation, "grants changed; refresh before editing");
    let doc = &mut snapshot.document;
    let held = administrator(doc, actor)?;
    ensure!(editable(doc, actor, &input.target), "protected or unknown target");
    ensure!(!input.grant || (declared && delegation(&held, &input.capability)), "capability not delegable");
    let direct = doc[&input.target]["capabilities"].as_array_mut().context("invalid direct grants")?;
    let found = direct.iter().position(|v| v.as_str() == Some(input.capability.as_str()));
    match (input.grant, found) {
        (true, None) => direct.push(Value::String(input.capability.clone())),
        (false, Some(index)) => { direct.remove(index); }
        _ => anyhow::bail!("direct grant already in requested state"),
    }
    Ok(serde_json::to_vec_pretty(doc)?)
}

pub(crate) async fn change(runtime: &Runtime, caller: &VerifiedCaller, args: &Value) -> Result<Value> {
    require_direct(caller)?;
    let input = GrantChange::deserialize(args)?;
    let actor = caller.principal_id.clone();
    let dir = runtime.catalog_dir().to_owned();
    let (actor, input, declared) = tokio::task::spawn_blocking(move || -> Result<(String, GrantChange, bool)> {
        administrator(&read_grant_snapshot()?.document, &actor)?;
        let catalog = read_manifest_pinned_catalog(&dir)?;
        ensure!(catalog.catalog_hash == input.catalog, "catalog changed; refresh before editing");
        let declared = catalog.plugins.values().any(|entry| entry.schema.capabilities.contains_key(&input.capability));
        Ok((actor, input, declared))
    }).await??;
    crate::task_elevation::check_polkit(caller, GRANT_ACTION, PLUGIN_ID, CHANGE_GRANT).await?;
    runtime.require_capability(caller, AUTHORIZE_CAPABILITY).await?;
    let catalog_dir = runtime.catalog_dir().to_owned();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let source = Path::new(DEFAULT_SOURCE);
        let _lock = lock_source(source)?;
        let (target, ready) = grant_projection_paths();
        let mut snapshot = read_grant_snapshot()?;
        let bytes = edit(&mut snapshot, &actor, &input, declared)?;
        let manifest: Value = serde_json::from_slice(&std::fs::read(
            catalog_dir.join(op_blob::catalog::MANIFEST_FILENAME),
        )?)?;
        ensure!(manifest["catalog_hash"] == input.catalog, "catalog changed during approval");
        replace_locked(source, &target, &ready, &snapshot.generation, &bytes)?;
        let published = read_grant_snapshot()?;
        ensure!(published.generation == *blake3::hash(&bytes).as_bytes(), "grant readback mismatch");
        Ok(serde_json::to_value(GrantResult { generation: generation(&published), direct: input.grant })?)
    }).await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture(group: &str) -> (GrantSnapshot, GrantChange) {
        let snapshot = GrantSnapshot { generation: [7; 32], document: json!({
            "$ROOT":{"capabilities":[]}, "$SUPERADMIN":{"capabilities":[]},
            "$ADMIN":{"capabilities":[]}, "$GUEST":{"capabilities":["view"]},
            "actor":{"groups":[group],"capabilities":[READ_CAPABILITY,AUTHORIZE_CAPABILITY,"view"]},
            "other":{"groups":["$GUEST"],"capabilities":[],"display_alias":"Other"}
        }) };
        let input = GrantChange { generation: generation(&snapshot), catalog: "catalog".into(),
            target: "other".into(), capability: "view".into(), grant: true };
        (snapshot, input)
    }

    #[test]
    fn revoking_direct_access_preserves_inherited_grants_and_metadata() {
        for group in ["$SUPERADMIN", "$ROOT"] {
            let (mut snapshot, mut input) = fixture(group);
            let before = snapshot.document.clone();
            edit(&mut snapshot, "actor", &input, true).unwrap();
            assert_eq!(snapshot.document["other"]["capabilities"], json!(["view"]));
            assert!(edit(&mut snapshot, "actor", &input, true).is_err());
            input.grant = false;
            edit(&mut snapshot, "actor", &input, false).unwrap();
            assert_eq!(snapshot.document, before);
            assert!(capabilities_for_principal(&snapshot.document, "other").contains("view"));
            input.target = "$GUEST".into();
            edit(&mut snapshot, "actor", &input, true).unwrap();
            assert!(!capabilities_for_principal(&snapshot.document, "other").contains("view"));
        }
    }

    #[test]
    fn copied_capabilities_stale_views_and_escalation_are_refused() {
        let (mut admin, input) = fixture("$ADMIN");
        assert!(edit(&mut admin, "actor", &input, true).is_err());
        let (mut snapshot, mut input) = fixture("$SUPERADMIN");
        assert!(edit(&mut snapshot, "actor", &input, false).is_err());
        for target in ["actor", "$ROOT", "$SUPERADMIN", "unknown"] {
            input.target = target.into();
            assert!(edit(&mut snapshot, "actor", &input, true).is_err());
        }
        input.target = "other".into();
        for cap in ["unheld", AUTHORIZE_CAPABILITY, READ_CAPABILITY] {
            input.capability = cap.into();
            assert!(edit(&mut snapshot, "actor", &input, true).is_err());
        }
        input.capability = "view".into();
        snapshot.generation = [8; 32];
        assert!(edit(&mut snapshot, "actor", &input, true).is_err());
        assert_eq!(snapshot.document["other"]["capabilities"], json!([]));
    }
}

//! Admit a compiled handler only when its contract matches the present seal.
//!
//! The generated artifact records the binary's version and complete method
//! declarations and state fields. It grants no authority and establishes no plugin existence:
//! the trusted sealer-owned, manifest-pinned catalog is always read first.
//! No consumer re-hashing, schema regeneration, or registry lookup occurs.
//!
//! This is separate from identity, caller grants, and argument validation.
//! Existing admission owns those checks. It must pass the exact capability
//! it exercised; this helper compares it to the same pinned declaration used
//! for compatibility. Semantic changes still require a schema version bump.

use std::collections::BTreeMap;
#[cfg(test)]
use std::path::Path;
use std::sync::OnceLock;

use anyhow::{Context as _, Result};
use op_state_store::MethodDecl;
use serde::Deserialize;

use crate::sealed_schema_reader::{
    ManifestPinnedSchemaDocument, blob_catalog_dir_from_env, read_manifest_pinned_schema_document,
};

#[cfg(test)]
#[path = "method_contract_admission_tests.rs"]
mod tests;

#[derive(Debug, Deserialize)]
struct CompiledPluginContract {
    version: String,
    fields: std::collections::HashMap<String, op_state_store::FieldSchema>,
    methods: BTreeMap<String, MethodDecl>,
}

type CompiledContracts = BTreeMap<String, CompiledPluginContract>;

fn compiled_contracts() -> Result<&'static CompiledContracts> {
    static CONTRACTS: OnceLock<Result<CompiledContracts, String>> = OnceLock::new();
    CONTRACTS
        .get_or_init(|| {
            serde_json::from_str(include_str!(concat!(
                env!("OUT_DIR"),
                "/compiled_method_contracts.json"
            )))
            .map_err(|error| error.to_string())
        })
        .as_ref()
        .map_err(|error| anyhow::anyhow!("invalid compiled method compatibility evidence: {error}"))
}

/// Admit a typed state reader or producer against an already pinned seal.
///
/// This compares build-time compatibility evidence, never runtime registry
/// membership. Callers must pin the authoritative catalog first, and producers
/// must call this before any durable callback or pending-publication marker.
/// The complete nested field declarations and plugin version must agree. The
/// public disclosure policy remains the exact sealed policy; it is not inferred
/// from compiled fields. Method admission and caller authorization are separate.
/// This does not establish an atomic catalog/state transaction.
pub(crate) fn admit_compiled_state_contract(
    pinned: &ManifestPinnedSchemaDocument,
    plugin_id: &str,
) -> Result<()> {
    anyhow::ensure!(
        pinned.blob.manifest.plugin_id == plugin_id,
        "pinned state contract is not for expected plugin {plugin_id}"
    );
    admit_compiled_state_schema(&pinned.schema, plugin_id)
}

/// Admit a typed state schema against the build-time compiled contract.
/// The caller supplies the schema from the sealed catalog it already holds
/// (loaded once from the shm source); hot paths must not re-read and
/// re-parse the pinned blob on every call.
pub(crate) fn admit_compiled_state_schema(
    schema: &op_state_store::PluginSchema,
    plugin_id: &str,
) -> Result<()> {
    anyhow::ensure!(
        schema.name == plugin_id,
        "pinned state contract is not for expected plugin {plugin_id}"
    );
    let compiled = compiled_contracts()?
        .get(plugin_id)
        .with_context(|| format!("no compiled state compatibility evidence for {plugin_id}"))?;
    anyhow::ensure!(
        schema.version == compiled.version,
        "compiled/sealed state version mismatch for {plugin_id}: compiled {}, sealed {}; align the binary and sealed catalog before accessing typed state",
        compiled.version,
        schema.version
    );
    anyhow::ensure!(
        schema.fields == compiled.fields,
        "compiled/sealed state field contract mismatch for {plugin_id}; align the binary and sealed catalog before accessing typed state"
    );
    Ok(())
}

/// Re-read the pinned catalog and reject contract drift before backend effects.
///
/// Use the canonical schema method key, not a transport alias. The returned
/// declaration comes from the exact pinned snapshot checked here; callers can
/// use its arguments for separately normalized input validation. This function
/// does not admit identity, grant capability, or claim a cross-call catalog lock.
pub(crate) fn admit_compiled_method(
    plugin_id: &str,
    canonical_method: &str,
    exercised_capability: Option<&str>,
) -> Result<MethodDecl> {
    // Only the plugin's sealed method index is read; the blob is not opened.
    let pinned = crate::sealed_schema_reader::read_manifest_pinned_method(
        &blob_catalog_dir_from_env(),
        plugin_id,
        canonical_method,
    )?
    .with_context(|| format!("method {plugin_id}.{canonical_method} is absent from pinned seal"))?;
    admit_indexed_method(&pinned, plugin_id, canonical_method, exercised_capability)
}

/// Retain the complete admitted plugin for methods which consume its catalog
/// metadata. A second catalog read could observe a different seal.
pub(crate) fn admit_compiled_invocation(
    plugin_id: &str,
    canonical_method: &str,
    exercised_capability: Option<&str>,
) -> Result<(MethodDecl, op_state_store::PluginSchema)> {
    // Even absent/broken evidence must never act as a fallback existence index.
    let pinned = read_manifest_pinned_schema_document(&blob_catalog_dir_from_env(), plugin_id)?;
    let declaration = admit_pinned_method(
        &pinned,
        plugin_id,
        canonical_method,
        exercised_capability,
        compiled_contracts()?,
    )?;
    Ok((declaration, pinned.schema))
}

/// Validate against the same declaration admitted immediately before dispatch.
/// Outer transports may have admitted an earlier seal. Do not echo rejected
/// argument values: inputs can contain provider credentials or private data.
pub(crate) fn validate_admitted_arguments(
    declaration: &MethodDecl,
    arguments: &serde_json::Value,
) -> Result<()> {
    let contract = serde_json::to_value(&declaration.args)?;
    let validator =
        jsonschema::Validator::new(&contract).context("invalid admitted method input contract")?;
    validator.validate(arguments).map_err(|error| {
        anyhow::anyhow!(
            "arguments do not conform to admitted method at {}",
            error.instance_path
        )
    })
}

/// Check the result without including private result values in an error.
pub(crate) fn validate_admitted_output(
    declaration: &MethodDecl,
    output: &serde_json::Value,
) -> Result<()> {
    let returns = declaration
        .returns
        .as_ref()
        .context("admitted method has no output contract")?;
    let contract = serde_json::to_value(returns)?;
    let validator =
        jsonschema::Validator::new(&contract).context("invalid admitted method output contract")?;
    validator.validate(output).map_err(|error| {
        anyhow::anyhow!(
            "result does not conform to admitted method at {}",
            error.instance_path
        )
    })
}

fn admit_pinned_method(
    pinned: &ManifestPinnedSchemaDocument,
    plugin_id: &str,
    canonical_method: &str,
    exercised_capability: Option<&str>,
    compiled: &CompiledContracts,
) -> Result<MethodDecl> {
    let declaration = pinned
        .schema
        .methods
        .get(canonical_method)
        .with_context(|| {
            format!("method {plugin_id}.{canonical_method} is absent from pinned seal")
        })?;
    admit_declaration(
        &pinned.schema.version,
        declaration,
        plugin_id,
        canonical_method,
        exercised_capability,
        compiled,
    )
}

/// Admit a method resolved from the plugin's sealed method index. Same
/// compiled-contract evidence and exact capability as the full-document path.
pub(crate) fn admit_indexed_method(
    pinned: &crate::sealed_schema_reader::ManifestPinnedMethod,
    plugin_id: &str,
    canonical_method: &str,
    exercised_capability: Option<&str>,
) -> Result<MethodDecl> {
    admit_declaration(
        &pinned.version,
        &pinned.declaration,
        plugin_id,
        canonical_method,
        exercised_capability,
        compiled_contracts()?,
    )
}

fn admit_declaration(
    sealed_version: &str,
    declaration: &MethodDecl,
    plugin_id: &str,
    canonical_method: &str,
    exercised_capability: Option<&str>,
    compiled: &CompiledContracts,
) -> Result<MethodDecl> {
    let compiled_plugin = compiled.get(plugin_id).with_context(|| {
        format!("no compiled method compatibility evidence for sealed plugin {plugin_id}")
    })?;
    anyhow::ensure!(
        sealed_version == compiled_plugin.version,
        "compiled/sealed plugin version mismatch for {plugin_id}: compiled {}, sealed {}; align the binary and sealed catalog before dispatch",
        compiled_plugin.version,
        sealed_version
    );
    let compiled_method = compiled_plugin
        .methods
        .get(canonical_method)
        .with_context(|| {
            format!("no compiled method compatibility evidence for {plugin_id}.{canonical_method}")
        })?;
    anyhow::ensure!(
        declaration == compiled_method,
        "compiled/sealed method contract mismatch for {plugin_id}.{canonical_method}; align the binary and sealed catalog before dispatch"
    );
    anyhow::ensure!(
        declaration.required_capability.as_deref() == exercised_capability,
        "exercised capability differs from pinned method {plugin_id}.{canonical_method}"
    );
    Ok(declaration.clone())
}

/// Admit a method from a catalog snapshot already pinned by a typed private
/// consumer. This avoids a second environment-selected catalog read while
/// retaining the same generated compatibility evidence and exact capability.
pub(crate) fn admit_pinned_compiled_method(
    pinned: &ManifestPinnedSchemaDocument,
    plugin_id: &str,
    canonical_method: &str,
    exercised_capability: Option<&str>,
) -> Result<MethodDecl> {
    admit_pinned_method(
        pinned,
        plugin_id,
        canonical_method,
        exercised_capability,
        compiled_contracts()?,
    )
}

#[cfg(test)]
fn admit_fixture_method(
    catalog_dir: &Path,
    plugin_id: &str,
    canonical_method: &str,
    exercised_capability: Option<&str>,
    compiled: &CompiledContracts,
) -> Result<MethodDecl> {
    let pinned = read_manifest_pinned_schema_document(catalog_dir, plugin_id)?;
    admit_pinned_method(
        &pinned,
        plugin_id,
        canonical_method,
        exercised_capability,
        compiled,
    )
}

#[cfg(test)]
mod media_player_contract {
    use super::{validate_admitted_arguments, validate_admitted_output};
    use op_plugins::state_plugins::media_player::media_player_schema;
    use serde_json::json;

    #[test]
    fn the_sealed_player_contract_round_trips_and_refuses_what_it_does_not_declare() {
        let schema = media_player_schema();
        let encoded = serde_json::to_value(&schema).unwrap();
        let sealed: op_state_store::PluginSchema = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(serde_json::to_value(&sealed).unwrap(), encoded);
        assert!(sealed.validate_capability_closure().ok());
        let id = uuid::Uuid::new_v4().to_string();
        let instance = json!({"kind": "instance", "id": id});
        let status = &sealed.methods["status"];
        validate_admitted_arguments(status, &json!({"instance": instance})).unwrap();
        for refused in [
            json!({"instance": instance, "path": "/usr/bin/player"}),
            json!({"instance": {"kind": "instance", "id": id, "bus": ":1.42"}}),
            json!({"instance": {"kind": "launch", "id": id}}),
            json!({"instance": {"kind": "instance", "id": id.to_uppercase()}}),
            json!({"instance": {"kind": "instance", "id": "org.mpris.MediaPlayer2.vlc"}}),
            json!({"command": "playerctl play"}),
        ] {
            assert!(validate_admitted_arguments(status, &refused).is_err());
        }
        assert!(validate_admitted_arguments(&sealed.methods["launch"], &json!({"application": instance})).is_err());
        let list = &sealed.methods["list"];
        validate_admitted_arguments(list, &json!({})).unwrap();
        assert!(validate_admitted_arguments(list, &json!({"filter": "vlc"})).is_err());
        let choice = |_| json!({
            "label": "Player",
            "target": {"kind": "instance", "id": uuid::Uuid::new_v4().to_string()},
            "actions": ["status"],
        });
        let many = |count: usize| json!({"choices": (0..count).map(choice).collect::<Vec<_>>()});
        validate_admitted_output(list, &many(64)).unwrap();
        assert!(validate_admitted_output(list, &many(65)).is_err());
        let one = |choice: serde_json::Value| json!({"choices": [choice]});
        for refused in [
            json!({"label": "", "target": {"kind": "launch", "id": id}, "actions": ["launch"]}),
            json!({"label": "Player", "target": instance, "actions": ["play", "play"]}),
            json!({"label": "Player", "target": instance, "actions": ["open_uri"]}),
            json!({"label": "Player", "target": instance, "actions": ["status"], "exec": "vlc"}),
        ] {
            assert!(validate_admitted_output(list, &one(refused)).is_err());
        }
        // A declaration that differs from the sealed one is not it.
        let mut tampered = sealed.methods["status"].clone();
        tampered.required_capability = Some(op_plugins::state_plugins::media_player::CONTROL.into());
        assert_ne!(serde_json::to_value(&tampered).unwrap(), serde_json::to_value(status).unwrap());
    }
}

#[cfg(test)]
mod linux_desktop_contract {
    use super::{validate_admitted_arguments, validate_admitted_output};
    use op_plugins::state_plugins::linux_desktop::{PILOT_UNIT, linux_desktop_schema};
    use serde_json::json;

    #[test]
    fn the_sealed_installation_contract_takes_nothing_and_names_only_the_fixed_unit() {
        let schema = linux_desktop_schema();
        let encoded = serde_json::to_value(&schema).unwrap();
        let sealed: op_state_store::PluginSchema = serde_json::from_value(encoded.clone()).unwrap();
        assert_eq!(serde_json::to_value(&sealed).unwrap(), encoded);
        assert!(sealed.validate_capability_closure().ok());
        for (name, method) in &sealed.methods {
            validate_admitted_arguments(method, &json!({})).unwrap();
            for refused in [
                json!({"unit": PILOT_UNIT}),
                json!({"unit": "sshd.service"}),
                json!({"machine": "gnoppix-dev"}),
                json!({"force": true}),
                json!({"command": "systemctl restart"}),
                json!({"arguments": ["--now"]}),
            ] {
                assert!(validate_admitted_arguments(method, &refused).is_err(), "{name} took {refused}");
            }
        }
        let enforcement = &sealed.methods["get_enforcement_state"];
        validate_admitted_output(enforcement, &json!({"managed": false, "evidence": "unavailable", "binding_revision": 2})).unwrap();
        assert!(validate_admitted_output(enforcement, &json!({"managed": true, "evidence": "trusted", "binding_revision": 2})).is_err());
        let inspect = &sealed.methods["inspect_service"];
        validate_admitted_output(inspect, &json!({"unit": PILOT_UNIT, "active_state": "active", "sub_state": "running"})).unwrap();
        for refused in [
            json!({"unit": "sshd.service", "active_state": "active", "sub_state": "running"}),
            json!({"unit": PILOT_UNIT, "active_state": "active", "sub_state": "running", "main_pid": 7}),
        ] {
            assert!(validate_admitted_output(inspect, &refused).is_err());
        }
        let start = &sealed.methods["start_service"];
        validate_admitted_output(start, &json!({"action": "start", "disposition": "accepted"})).unwrap();
        for refused in [
            json!({"action": "start", "disposition": "accepted", "active_state": "active"}),
            json!({"action": "start", "disposition": "done"}),
            json!({"action": "restart", "disposition": "accepted"}),
        ] {
            assert!(validate_admitted_output(start, &refused).is_err());
        }
        // The grant document's resource rows use the plugin's own names.
        assert_eq!(crate::grant_document::INSTALLATION_PILOT_UNIT, PILOT_UNIT);
    }
}

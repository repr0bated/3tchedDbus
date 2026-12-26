//! One admitted argv execution inside the exact owned Incus or LXD guest, never the host.
use super::*;
use op_cozo_store::{ContainerExecJournal, ContainerExecRequest};
use op_plugins::state_plugins::identity_sled::{
    ExecuteInOwnedContainerInput, ExecuteInOwnedContainerOutput,
};
use sha2::{Digest as _, Sha256};

#[path = "runtime_identity_retirement.rs"]
pub(super) mod retirement;

const CAPABILITY: &str = "cap.service.identity-sled.container.exec@v1";
const OUTPUT_BYTES: usize = 1024 * 1024;

fn is_configured_chatbot(session_id: &str, wireguard_pubkey: &str) -> bool {
    control_plane_chatbot_session_id().as_deref() == Some(session_id)
        || configured_chatbot_key().as_deref() == Some(wireguard_pubkey)
}

fn is_configured_chatbot_principal(principal_id: &str) -> bool {
    std::env::var("OP_CONTROL_PLANE_CHATBOT_PRINCIPAL_ID")
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
        .as_deref()
        == Some(principal_id)
}

fn is_configured_chatbot_sled(sled: &ContainerIdentitySled) -> bool {
    is_configured_chatbot(&sled.session_id, &sled.wireguard_pubkey)
        || sled
            .instance
            .as_ref()
            .is_some_and(|instance| retained_chatbot_name(&instance.name))
}

fn validate(input: &ExecuteInOwnedContainerInput) -> anyhow::Result<()> {
    ensure!(
        input.operation_id != retirement::RESERVATION
            && !retirement::SPENT_RESERVATIONS.contains(&input.operation_id.as_str()),
        "reserved guest execution ID"
    );
    for value in [&input.operation_id, &input.session_id] {
        ensure!(
            uuid::Uuid::parse_str(value)?.to_string() == *value,
            "noncanonical guest execution UUID"
        );
    }
    ensure!(
        !input.command.is_empty()
            && input.command.len() <= 128
            && !input.command[0].is_empty()
            && input
                .command
                .iter()
                .all(|arg| arg.len() <= 16384 && !arg.contains('\0'))
            && serde_json::to_vec(&input.command)?.len() <= 60000,
        "guest command exceeds argv count, byte or NUL bounds"
    );
    Ok(())
}

fn bound_output(mut text: String) -> (String, u64, bool) {
    let bytes = text.len() as u64;
    let truncated = text.len() > OUTPUT_BYTES;
    if truncated {
        let mut end = OUTPUT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    (text, bytes, truncated)
}

async fn root_receipt(store: &IdentitySledStore, target: &str) -> anyhow::Result<String> {
    let cozo = store.cozo.clone();
    let target = target.to_owned();
    tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
        if let Some(upgrade) = cozo.read_native_root_upgrade(&target)? {
            ensure!(upgrade.committed_revision != 0 && upgrade.phase == "identity-committed",
                "guest root upgrade is unresolved");
            return Ok(serde_json::json!({"operation_id":upgrade.operation_id,"plan_sha256":upgrade.plan_sha256,
                "new_root_uuid":native_upgrade::execution_root(&upgrade)?,"committed_revision":upgrade.committed_revision}).to_string());
        }
        let receipt = cozo.read_clean_provision(&target)?.context("guest exec requires its committed root provenance")?;
        Ok(serde_json::json!({"plan_sha256":receipt.plan_sha256,"committed_revision":receipt.committed_revision,
            "provenance_sha256":format!("{:x}",Sha256::digest(receipt.provenance_json.as_bytes()))}).to_string())
    }).await?
}

async fn prove_target(
    engine: &NativeOwner,
    store: &IdentitySledStore,
    target: &str,
    pinned: Option<&ContainerExecRequest>,
) -> anyhow::Result<(ContainerIdentitySled, String)> {
    if let Some(row) = lxd_subsidiary::row(&store.cozo, target).await? {
        let sled = lxd_subsidiary::prove_exec(engine, store, &row).await?;
        ensure!(
            !is_configured_chatbot_sled(&sled),
            "Malkovich cannot be targeted by direct identity execution"
        );
        let root = serde_json::json!({"provenance":"lxd-subsidiary","native_uuid":row.native_uuid,
            "request_sha256":format!("{:x}",Sha256::digest(row.request_json.as_bytes()))})
        .to_string();
        ensure!(
            pinned.is_none_or(
                |pin| pin.target_root_receipt == root && pin.native_uuid == row.native_uuid
            ),
            "guest execution pinned LXD container changed"
        );
        return Ok((sled, root));
    }
    engine.revalidate().await?;
    let expected = load_revision(store, target).await?;
    let mut sled = revision_sled(&expected)?.context("guest execution identity absent")?;
    admit_lifecycle_owner(engine, store, &sled).await?;
    ensure!(
        sled.active && sled.is_anchored(),
        "guest execution requires its anchored running identity"
    );
    if is_configured_chatbot_sled(&sled) {
        engine.verify_own(&sled).await?;
        ensure!(
            is_configured_chatbot_principal(&engine.caller.principal_id)
                && sled.instance.as_ref().is_some_and(|instance|
                    crate::identity_binding::configured_chatbot_instance_matches(&sled, instance))
                && engine.runtime.current_grants(&engine.caller).await?.contains(CAPABILITY),
            "control-plane execution requires its own bound container and current execution grant"
        );
    }
    let guard = prepare_identity_root_start(
        store,
        &expected,
        &mut sled,
        &native_identity_storage_verifier(),
    )
    .await?
    .context("guest execution root provenance guard absent")?;
    engine.retain(guard);
    let bound = sled
        .instance
        .as_ref()
        .context("guest execution native binding absent")?;
    let (raw, _) = IncusRootRepairBackend::local()
        .instance(&bound.name)
        .await?;
    let actual = IncusPlugin::instance_from_native_metadata(raw.clone())?;
    ensure!(
        actual.status == "Running"
            && identity_instance_matches(&sled, &actual)
            && clean_provision::binding_matches(
                &serde_json::to_string(bound)?,
                &serde_json::to_string(&actual)?
            ),
        "guest native UUID or isolation authority changed"
    );
    native_attachment::validate_instance(
        &raw,
        &sled.session_id,
        &sled.wireguard_pubkey,
        raw["config"]["user.opdbus.parent_principal_id"].as_str(),
    )?;
    let root = root_receipt(store, target).await?;
    if let Some(pin) = pinned {
        ensure!(
            pin.target_root_receipt == root
                && raw["config"]["volatile.uuid"] == pin.native_uuid
                && clean_provision::binding_matches(
                    &pin.target_instance_json,
                    &serde_json::to_string(&actual)?
                ),
            "guest execution pinned root, UUID or native definition changed"
        );
    }
    admit_lifecycle_owner(engine, store, &sled).await?;
    Ok((sled, root))
}

async fn persist_result(
    store: &IdentitySledStore,
    journal: ContainerExecJournal,
    result: JsonValue,
    unknown: bool,
) -> anyhow::Result<ContainerExecJournal> {
    let cozo = store.cozo.clone();
    let json = serde_json::to_string(&result)?;
    Ok(
        tokio::task::spawn_blocking(move || cozo.finish_container_exec(&journal, &json, unknown))
            .await??,
    )
}

async fn incus_exec(name: &str, command: &[String]) -> anyhow::Result<(i64, String, String)> {
    let observation = op_plugins::state_plugins::incus::dispatch_incus_method_observed(
        "exec_instance",
        &serde_json::json!({"name":name,"command":command}),
    )
    .await?;
    let native: op_plugins::state_plugins::incus::ExecInstanceOutput =
        serde_json::from_value(observation.result)?;
    ensure!(
        native.completed && native.name == name,
        "guest execution result target or completion differs"
    );
    Ok((native.exit_code, native.stdout, native.stderr))
}

pub(super) async fn execute(
    engine: &NativeOwner,
    store: &IdentitySledStore,
    args: &JsonValue,
) -> anyhow::Result<JsonValue> {
    let input: ExecuteInOwnedContainerInput = serde_json::from_value(args.clone())?;
    validate(&input)?;
    let caller_revision = load_revision(store, &engine.caller.session_id).await?;
    let caller_is_chatbot = revision_sled(&caller_revision)?
        .as_ref()
        .is_some_and(is_configured_chatbot_sled);
    if is_configured_chatbot_principal(&engine.caller.principal_id)
            || is_configured_chatbot(
                &engine.caller.session_id,
                &engine.caller.claims().wireguard_pubkey,
            )
            || caller_is_chatbot
    {
        ensure!(caller_is_chatbot && input.session_id == engine.caller.session_id,
            "control-plane execution is restricted to its own container");
    }
    crate::method_contract_admission::admit_compiled_method(
        "identity_sled",
        "execute_in_owned_container",
        Some(CAPABILITY),
    )?;
    let seal = strict_identity_contract()?;
    engine.retain(
        store
            .lifecycle_lock(&input.session_id)
            .await
            .lock_owned()
            .await,
    );
    let (sled, root) = prove_target(engine, store, &input.session_id, None).await?;
    let lxd = lxd_subsidiary::row(&store.cozo, &input.session_id).await?;
    let instance = sled
        .instance
        .as_ref()
        .context("guest native binding absent")?;
    let native_uuid = instance
        .config
        .as_ref()
        .and_then(|config| config.get("volatile.uuid"))
        .context("guest native UUID absent")?
        .clone();
    let arguments_json = serde_json::to_string(&input)?;
    let request = ContainerExecRequest {
        operation_id: input.operation_id.clone(),
        actor_id: engine.caller.principal_id.clone(),
        caller_session: engine.caller.session_id.clone(),
        caller_genesis: engine.caller.session_genesis.clone(),
        target_session: input.session_id.clone(),
        native_uuid,
        schema_hash: seal.schema_hash.clone(),
        arguments_sha256: format!("{:x}", Sha256::digest(arguments_json.as_bytes())),
        arguments_json,
        target_instance_json: serde_json::to_string(instance)?,
        target_root_receipt: root,
    };
    let cozo = store.cozo.clone();
    let requested = request.clone();
    let (journal, fresh) =
        tokio::task::spawn_blocking(move || cozo.reserve_container_exec(requested)).await??;
    if !fresh {
        ensure!(
            journal.phase == "complete",
            "guest execution outcome is unknown; original operation must not be repeated"
        );
        prove_target(engine, store, &input.session_id, Some(&request)).await?;
        let mut result: JsonValue = serde_json::from_str(&journal.result_json)?;
        result["replayed"] = true.into();
        return Ok(result);
    }
    store.mark_effect();
    prove_target(engine, store, &input.session_id, Some(&request)).await?;
    ensure!(
        strict_identity_contract()?.schema_hash == request.schema_hash,
        "guest execution schema pin changed"
    );
    let outcome = match &lxd {
        Some(row) => lxd_subsidiary::exec(row, input.command).await,
        None => incus_exec(&instance.name, &input.command).await,
    };
    let result = match outcome {
        Ok((exit_code, stdout, stderr)) => {
            let (stdout, stdout_bytes, stdout_truncated) = bound_output(stdout);
            let (stderr, stderr_bytes, stderr_truncated) = bound_output(stderr);
            serde_json::to_value(ExecuteInOwnedContainerOutput {
                operation_id: input.operation_id,
                session_id: input.session_id.clone(),
                native_uuid: request.native_uuid.clone(),
                exit_code,
                stdout,
                stderr,
                stdout_bytes,
                stderr_bytes,
                stdout_truncated,
                stderr_truncated,
                replayed: false,
            })?
        }
        Err(error) => {
            persist_result(
                store,
                journal,
                serde_json::json!({"operation_id":input.operation_id,
                "phase":"unknown","error":error.to_string()}),
                true,
            )
            .await?;
            return Err(error.context(
                "guest execution outcome recorded as unknown; POST must not be repeated",
            ));
        }
    };
    // Persist actual process evidence even if authority is revoked during the
    // command. Revalidation controls disclosure, never retries the process.
    let completed = persist_result(store, journal, result, false).await?;
    prove_target(engine, store, &input.session_id, Some(&request)).await?;
    ensure!(
        strict_identity_contract()?.schema_hash == request.schema_hash,
        "guest execution schema changed after effect"
    );
    Ok(serde_json::from_str(&completed.result_json)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn input() -> ExecuteInOwnedContainerInput {
        ExecuteInOwnedContainerInput {
            operation_id: "00000000-0000-4000-8000-000000000001".into(),
            session_id: "fb86888e-d6ab-d4f7-6278-9fe116c46b1c".into(),
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "printf '%s' 'literal;$(not-host-shell)'".into(),
            ],
        }
    }
    #[test]
    fn ordinary_exec_cannot_consume_the_one_use_retirement_id() {
        for reserved in std::iter::once(retirement::RESERVATION)
            .chain(retirement::SPENT_RESERVATIONS.iter().copied())
        {
            let mut request = input();
            request.operation_id = reserved.into();
            assert!(validate(&request).is_err());
        }
    }

    #[test]
    fn guest_exec_preserves_argv_and_rejects_malformed_bounds() {
        let original = input();
        assert!(validate(&original).is_ok());
        let decoded: ExecuteInOwnedContainerInput =
            serde_json::from_str(&serde_json::to_string(&original).unwrap()).unwrap();
        assert_eq!(decoded.command, original.command);
        for command in [
            vec![],
            vec![String::new()],
            vec!["a\0b".into()],
            vec!["a".repeat(16385)],
            vec!["x".into(); 129],
        ] {
            let mut bad = input();
            bad.command = command;
            assert!(validate(&bad).is_err());
        }
        let mut bad = input();
        bad.session_id = "../host".into();
        assert!(validate(&bad).is_err());
    }
    #[test]
    fn guest_output_truncation_is_explicit_and_preserves_utf8() {
        let text = "é".repeat(OUTPUT_BYTES);
        let (bounded, original_bytes, truncated) = bound_output(text);
        assert!(truncated);
        assert_eq!(original_bytes, (OUTPUT_BYTES * 2) as u64);
        assert!(bounded.len() <= OUTPUT_BYTES);
        assert!(bounded.ends_with('é'));
        let (text, bytes, truncated) = bound_output("actual output".into());
        assert_eq!(
            (text.as_str(), bytes, truncated),
            ("actual output", 13, false)
        );
    }
}

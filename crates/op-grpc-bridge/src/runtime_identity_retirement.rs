//! A single irreversible reservation for one fixed guest maintenance action.
//! No generic argv authority, target selection or guest power transition.

use super::*;
use op_plugins::state_plugins::identity_sled::{
    RETIRE_CAPABILITY, RetireGnoppixCrdInput, RetireGnoppixCrdOutput,
};
use serde::Deserialize;
use sha2::Digest as _;

// One Cozo key for this action across all callers, approvals and guest renames.
// Ordinary exec rejects it before reservation. It is not the tracker UUID.
pub(super) const RESERVATION: &str = "29145484-3f19-4dc4-8120-9f754343edeb";
// Reservations already used. Each stays consumed in Cozo and ordinary exec
// keeps refusing it. c789fa52 ended outcome-unknown on 2026-12-17: the
// guest half refused the default 1777 /run before opening the system bus.
pub(super) const SPENT_RESERVATIONS: &[&str] = &["c789fa52-408e-87e2-b26f-b949c633019f"];
const PLAN_DIR: &str = "/var/lib/op-dbus/gnoppix-crd-retirement";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    principal_id: String,
    session_id: String,
    session_genesis: String,
    native_name: String,
    native_uuid: String,
}

impl Pin {
    fn valid(&self) -> bool {
        [&self.principal_id, &self.session_id, &self.native_uuid].into_iter().all(|value| {
            uuid::Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == *value)
        }) && !self.session_genesis.is_empty() && !self.native_name.is_empty()
    }

    fn matches(&self, caller: &VerifiedCaller) -> bool {
        self.principal_id == caller.principal_id && self.session_id == caller.session_id
            && self.session_genesis == caller.session_genesis
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    version: u32,
    issuer: String,
    issued_at: i64,
    expires_at: i64,
    action: String,
    desktop_user: String,
    desktop_uid: u32,
    unit: String,
    package: String,
    caller: Pin,
    target: Pin,
    target_root_plan_sha256: String,
    schema_sha256: String,
}

fn valid_window(issued: i64, expires: i64, current: i64) -> bool {
    issued > 0 && issued <= current && current < expires
        && expires.checked_sub(issued).is_some_and(|seconds| seconds <= 900)
}

impl Approval {
    fn validate(&self, current: i64) -> anyhow::Result<()> {
        ensure!(
            self.version == 1 && self.issuer == "host-root"
                && valid_window(self.issued_at, self.expires_at, current)
                && self.action == "identity_sled.retire_gnoppix_crd"
                && self.desktop_user == "gnoppix" && self.desktop_uid == 1000
                && self.unit == "chrome-remote-desktop@gnoppix.service"
                && self.package == "chrome-remote-desktop"
                && self.caller.valid() && self.target.valid()
                && self.caller.native_name == CONTROL_PLANE_CHATBOT_CONTAINER
                && self.target.native_name != CONTROL_PLANE_CHATBOT_CONTAINER
                && self.target.native_name != RESERVED_CHATBOT_CONTAINER
                && self.caller.native_uuid != self.target.native_uuid
                && self.caller.principal_id != self.target.principal_id
                && self.caller.session_id != self.target.session_id
                && root_repair::valid_digest(&self.target_root_plan_sha256)
                && root_repair::valid_digest(&self.schema_sha256),
            "invalid or expired maintenance approval"
        );
        Ok(())
    }
}

async fn approval(digest: &str) -> anyhow::Result<Approval> {
    let digest = digest.to_owned();
    tokio::task::spawn_blocking(move || {
        let bytes = root_repair::trusted_plan_bytes_at(
            std::path::Path::new(PLAN_DIR), RESERVATION, &digest, 0,
        )?;
        let approval: Approval = serde_json::from_slice(&bytes)?;
        approval.validate(now())?;
        Ok(approval)
    }).await?
}

// A human's ownership of the chatbot is NOT a reverse grant. Require both
// the exact owner pair and an explicit, direct, action-specific capability.
fn admit_grants(document: &JsonValue, owner: &str, chatbot: &str) -> anyhow::Result<()> {
    ensure!(
        crate::grant_document::chatbot_owner(document).map_err(anyhow::Error::msg)?
            == Some((owner, chatbot))
            && document[chatbot]["capabilities"].as_array()
                .is_some_and(|caps| caps.iter().any(|cap| cap == RETIRE_CAPABILITY)),
        "maintenance requires the designated human and explicit chatbot grant"
    );
    Ok(())
}

async fn admit_caller(
    engine: &NativeOwner,
    store: &IdentitySledStore,
    plan: &Approval,
) -> anyhow::Result<()> {
    let caller = &engine.caller;
    ensure!(plan.caller.matches(caller) && is_configured_chatbot_principal(&caller.principal_id),
        "wrong maintenance caller");
    let sled = revision_sled(&load_revision(store, &caller.session_id).await?)?
        .context("missing maintenance service identity")?;
    let instance = sled.instance.as_ref().context("missing service container")?;
    ensure!(
        sled.active && sled.org_relation.is_none()
            && crate::identity_binding::configured_chatbot_instance_matches(&sled, instance)
            && instance.name == plan.caller.native_name
            && instance.config.as_ref().and_then(|c| c.get("volatile.uuid")) == Some(&plan.caller.native_uuid),
        "configured maintenance container changed"
    );
    engine.verify_own(&sled).await?;
    caller.retirement_mount.as_ref().context("direct maintenance mount required")?
        .verify(&engine.runtime, caller, &engine.operation_id, &plan.caller.native_uuid).await?;
    admit_grants(&crate::admission::read_grant_document()?, &plan.target.principal_id, &caller.principal_id)?;
    ensure!(strict_identity_contract()?.schema_hash == plan.schema_sha256,
        "maintenance schema changed");
    plan.validate(now())
}

async fn target(
    engine: &NativeOwner,
    store: &IdentitySledStore,
    plan: &Approval,
) -> anyhow::Result<(String, String)> {
    let pin = &plan.target;
    let revision = load_revision(store, &pin.session_id).await?;
    let sled = revision_sled(&revision)?.context("target identity absent")?;
    let (name, uuid) = crate::runtime_desktop::human_workspace(
        &sled, &pin.principal_id, &pin.session_genesis,
    ).context("private human container required")?;
    ensure!(sled.session_id == pin.session_id && name == pin.native_name && uuid == pin.native_uuid
        && !is_configured_chatbot_sled(&sled)
        && lxd_subsidiary::row(&store.cozo, &pin.session_id).await?.is_none(),
        "maintenance target differs from the approved human container");
    seed_provision::target_key_is_registered(&sled.wireguard_pubkey).await?;

    // No lifecycle authorization in the reverse direction, adoption, root
    // repair, attach, or power change. Require an existing verified native root.
    let guard = clean_provision::guard_start(store, &revision, &sled).await?
        .context("target lacks committed native storage provenance")?;
    ensure!(!guard.should_start, "maintenance cannot start a guest");
    engine.retain(guard);
    let root = root_receipt(store, &pin.session_id).await?;
    let receipt: JsonValue = serde_json::from_str(&root)?;
    ensure!(receipt["plan_sha256"] == plan.target_root_plan_sha256,
        "target root provenance changed");

    let (raw, _) = IncusRootRepairBackend::local().instance(name).await?;
    ensure!(raw["name"] == pin.native_name && raw["config"]["volatile.uuid"] == pin.native_uuid,
        "approved native name or UUID changed");
    native_attachment::validate_instance(&raw, &pin.session_id, &sled.wireguard_pubkey, None)?;
    let actual = IncusPlugin::instance_from_native_metadata(raw)?;
    // Keep the original Cozo document, including fields not represented by
    // IncusInstance. Re-encoding its HashMaps would randomize key order.
    let stored = revision.record.context("missing native definition")?.instance_json;
    ensure!(actual.status == "Running" && identity_instance_matches(&sled, &actual)
        && clean_provision::binding_matches(&stored, &serde_json::to_string(&actual)?),
        "native maintenance target changed");
    Ok((stored, root))
}

fn same_instance(pinned: &str, observed: &str) -> bool {
    pinned == observed || matches!(
        (serde_json::from_str::<JsonValue>(pinned), serde_json::from_str::<JsonValue>(observed)),
        (Ok(JsonValue::Object(a)), Ok(JsonValue::Object(b))) if a == b
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GuestReceipt {
    result: RetireGnoppixCrdOutput,
    observation: (),
}

fn evidence(code: i64, stdout: &str, stderr: &str) -> anyhow::Result<RetireGnoppixCrdOutput> {
    ensure!(code == 0 && stderr.is_empty() && stdout.len() <= 4096,
        "maintenance runner did not return a bounded clean result");
    // Parse the original text to reject duplicate keys, and require JSON
    // objects (serde also accepts positional arrays for named structs).
    let GuestReceipt { result, observation: () } = serde_json::from_str(stdout)
        .map_err(|_| anyhow::anyhow!("invalid maintenance result"))?;
    ensure!(result.service_stopped && result.boot_disabled && result.package_removed
        && serde_json::from_str::<JsonValue>(stdout).is_ok_and(|v|
            v.get("result").is_some_and(JsonValue::is_object)
                && v.get("observation") == Some(&JsonValue::Null)),
        "incomplete maintenance result");
    Ok(result)
}

pub(in crate::runtime_identity_owner) async fn execute(
    engine: &NativeOwner,
    store: &IdentitySledStore,
    args: &JsonValue,
) -> anyhow::Result<JsonValue> {
    ensure!(engine.plugin == "identity_sled" && engine.method == RETIRE_GNOPPIX_CRD
        && engine.caller.retirement_mount.is_some(), "mounted retirement descriptor required");
    let input: RetireGnoppixCrdInput = serde_json::from_value(args.clone())?;
    let plan = approval(&input.approval_sha256).await?;
    admit_caller(engine, store, &plan).await?;
    let (seal, declaration) = engine.runtime.pinned_method("identity_sled", RETIRE_GNOPPIX_CRD)?;
    ensure!(seal.schema_hash == plan.schema_sha256 && !declaration.idempotent
        && declaration.required_capability.as_deref() == Some(RETIRE_CAPABILITY),
        "wrong retirement contract");
    let pin = &plan.target;
    engine.retain(store.lifecycle_lock(&pin.session_id).await.lock_owned().await);
    // Keep the original target kernel/process/namespace binding until the
    // final observation. Never act *as* that target or inherit its grants.
    let live = crate::runtime_fuse::resolve_container_caller(
        engine.runtime.catalog_dir(), &projection_shm::shm_state_dir(), &pin.native_name,
    ).await?;
    ensure!(pin.matches(&live), "wrong live target");
    let (instance, root) = target(engine, store, &plan).await?;
    let contract = serde_json::to_string(&serde_json::json!({
        "version": seal.schema.version, "declaration": declaration,
    }))?;
    let command = [
        crate::runtime::guest::RUNNER.to_owned(), pin.session_id.clone(), "identity_sled".into(),
        RETIRE_GNOPPIX_CRD.into(), contract, serde_json::to_string(&input)?,
    ];
    let arguments_json = serde_json::to_string(&serde_json::json!({"command":command}))?;
    let request = ContainerExecRequest {
        operation_id: RESERVATION.into(),
        actor_id: engine.caller.principal_id.clone(),
        caller_session: engine.caller.session_id.clone(),
        caller_genesis: engine.caller.session_genesis.clone(),
        target_session: pin.session_id.clone(),
        native_uuid: pin.native_uuid.clone(),
        schema_hash: plan.schema_sha256.clone(),
        arguments_sha256: format!("{:x}", Sha256::digest(arguments_json.as_bytes())),
        arguments_json,
        target_instance_json: instance,
        target_root_receipt: root,
    };
    live.authority.revalidate().await?;
    admit_caller(engine, store, &plan).await?;
    approval(&input.approval_sha256).await?;
    let cozo = store.cozo.clone();
    // The durable intent consumes permission even if the outer task is
    // interrupted during sync. There is no replay path, even for complete.
    let (journal, fresh) =
        tokio::task::spawn_blocking(move || cozo.reserve_container_exec(request)).await??;
    ensure!(fresh, "retirement already consumed; inspect the original receipt");
    store.mark_effect();
    let recheck = async || {
        let (instance, root) = target(engine, store, &plan).await?;
        ensure!(same_instance(&journal.request.target_instance_json, &instance)
            && root == journal.request.target_root_receipt, "pinned maintenance guest changed");
        live.authority.revalidate().await?;
        admit_caller(engine, store, &plan).await?;
        approval(&input.approval_sha256).await?;
        Ok::<(), anyhow::Error>(())
    };
    let outcome = async {
        recheck().await?;
        let (code, out, err) = incus_exec(&pin.native_name, &command).await
            .map_err(|_| anyhow::anyhow!("maintenance runner outcome unavailable"))?;
        let result = serde_json::to_value(evidence(code, &out, &err)?)?;
        recheck().await?;
        Ok::<JsonValue, anyhow::Error>(result)
    }.await;
    match outcome {
        Ok(result) => {
            persist_result(store, journal, result.clone(), false).await?;
            Ok(result)
        }
        Err(_) => {
            persist_result(store, journal, serde_json::json!({"phase":"unknown"}), true).await?;
            anyhow::bail!("maintenance consumed; outcome unknown, do not repeat")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_recheck_ignores_map_order_but_not_field_changes() {
        let pinned = r#"{"name":"human","config":{"volatile.uuid":"x","key":"y"},"expanded_config":{"a":"b","c":"d"}}"#;
        let reordered = r#"{"config":{"key":"y","volatile.uuid":"x"},"expanded_config":{"c":"d","a":"b"},"name":"human"}"#;
        assert!(same_instance(pinned, reordered));
        assert!(!same_instance(pinned, &reordered.replace("\"d\"", "\"e\"")));
        assert!(!same_instance(pinned, &reordered.replace("\"x\"", "\"z\"")));
        assert!(!same_instance(pinned, &reordered.replace("\"key\":\"y\",", "")));
        assert!(!same_instance(pinned, "null"));
    }

    #[test]
    fn validity_is_short_nonrenewable_and_exclusive_at_expiry() {
        assert!(valid_window(1_000, 1_900, 1_000));
        assert!(!valid_window(1_000, 1_900, 1_900));
        assert!(!valid_window(1_000, 1_901, 1_100));
        assert!(!valid_window(1_000, 1_100, 999));
        assert!(!valid_window(i64::MIN, i64::MAX, 1_000));
    }

    #[test]
    fn approval_has_no_target_defaults_and_cannot_repurpose_the_action() {
        let mut document = serde_json::json!({
            "version":1,"issuer":"host-root","issued_at":1000,"expires_at":1800,
            "action":"identity_sled.retire_gnoppix_crd","desktop_user":"gnoppix","desktop_uid":1000,
            "unit":"chrome-remote-desktop@gnoppix.service","package":"chrome-remote-desktop",
            "caller":{"principal_id":"4c43829d-da2a-46dc-87a3-550901c97131",
                "session_id":"121ef82e-72ce-4d7e-aece-08d29aea034a","session_genesis":"service",
                "native_name":"3tchedChatbot","native_uuid":"62dcfefd-2c2d-4c85-9810-aeea43fb39a0"},
            "target":{"principal_id":"adf3e839-3eda-476e-ac57-8507f5872397",
                "session_id":"55993037-f740-44d4-b54a-c2c0445ad918","session_genesis":"human",
                "native_name":"existing-human","native_uuid":"faa4750c-f8fa-4089-ad00-45fd4efb5239"},
            "target_root_plan_sha256":"a".repeat(64),"schema_sha256":"b".repeat(64)
        });
        let accepts = |value: &JsonValue| Approval::deserialize(value)
            .is_ok_and(|approval| approval.validate(1200).is_ok());
        assert!(accepts(&document));
        for (field, value) in [
            ("unit", "lightdm.service"), ("package", "xfce4"), ("issuer", "caller"),
            ("action", "execute_in_owned_container"), ("command", "anything"),
        ] {
            let mut changed = document.clone();
            changed[field] = value.into();
            assert!(!accepts(&changed));
        }
        let mut alias = document.clone();
        alias["target"]["native_uuid"] = document["caller"]["native_uuid"].clone();
        assert!(!accepts(&alias));
        document["target"].as_object_mut().unwrap().remove("native_uuid");
        assert!(!accepts(&document));
    }

    #[test]
    fn ownership_alone_or_inherited_authority_cannot_retire_a_guest() {
        let owner = "54bdfa6b-50f8-4656-977f-83d9a8350beb";
        let robot = "5a92a209-7aa4-4614-a7c7-882ba2b0fc98";
        let mut grants = serde_json::json!({
            (owner): {"capabilities": [], "owned_chatbot_principal_id":robot},
            (robot): {"capabilities": []}
        });
        assert!(admit_grants(&grants, owner, robot).is_err());
        grants[robot]["capabilities"] = serde_json::json!([RETIRE_CAPABILITY]);
        admit_grants(&grants, owner, robot).unwrap();
        assert!(admit_grants(&grants, robot, owner).is_err());
        assert!(admit_grants(&grants, "other", robot).is_err());
        grants[owner].as_object_mut().unwrap().remove("owned_chatbot_principal_id");
        assert!(admit_grants(&grants, owner, robot).is_err());
    }

    #[test]
    fn an_incomplete_or_ambiguous_guest_receipt_is_never_success() {
        let good = r#"{"result":{"service_stopped":true,"boot_disabled":true,"package_removed":true},"observation":null}"#;
        let result = evidence(0, good, "").unwrap();
        assert!(result.service_stopped && result.boot_disabled && result.package_removed);
        assert!(evidence(1, good, "").is_err());
        assert!(evidence(0, good, "sensitive stderr").is_err());
        for bad in [good.replace("true", "false"), good.replace("null", "{}"),
            good.replace(",\"observation\":null", ""), good.replace("null", "null,\"other\":true"),
            good.replace("null", "null,\"observation\":null"), format!("{good}{good}"),
            format!("{good}{}", " ".repeat(4096)), "sensitive stdout".into()] {
            let error = evidence(0, &bad, "").unwrap_err();
            assert!(!format!("{error:#}").contains("sensitive"));
        }
    }
}

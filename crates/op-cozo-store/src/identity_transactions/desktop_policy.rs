//! Private graphics policy in the identity store. Adoption evidence stays in
//! identity_clean_provisions; settings and guest events never rewrite it.
use super::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Desired graphics policy shared by provisioning and settings. Never a grant.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(inline)]
pub enum DesktopMode {
    #[default]
    Off,
    OnDemand,
}

/// Proof supplied by the identity owner, not a browser-selected target.
/// Only (native_uuid, principal_id) is the stable policy key. The current
/// session and genesis must still match on each individual request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DesktopBinding {
    pub session_id: String,
    pub principal_id: String,
    pub session_genesis: String,
    pub native_uuid: String,
}

/// Opaque, non-reusable guest owner generations, not process/display IDs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopGeneration {
    Starting(String),
    Running(String),
}

/// Kernel lifetime of the identity mount's host-visible container init.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopInit {
    pub boot_id: uuid::Uuid,
    pub pid: u32,
    pub start_ticks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesktopPolicy {
    pub mode: DesktopMode,
    pub revision: u64,
    /// A charged job or workspace survives viewer loss. A pending stop with
    /// no generation means ownership is uncertain, not permission to retarget.
    #[serde(deserialize_with = "Option::deserialize")]
    pub generation: Option<DesktopGeneration>,
    pub stop_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_init: Option<DesktopInit>,
}

impl DesktopPolicy {
    fn validate(&self) -> Result<(), CozoError> {
        if self.revision == 0
            || self.host_init.as_ref().is_some_and(|init| init.boot_id.is_nil() || init.pid <= 1
                || init.start_ticks == 0 || (self.generation.is_none() && !self.stop_pending))
            || (self.mode == DesktopMode::OnDemand && self.stop_pending)
            || (self.mode == DesktopMode::Off && self.generation.is_some() && !self.stop_pending)
        {
            return Err(err("invalid desktop policy or stop intent"));
        }
        if let Some(DesktopGeneration::Starting(id) | DesktopGeneration::Running(id)) =
            &self.generation
            && (id.is_empty() || id.len() > 256 || !id.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(err("invalid desktop generation"));
        }
        Ok(())
    }

    fn decode(document: &str) -> Result<Self, CozoError> {
        let policy: Self = serde_json::from_str(document)?;
        policy.validate()?;
        Ok(policy)
    }
}

pub(super) fn initial_mode(plan: &Value) -> Result<DesktopMode, CozoError> {
    match plan.get("desktop_mode") {
        None => Ok(DesktopMode::Off),
        Some(value) => DesktopMode::deserialize(value).map_err(|_| err("invalid desktop mode")),
    }
}

pub(super) fn human_binding(
    record: &IdentitySledRecord,
    instance: &Value,
) -> Result<DesktopBinding, CozoError> {
    let claims =
        op_identity::sealed_id::SealedId::from_inline_ref(&record.sealed_id).map_err(native)?;
    let uuid = instance["config"]["volatile.uuid"]
        .as_str()
        .ok_or_else(|| err("desktop native UUID absent"))?;
    if record.principal_kind.as_deref() != Some("human")
        || !record.org_relation_json.is_empty()
        || !record.btrfs_device_json.is_empty()
        || record.session_genesis.is_empty()
        || claims.principal_kind != "wireguard-principal"
        || claims.wireguard_pubkey != record.wireguard_pubkey
        || claims.session_id != record.session_id
        || claims.session_genesis != record.session_genesis
        || claims.session_id != op_identity::session::derive_session_id(&record.wireguard_pubkey)
        || claims.principal_id != op_identity::session::derive_principal_id(&record.wireguard_pubkey)
        || instance["type"] != "container"
        || !uuid::Uuid::parse_str(uuid).is_ok_and(|id| !id.is_nil() && id.to_string() == uuid)
    {
        return Err(err("invalid human desktop binding"));
    }
    for config in [instance.get("config"), instance.get("expanded_config")]
        .into_iter()
        .flatten()
    {
        if config["volatile.uuid"] != uuid
            || config["user.opdbus.session_id"] != record.session_id
            || config["user.opdbus.wireguard_public_key"] != record.wireguard_pubkey
            || config.get("user.opdbus.parent_principal_id").is_some()
        {
            return Err(err("native desktop owner differs from identity"));
        }
    }
    Ok(DesktopBinding {
        session_id: claims.session_id,
        principal_id: claims.principal_id,
        session_genesis: claims.session_genesis,
        native_uuid: uuid.into(),
    })
}

fn current_binding(
    tx: &MultiTransaction,
    sid: &str,
    credential: Option<&str>,
) -> Result<Option<DesktopBinding>, CozoError> {
    let Some(record) = read_one(tx, sid)?.0.record else {
        return Ok(None);
    };
    // A settings decision belongs to this exact active SID1, not merely a
    // stable policy owner. Recovery and lifecycle cleanup have no user grant.
    if credential.is_some_and(|wire| !record.active || wire != record.sealed_id) {
        return Err(err("desktop settings credential changed"));
    }
    if record.instance_json.is_empty()
        || record.principal_kind.as_deref() != Some("human")
        || !record.org_relation_json.is_empty()
        || !record.btrfs_device_json.is_empty()
    {
        return Ok(None);
    }
    let instance = serde_json::from_str(&record.instance_json)?;
    human_binding(&record, &instance).map(Some)
}

fn column(row: &[DataValue], index: usize) -> Result<&str, CozoError> {
    row.get(index)
        .and_then(dv_as_str)
        .ok_or_else(|| err("corrupt desktop policy column"))
}

// A legacy binding may predate the policy relation. Check for it only when
// assigning a UUID, never on a viewer admission or lifecycle update.
fn require_exclusive_owner(tx: &MultiTransaction, binding: &DesktopBinding) -> Result<(), CozoError> {
    let rows = query(
        tx,
        "?[instance_json] := *identity_sessions{session_id,instance_json}, session_id != $sid, instance_json != ''",
        sid_params(&binding.session_id),
    )?;
    for row in &rows.rows {
        let instance: Value = serde_json::from_str(column(row, 0)?)?;
        if instance["config"]["volatile.uuid"] == binding.native_uuid {
            return Err(err("desktop native UUID already bound to another identity"));
        }
    }
    Ok(())
}

fn read(
    tx: &MultiTransaction,
    binding: &DesktopBinding,
) -> Result<Option<DesktopPolicy>, CozoError> {
    // Query the UUID prefix, including any conflicting owner. Never allow two
    // identities to adopt the same guest under independent settings.
    let rows = query(
        tx,
        "?[principal_id,session_id,document] := *identity_desktop_policies{native_uuid,principal_id,session_id,document}, native_uuid = $uuid",
        BTreeMap::from([(
            "uuid".into(),
            DataValue::Str(binding.native_uuid.as_str().into()),
        )]),
    )?;
    match rows.rows.as_slice() {
        [] => Ok(None),
        [row]
            if column(row, 0)? == binding.principal_id
                && column(row, 1)? == binding.session_id =>
        {
            DesktopPolicy::decode(column(row, 2)?).map(Some)
        }
        _ => Err(err("desktop native UUID already bound to another owner")),
    }
}

fn read_current(
    tx: &MultiTransaction,
    binding: &DesktopBinding,
    credential: Option<&str>,
) -> Result<Option<DesktopPolicy>, CozoError> {
    if current_binding(tx, &binding.session_id, credential)?.as_ref() != Some(binding) {
        return Err(err("desktop identity or native binding changed"));
    }
    read(tx, binding)
}

fn put(
    tx: &MultiTransaction,
    binding: &DesktopBinding,
    policy: &DesktopPolicy,
) -> Result<(), CozoError> {
    policy.validate()?;
    query(
        tx,
        "?[native_uuid,principal_id,session_id,document] <- [[$uuid,$principal,$sid,$doc]] :put identity_desktop_policies {native_uuid,principal_id => session_id,document}",
        BTreeMap::from([
            (
                "uuid".into(),
                DataValue::Str(binding.native_uuid.as_str().into()),
            ),
            (
                "principal".into(),
                DataValue::Str(binding.principal_id.as_str().into()),
            ),
            (
                "sid".into(),
                DataValue::Str(binding.session_id.as_str().into()),
            ),
            (
                "doc".into(),
                DataValue::Str(serde_json::to_string(policy)?.into()),
            ),
        ]),
    )?;
    Ok(())
}

/// Called only inside the first commit of an authorized human attachment.
/// Reattaching the same native workspace preserves every later setting/fence.
pub(super) fn initialize(
    tx: &MultiTransaction,
    binding: &DesktopBinding,
    mode: DesktopMode,
) -> Result<(), CozoError> {
    require_exclusive_owner(tx, binding)?;
    if read(tx, binding)?.is_none() {
        let policy = DesktopPolicy {
            mode,
            revision: 1,
            generation: None,
            stop_pending: false,
            host_init: None,
        };
        put(tx, binding, &policy)?;
    }
    Ok(())
}

fn next_revision(revision: u64) -> Result<u64, CozoError> {
    revision
        .checked_add(1)
        .ok_or_else(|| err("desktop policy revision overflow"))
}

impl CozoGraphShuttle {
    /// No row means unconfigured. It grants no admission and requests no shutdown.
    pub fn read_desktop_policy(
        &self,
        binding: &DesktopBinding,
    ) -> Result<Option<DesktopPolicy>, CozoError> {
        let _guard = self
            .identity_transaction
            .lock()
            .map_err(|_| err("identity transaction owner is poisoned"))?;
        let tx = self.db.multi_transaction(false);
        let policy = read_current(&tx, binding, None)?;
        commit_checked(&tx)?;
        Ok(policy)
    }

    fn update_desktop_policy(
        &self,
        binding: &DesktopBinding,
        credential: Option<&str>,
        expected_revision: u64,
        update: impl FnOnce(Option<DesktopPolicy>) -> Result<DesktopPolicy, CozoError>,
    ) -> Result<DesktopPolicy, CozoError> {
        let _guard = self
            .identity_transaction
            .lock()
            .map_err(|_| err("identity transaction owner is poisoned"))?;
        if let Some(directory) = &self.identity_directory {
            directory.require_default_layout()?;
        }
        let tx = self.db.multi_transaction(true);
        let current = read_current(&tx, binding, credential)?;
        if current.as_ref().map_or(0, |policy| policy.revision) != expected_revision {
            return Err(err("desktop policy revision conflict"));
        }
        let next = update(current)?;
        if expected_revision == 0 {
            require_exclusive_owner(&tx, binding)?;
        }
        put(&tx, binding, &next)?;
        commit_checked(&tx)?;
        self.sync_identity_store()?;
        Ok(next)
    }

    /// The authorized coordinator supplies its confirmed generation under its
    /// admission fence. Revision zero configures a previously unconfigured guest.
    /// A retry during shutdown must use the existing intent, not replace it.
    pub fn set_desktop_mode(
        &self,
        binding: &DesktopBinding,
        credential: &str,
        expected_revision: u64,
        mode: DesktopMode,
        generation: Option<DesktopGeneration>,
        stop_pending: bool,
    ) -> Result<DesktopPolicy, CozoError> {
        self.set_desktop_mode_for_init(binding, credential, expected_revision, mode, generation, stop_pending, None)
    }

    pub fn set_desktop_mode_for_init(
        &self, binding: &DesktopBinding, credential: &str, expected_revision: u64,
        mode: DesktopMode, generation: Option<DesktopGeneration>, stop_pending: bool, init: Option<DesktopInit>,
    ) -> Result<DesktopPolicy, CozoError> {
        self.update_desktop_policy(binding, Some(credential), expected_revision, |current| {
            if current.as_ref().is_some_and(|policy| policy.stop_pending)
                || current.as_ref().and_then(|policy| policy.generation.as_ref())
                    != generation.as_ref()
            {
                return Err(err("desktop generation changed or stop unresolved"));
            }
            let prior = current.and_then(|policy| policy.host_init);
            if prior.as_ref().zip(init.as_ref()).is_some_and(|(a, b)| a != b) {
                return Err(err("desktop container lifetime changed"));
            }
            let host_init = if stop_pending || generation.is_some() { prior.or(init) } else { None };
            Ok(DesktopPolicy {
                mode,
                revision: next_revision(expected_revision)?,
                generation,
                stop_pending,
                host_init,
            })
        })
    }

    /// Record a charge before dispatch, the verified session resulting from
    /// that exact job, or proven exit/release. Unknown pending stops require
    /// explicit absence evidence (None -> None); they can never acquire a target.
    pub fn reconcile_desktop_generation(
        &self,
        binding: &DesktopBinding,
        expected_revision: u64,
        expected: Option<&DesktopGeneration>,
        next: Option<DesktopGeneration>,
    ) -> Result<DesktopPolicy, CozoError> {
        self.reconcile_desktop_generation_for_init(binding, expected_revision, expected, next, None)
    }

    pub fn reconcile_desktop_generation_for_init(
        &self, binding: &DesktopBinding, expected_revision: u64, expected: Option<&DesktopGeneration>,
        next: Option<DesktopGeneration>, init: Option<DesktopInit>,
    ) -> Result<DesktopPolicy, CozoError> {
        self.update_desktop_policy(binding, None, expected_revision, |current| {
            let mut policy = current.ok_or_else(|| err("desktop policy absent"))?;
            if policy.generation.as_ref() != expected
                || policy.host_init.as_ref().zip(init.as_ref()).is_some_and(|(a, b)| a != b) {
                return Err(err("desktop generation conflict"));
            }
            match (expected, &next) {
                (None, Some(_)) if policy.mode == DesktopMode::OnDemand => {}
                (Some(DesktopGeneration::Starting(_)), Some(DesktopGeneration::Running(_))) => {}
                (Some(_), None) => {}
                (None, None) if policy.stop_pending => {}
                _ => return Err(err("invalid desktop generation transition")),
            }
            // Advance the revision on release even in on-demand mode. A late
            // host observation cannot release a later reuse of a guest job ID.
            if policy.stop_pending || next.is_none() {
                policy.revision = next_revision(policy.revision)?;
                policy.stop_pending &= next.is_some();
            }
            policy.generation = next;
            policy.host_init = if policy.generation.is_some() { policy.host_init.or(init) } else { None };
            Ok(policy)
        })
    }

    /// Attach the kernel witness from the same authorized mount to the exact
    /// outstanding policy. Older rows gain one conservatively on the next mount.
    pub fn bind_desktop_init(&self, owner: &DesktopBinding, expected: &DesktopPolicy, init: DesktopInit)
        -> Result<DesktopPolicy, CozoError> {
        self.update_desktop_policy(owner, None, expected.revision, |current| {
            let mut policy = current.ok_or_else(|| err("desktop policy absent"))?;
            if policy != *expected || (policy.generation.is_none() && !policy.stop_pending)
                || policy.host_init.as_ref().is_some_and(|prior| prior != &init) {
                return Err(err("desktop generation or init changed"));
            }
            policy.host_init = Some(init);
            Ok(policy)
        })
    }

    /// Rebuild charges from one coherent snapshot before admitting new opens.
    /// Retired policies do not follow a replacement. An orphaned outstanding
    /// charge is a reconciliation failure, never proof that capacity is free.
    pub fn read_desktop_recovery(&self) -> Result<Vec<(DesktopBinding, DesktopPolicy)>, CozoError> {
        let _guard = self
            .identity_transaction
            .lock()
            .map_err(|_| err("identity transaction owner is poisoned"))?;
        let tx = self.db.multi_transaction(false);
        let rows = query(
            &tx,
            "?[native_uuid,principal_id,session_id,document] := *identity_desktop_policies{native_uuid,principal_id,session_id,document}",
            Params::new(),
        )?;
        let mut policies = Vec::with_capacity(rows.rows.len());
        for row in &rows.rows {
            let policy = DesktopPolicy::decode(column(row, 3)?)?;
            if let Some(binding) = current_binding(&tx, column(row, 2)?, None)?
                && binding.native_uuid == column(row, 0)?
                && binding.principal_id == column(row, 1)?
            {
                policies.push((binding, policy));
            } else if policy.generation.is_some() || policy.stop_pending {
                return Err(err("unresolved desktop ownership during recovery"));
            }
        }
        commit_checked(&tx)?;
        self.sync_identity_store()?;
        Ok(policies)
    }
}

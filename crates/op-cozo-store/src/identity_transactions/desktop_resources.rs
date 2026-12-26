//! Owner-scoped Linux desktop resources in the identity store, separate from
//! the identity sled record. An approved installation, its optional app
//! connector and its protected executor are resources of the existing human
//! identity, never principals, logins or grants. A label, socket, service
//! name or self-reported machine name cannot create or select one.
use super::*;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// The only unit a V1 managed installation's executor may bind.
pub const DESKTOP_PILOT_UNIT: &str = "gnoppix-local-pilot.service";
const MAX_HOST_SERVICES: usize = 64;
const MAX_VERIFIER_BYTES: usize = 256;

/// The verified owner: one active, anchored, non-subsidiary human session.
/// Only `principal_id` keys the record; session and genesis must still match.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DesktopResourceOwner {
    pub session_id: String,
    pub principal_id: String,
    pub session_genesis: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DesktopRole {
    Connector,
    Executor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BindingState {
    Enabled,
    Revoked,
}

/// One trusted host service. `resource_id` is the opaque provisioned
/// reference; the grant document names `host_id` and `service` exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HostServiceResource {
    pub resource_id: String,
    pub host_id: String,
    pub service: String,
    pub binding_revision: u64,
    pub state: BindingState,
}

/// One role of the active installation. Only the executor names a unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RoleBinding {
    pub role: DesktopRole,
    /// Reference to the preprovisioned public verification key. Never a
    /// private key, credential or value advertised by a connecting client.
    pub verifier: String,
    pub binding_revision: u64,
    pub state: BindingState,
    #[serde(deserialize_with = "Option::deserialize")]
    pub unit: Option<String>,
    /// Connector only. A rebound role starts again from zero: nothing
    /// carries across a changed binding.
    #[serde(default)]
    pub revocation: RevocationFloors,
}

/// The connector binding's deny-only revocation pair (design §8). Both
/// counters count disable events, never enables. The bridge alone advances
/// `remote_floor`; `local_floor` is the connector's, merged by maximum.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RevocationFloors {
    pub local_floor: u64,
    pub remote_floor: u64,
    /// The connector has not yet acknowledged this exact pair.
    pub pending_ack: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InstallationResource {
    pub installation_id: String,
    pub policy_revision: u64,
    pub binding_revision: u64,
    pub state: BindingState,
    pub roles: Vec<RoleBinding>,
}

/// The whole owner record. `revision` fences every change; binding revisions
/// come from one monotonic allocator so a replaced or revoked binding's
/// revision is never issued again for this owner.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DesktopResources {
    pub revision: u64,
    pub last_binding_revision: u64,
    pub host_services: Vec<HostServiceResource>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub installation: Option<InstallationResource>,
}

/// One separately authorized governance change. Every variant names its
/// target explicitly; nothing is inferred from a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopResourceChange {
    BindHostService { resource_id: String, host_id: String, service: String },
    RevokeHostService { resource_id: String },
    /// Approve or replace the one active installation. Replacing it revokes
    /// the previous installation and every role it held.
    BindInstallation { installation_id: String, policy_revision: u64 },
    RevokeInstallation { installation_id: String },
    BindRole { installation_id: String, role: DesktopRole, verifier: String },
    RevokeRole { installation_id: String, role: DesktopRole },
    /// Disable native app access from the backend. The connector binding's
    /// remote floor advances and stays pending until the connector
    /// acknowledges it; nothing here can enable access.
    DisableConnector { installation_id: String },
}

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}

fn valid_service(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with(['-', '.'])
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@'))
}

fn valid_verifier(verifier: &str) -> bool {
    !verifier.is_empty()
        && verifier.len() <= MAX_VERIFIER_BYTES
        && verifier.bytes().all(|byte| byte.is_ascii_graphic())
}

impl DesktopResources {
    fn validate(&self) -> Result<(), CozoError> {
        let revisions_ok = |revision: u64| revision > 0 && revision <= self.last_binding_revision;
        if self.host_services.len() > MAX_HOST_SERVICES {
            return Err(err("too many desktop host resources"));
        }
        let mut ids = HashSet::new();
        let mut targets = HashSet::new();
        for host in &self.host_services {
            if !canonical_uuid(&host.resource_id)
                || !canonical_uuid(&host.host_id)
                || !valid_service(&host.service)
                || !revisions_ok(host.binding_revision)
                || !ids.insert(host.resource_id.as_str())
                || (host.state == BindingState::Enabled
                    && !targets.insert((host.host_id.as_str(), host.service.as_str())))
            {
                return Err(err("invalid desktop host resource"));
            }
        }
        if let Some(installation) = &self.installation {
            if !canonical_uuid(&installation.installation_id)
                || installation.policy_revision == 0
                || !revisions_ok(installation.binding_revision)
                || installation.roles.len() > 2
            {
                return Err(err("invalid desktop installation"));
            }
            let mut roles = HashSet::new();
            for role in &installation.roles {
                let unit_ok = match role.role {
                    DesktopRole::Executor => role.unit.as_deref() == Some(DESKTOP_PILOT_UNIT),
                    DesktopRole::Connector => role.unit.is_none(),
                };
                if !roles.insert(role.role)
                    || !unit_ok
                    || !valid_verifier(&role.verifier)
                    || !revisions_ok(role.binding_revision)
                    || role.binding_revision <= installation.binding_revision
                    || (installation.state == BindingState::Revoked
                        && role.state == BindingState::Enabled)
                    || (role.role == DesktopRole::Executor && role.revocation != RevocationFloors::default())
                {
                    return Err(err("invalid desktop installation role"));
                }
            }
        }
        Ok(())
    }

    fn decode(document: &str) -> Result<Self, CozoError> {
        let resources: Self = serde_json::from_str(document)?;
        if resources.revision == 0 {
            return Err(err("invalid desktop resource revision"));
        }
        resources.validate()?;
        Ok(resources)
    }

    fn allocate(&mut self) -> Result<u64, CozoError> {
        self.last_binding_revision = self
            .last_binding_revision
            .checked_add(1)
            .ok_or_else(|| err("desktop binding revision exhausted"))?;
        Ok(self.last_binding_revision)
    }

    fn installation_mut(&mut self, id: &str) -> Result<&mut InstallationResource, CozoError> {
        self.installation
            .as_mut()
            .filter(|current| current.installation_id == id && current.state == BindingState::Enabled)
            .ok_or_else(|| err("desktop installation is not the active approved installation"))
    }

    fn apply(mut self, change: &DesktopResourceChange) -> Result<Self, CozoError> {
        use DesktopResourceChange as Change;
        match change {
            Change::BindHostService { resource_id, host_id, service } => {
                if !canonical_uuid(resource_id) || !canonical_uuid(host_id) || !valid_service(service) {
                    return Err(err("invalid desktop host resource"));
                }
                let revision = self.allocate()?;
                // A rebind of the same reference issues a new revision, so
                // grants and decisions for the previous binding stop matching.
                self.host_services.retain(|host| host.resource_id != *resource_id);
                if self.host_services.iter().any(|host| {
                    host.state == BindingState::Enabled
                        && host.host_id == *host_id
                        && host.service == *service
                }) {
                    return Err(err("desktop host service is already bound to another reference"));
                }
                self.host_services.push(HostServiceResource {
                    resource_id: resource_id.clone(),
                    host_id: host_id.clone(),
                    service: service.clone(),
                    binding_revision: revision,
                    state: BindingState::Enabled,
                });
            }
            Change::RevokeHostService { resource_id } => {
                let host = self
                    .host_services
                    .iter_mut()
                    .find(|host| host.resource_id == *resource_id && host.state == BindingState::Enabled)
                    .ok_or_else(|| err("desktop host resource is not bound"))?;
                host.state = BindingState::Revoked;
            }
            Change::BindInstallation { installation_id, policy_revision } => {
                if !canonical_uuid(installation_id) || *policy_revision == 0 {
                    return Err(err("invalid desktop installation"));
                }
                if let Some(previous) = &self.installation
                    && previous.installation_id == *installation_id
                    && *policy_revision <= previous.policy_revision
                {
                    return Err(err("desktop installation policy revision must increase"));
                }
                let revision = self.allocate()?;
                // Replacement invalidates both roles: the new installation
                // starts with none and every role must be bound again.
                self.installation = Some(InstallationResource {
                    installation_id: installation_id.clone(),
                    policy_revision: *policy_revision,
                    binding_revision: revision,
                    state: BindingState::Enabled,
                    roles: Vec::new(),
                });
            }
            Change::RevokeInstallation { installation_id } => {
                let installation = self.installation_mut(installation_id)?;
                installation.state = BindingState::Revoked;
                for role in &mut installation.roles {
                    role.state = BindingState::Revoked;
                }
            }
            Change::BindRole { installation_id, role, verifier } => {
                if !valid_verifier(verifier) {
                    return Err(err("invalid desktop role verifier"));
                }
                let revision = self.allocate()?;
                let installation = self.installation_mut(installation_id)?;
                installation.roles.retain(|current| current.role != *role);
                installation.roles.push(RoleBinding {
                    role: *role,
                    verifier: verifier.clone(),
                    binding_revision: revision,
                    state: BindingState::Enabled,
                    unit: (*role == DesktopRole::Executor).then(|| DESKTOP_PILOT_UNIT.to_owned()),
                    revocation: RevocationFloors::default(),
                });
            }
            Change::RevokeRole { installation_id, role } => {
                let installation = self.installation_mut(installation_id)?;
                let binding = installation
                    .roles
                    .iter_mut()
                    .find(|current| current.role == *role && current.state == BindingState::Enabled)
                    .ok_or_else(|| err("desktop role is not bound"))?;
                binding.state = BindingState::Revoked;
            }
            Change::DisableConnector { installation_id } => {
                let installation = self.installation_mut(installation_id)?;
                let binding = installation
                    .roles
                    .iter_mut()
                    .find(|current| current.role == DesktopRole::Connector && current.state == BindingState::Enabled)
                    .ok_or_else(|| err("desktop connector is not bound"))?;
                binding.revocation.remote_floor = binding
                    .revocation
                    .remote_floor
                    .checked_add(1)
                    .ok_or_else(|| err("desktop revocation floor exhausted"))?;
                binding.revocation.pending_ack = true;
            }
        }
        self.revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| err("desktop resource revision exhausted"))?;
        self.validate()?;
        Ok(self)
    }

    /// Merge a verified connector's proven pair by componentwise maximum,
    /// or, with `acknowledged`, clear pending on that exact pair only. The
    /// connector can never raise the bridge's own floor.
    fn reconcile(
        mut self,
        installation_id: &str,
        binding_revision: u64,
        local_floor: u64,
        remote_floor: u64,
        acknowledged: bool,
    ) -> Result<(Self, RevocationFloors, bool), CozoError> {
        let installation = self.installation_mut(installation_id)?;
        let binding = installation
            .roles
            .iter_mut()
            .find(|current| {
                current.role == DesktopRole::Connector
                    && current.state == BindingState::Enabled
                    && current.binding_revision == binding_revision
            })
            .ok_or_else(|| err("desktop connector binding changed"))?;
        let stored = binding.revocation;
        if remote_floor > stored.remote_floor {
            return Err(err("connector claims a revocation floor the bridge never issued"));
        }
        let next = if acknowledged {
            if (local_floor, remote_floor) != (stored.local_floor, stored.remote_floor) {
                return Err(err("stale desktop revocation acknowledgement"));
            }
            RevocationFloors { pending_ack: false, ..stored }
        } else {
            let local = stored.local_floor.max(local_floor);
            RevocationFloors {
                local_floor: local,
                remote_floor: stored.remote_floor,
                pending_ack: (local_floor, remote_floor) != (local, stored.remote_floor),
            }
        };
        let changed = next != stored;
        binding.revocation = next;
        if changed {
            self.revision = self
                .revision
                .checked_add(1)
                .ok_or_else(|| err("desktop resource revision exhausted"))?;
            self.validate()?;
        }
        Ok((self, next, changed))
    }

    /// The enabled host service for an exact host and service, if bound.
    pub fn host_service(&self, host_id: &str, service: &str) -> Option<&HostServiceResource> {
        self.host_services.iter().find(|host| {
            host.state == BindingState::Enabled && host.host_id == host_id && host.service == service
        })
    }

    /// The enabled role of the active installation. Neither role implies
    /// the other: removing the connector leaves the executor's binding intact.
    pub fn role(&self, role: DesktopRole) -> Option<(&InstallationResource, &RoleBinding)> {
        let installation = self
            .installation
            .as_ref()
            .filter(|installation| installation.state == BindingState::Enabled)?;
        installation
            .roles
            .iter()
            .find(|binding| binding.role == role && binding.state == BindingState::Enabled)
            .map(|binding| (installation, binding))
    }
}

/// The owner's current committed human sled. Subsidiary, service, inactive
/// and re-anchored sessions own no desktop resources.
fn verify_owner(
    tx: &MultiTransaction,
    owner: &DesktopResourceOwner,
    credential: Option<&str>,
) -> Result<(), CozoError> {
    let record = read_one(tx, &owner.session_id)?
        .0
        .record
        .ok_or_else(|| err("desktop resource owner has no identity"))?;
    if !record.active
        || record.principal_kind.as_deref() != Some("human")
        || !record.org_relation_json.is_empty()
        || record.session_genesis.is_empty()
        || record.session_genesis != owner.session_genesis
        || op_identity::session::derive_session_id(&record.wireguard_pubkey) != owner.session_id
        || op_identity::session::derive_principal_id(&record.wireguard_pubkey) != owner.principal_id
        || credential.is_some_and(|wire| wire != record.sealed_id)
    {
        return Err(err("desktop resource owner differs from the committed identity"));
    }
    Ok(())
}

fn read(tx: &MultiTransaction, owner: &DesktopResourceOwner) -> Result<DesktopResources, CozoError> {
    let rows = query(
        tx,
        "?[session_id,document] := *identity_desktop_resources{principal_id,session_id,document}, principal_id = $principal",
        BTreeMap::from([(
            "principal".into(),
            DataValue::Str(owner.principal_id.as_str().into()),
        )]),
    )?;
    fn column(row: &[DataValue], index: usize) -> Result<&str, CozoError> {
        row.get(index)
            .and_then(dv_as_str)
            .ok_or_else(|| err("corrupt desktop resource column"))
    }
    match rows.rows.as_slice() {
        [] => Ok(DesktopResources::default()),
        [row] if column(row, 0)? == owner.session_id => DesktopResources::decode(column(row, 1)?),
        _ => Err(err("desktop resources belong to another session")),
    }
}

fn put(
    tx: &MultiTransaction,
    owner: &DesktopResourceOwner,
    resources: &DesktopResources,
) -> Result<(), CozoError> {
    query(
        tx,
        "?[principal_id,session_id,document] <- [[$principal,$sid,$doc]] :put identity_desktop_resources {principal_id => session_id,document}",
        BTreeMap::from([
            ("principal".into(), DataValue::Str(owner.principal_id.as_str().into())),
            ("sid".into(), DataValue::Str(owner.session_id.as_str().into())),
            ("doc".into(), DataValue::Str(serde_json::to_string(resources)?.into())),
        ]),
    )?;
    Ok(())
}

impl CozoGraphShuttle {
    /// An absent record is revision 0 with no resources. It confers nothing.
    pub fn read_desktop_resources(
        &self,
        owner: &DesktopResourceOwner,
    ) -> Result<DesktopResources, CozoError> {
        let _guard = self
            .identity_transaction
            .lock()
            .map_err(|_| err("identity transaction owner is poisoned"))?;
        let tx = self.db.multi_transaction(false);
        verify_owner(&tx, owner, None)?;
        let resources = read(&tx, owner)?;
        commit_checked(&tx)?;
        Ok(resources)
    }

    /// Compare-and-swap one authorized governance change for this owner's
    /// exact current SID1. A stale revision commits nothing; a committed
    /// change fences every decision bound to the replaced revisions.
    pub fn change_desktop_resources(
        &self,
        owner: &DesktopResourceOwner,
        credential: &str,
        expected_revision: u64,
        change: &DesktopResourceChange,
    ) -> Result<DesktopResources, CozoError> {
        let _guard = self
            .identity_transaction
            .lock()
            .map_err(|_| err("identity transaction owner is poisoned"))?;
        if let Some(directory) = &self.identity_directory {
            directory.require_default_layout()?;
        }
        let tx = self.db.multi_transaction(true);
        verify_owner(&tx, owner, Some(credential))?;
        let current = read(&tx, owner)?;
        if current.revision != expected_revision {
            return Err(err("desktop resource revision conflict"));
        }
        let next = current.apply(change)?;
        put(&tx, owner, &next)?;
        commit_checked(&tx)
            .and_then(|_| self.sync_identity_store())
            .map_err(|error| CozoError::DesktopCommitUncertain(Box::new(error)))?;
        Ok(next)
    }

    /// The bridge's half of revocation reconciliation for the connector
    /// binding it just verified (design §8). Not an owner change: only the
    /// mounted provider attachment reaches it, and it can only deny.
    pub fn reconcile_desktop_connector(
        &self,
        owner: &DesktopResourceOwner,
        installation_id: &str,
        binding_revision: u64,
        local_floor: u64,
        remote_floor: u64,
        acknowledged: bool,
    ) -> Result<RevocationFloors, CozoError> {
        let _guard = self
            .identity_transaction
            .lock()
            .map_err(|_| err("identity transaction owner is poisoned"))?;
        if let Some(directory) = &self.identity_directory {
            directory.require_default_layout()?;
        }
        let tx = self.db.multi_transaction(true);
        verify_owner(&tx, owner, None)?;
        let current = read(&tx, owner)?;
        let (next, floors, changed) =
            current.reconcile(installation_id, binding_revision, local_floor, remote_floor, acknowledged)?;
        if changed {
            put(&tx, owner, &next)?;
        }
        commit_checked(&tx)?;
        if changed {
            self.sync_identity_store()?;
        }
        Ok(floors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_floors_merge_by_maximum_and_clear_only_on_the_exact_pair() {
        let id = "6f1c2c8e-6b1d-4c35-9a4e-0d6b6b2a9f10";
        let resources = DesktopResources {
            revision: 1,
            last_binding_revision: 2,
            host_services: vec![],
            installation: Some(InstallationResource {
                installation_id: id.into(),
                policy_revision: 1,
                binding_revision: 1,
                state: BindingState::Enabled,
                roles: vec![RoleBinding {
                    role: DesktopRole::Connector,
                    verifier: "ed25519:k".into(),
                    binding_revision: 2,
                    state: BindingState::Enabled,
                    unit: None,
                    revocation: RevocationFloors::default(),
                }],
            }),
        };
        let floors = |resources: &DesktopResources| resources.role(DesktopRole::Connector).unwrap().1.revocation;
        let disable = DesktopResourceChange::DisableConnector { installation_id: id.into() };
        let disabled = resources.clone().apply(&disable).unwrap();
        assert_eq!(floors(&disabled), RevocationFloors { local_floor: 0, remote_floor: 1, pending_ack: true });
        // Two offline disables, and the backend disable not yet seen.
        let (merged, _, changed) = disabled.clone().reconcile(id, 2, 2, 0, false).unwrap();
        assert!(changed);
        assert_eq!(floors(&merged), RevocationFloors { local_floor: 2, remote_floor: 1, pending_ack: true });
        assert!(merged.clone().reconcile(id, 2, 2, 0, true).is_err(), "a stale pair is no acknowledgement");
        let (acked, _, _) = merged.clone().reconcile(id, 2, 2, 1, true).unwrap();
        assert!(!floors(&acked).pending_ack);
        let (again, _, changed) = acked.clone().reconcile(id, 2, 2, 1, true).unwrap();
        assert!(!changed && again == acked, "a duplicate acknowledgement is harmless");
        // A concurrent backend disable defeats the older acknowledgement.
        let raced = acked.clone().apply(&disable).unwrap();
        assert!(raced.clone().reconcile(id, 2, 2, 1, true).is_err());
        assert!(acked.clone().reconcile(id, 2, 2, 2, false).is_err(), "no floor beyond the bridge's");
        assert!(acked.clone().reconcile(id, 3, 2, 1, false).is_err(), "never across a changed binding");
        let mut exhausted = acked;
        exhausted.installation.as_mut().unwrap().roles[0].revocation.remote_floor = u64::MAX;
        assert!(exhausted.apply(&disable).is_err());
    }

    const HOST: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const INSTALLATION: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const REPLACEMENT: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    const RESOURCE: &str = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

    fn applied(changes: &[DesktopResourceChange]) -> Result<DesktopResources, CozoError> {
        changes
            .iter()
            .try_fold(DesktopResources::default(), |resources, change| resources.apply(change))
    }

    fn installation(id: &str, policy_revision: u64) -> DesktopResourceChange {
        DesktopResourceChange::BindInstallation {
            installation_id: id.into(),
            policy_revision,
        }
    }

    fn role(id: &str, role: DesktopRole) -> DesktopResourceChange {
        DesktopResourceChange::BindRole {
            installation_id: id.into(),
            role,
            verifier: format!("ed25519:{role:?}-key"),
        }
    }

    #[test]
    fn roles_bind_independently_and_only_the_executor_names_the_unit() {
        let resources = applied(&[
            installation(INSTALLATION, 1),
            role(INSTALLATION, DesktopRole::Connector),
            role(INSTALLATION, DesktopRole::Executor),
        ])
        .unwrap();
        assert_eq!(resources.revision, 3);
        let (_, connector) = resources.role(DesktopRole::Connector).unwrap();
        let executor = resources.role(DesktopRole::Executor).unwrap().1.clone();
        assert_eq!(connector.unit, None);
        assert_eq!(executor.unit.as_deref(), Some(DESKTOP_PILOT_UNIT));
        assert_ne!(connector.binding_revision, executor.binding_revision);
        // Removing the connector leaves the executor's binding untouched.
        let resources = resources
            .apply(&DesktopResourceChange::RevokeRole {
                installation_id: INSTALLATION.into(),
                role: DesktopRole::Connector,
            })
            .unwrap();
        assert!(resources.role(DesktopRole::Connector).is_none());
        assert_eq!(resources.role(DesktopRole::Executor).unwrap().1, &executor);
    }

    #[test]
    fn replacing_the_installation_revokes_both_roles_and_never_reuses_a_revision() {
        let before = applied(&[
            installation(INSTALLATION, 1),
            role(INSTALLATION, DesktopRole::Connector),
            role(INSTALLATION, DesktopRole::Executor),
        ])
        .unwrap();
        let old = before.role(DesktopRole::Executor).unwrap().1.binding_revision;
        let replaced = before.clone().apply(&installation(REPLACEMENT, 1)).unwrap();
        assert!(replaced.role(DesktopRole::Executor).is_none());
        assert!(replaced.role(DesktopRole::Connector).is_none());
        // Roles of the old installation cannot be rebound once it is replaced.
        assert!(replaced.clone().apply(&role(INSTALLATION, DesktopRole::Executor)).is_err());
        let rebound = replaced.apply(&role(REPLACEMENT, DesktopRole::Executor)).unwrap();
        assert!(rebound.role(DesktopRole::Executor).unwrap().1.binding_revision > old);
        // The same installation needs an increasing policy revision.
        assert!(before.clone().apply(&installation(INSTALLATION, 1)).is_err());
        let renewed = before.apply(&installation(INSTALLATION, 2)).unwrap();
        assert!(renewed.role(DesktopRole::Executor).is_none());
    }

    #[test]
    fn revocation_disables_without_deleting_and_a_revoked_target_stays_revoked() {
        let resources = applied(&[
            installation(INSTALLATION, 1),
            role(INSTALLATION, DesktopRole::Executor),
            DesktopResourceChange::RevokeInstallation { installation_id: INSTALLATION.into() },
        ])
        .unwrap();
        let installation = resources.installation.as_ref().unwrap();
        assert_eq!(installation.state, BindingState::Revoked);
        assert!(installation.roles.iter().all(|role| role.state == BindingState::Revoked));
        assert!(resources.role(DesktopRole::Executor).is_none());
        assert!(resources.clone().apply(&role(INSTALLATION, DesktopRole::Executor)).is_err());
        assert!(
            resources
                .apply(&DesktopResourceChange::RevokeInstallation {
                    installation_id: INSTALLATION.into()
                })
                .is_err()
        );
    }

    #[test]
    fn host_services_are_exact_unique_and_rebinding_changes_the_revision() {
        let bind = |service: &str| DesktopResourceChange::BindHostService {
            resource_id: RESOURCE.into(),
            host_id: HOST.into(),
            service: service.into(),
        };
        let resources = applied(&[bind("op-desktop-pilot")]).unwrap();
        let first = resources.host_service(HOST, "op-desktop-pilot").unwrap().binding_revision;
        assert!(resources.host_service(HOST, "op-web").is_none());
        let rebound = resources.clone().apply(&bind("op-desktop-pilot")).unwrap();
        assert!(rebound.host_service(HOST, "op-desktop-pilot").unwrap().binding_revision > first);
        // Another reference cannot claim the same host service.
        let duplicate = DesktopResourceChange::BindHostService {
            resource_id: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee".into(),
            host_id: HOST.into(),
            service: "op-desktop-pilot".into(),
        };
        assert!(resources.clone().apply(&duplicate).is_err());
        let revoked = resources
            .apply(&DesktopResourceChange::RevokeHostService { resource_id: RESOURCE.into() })
            .unwrap();
        assert!(revoked.host_service(HOST, "op-desktop-pilot").is_none());
        for service in ["*", "", "-x", "a b", "a/b"] {
            assert!(applied(&[bind(service)]).is_err(), "{service}");
        }
    }

    #[test]
    fn labels_and_malformed_references_cannot_establish_a_resource() {
        for id in ["gnoppix-dev", "", "00000000-0000-0000-0000-000000000000", "BBBBBBBB-BBBB-4BBB-8BBB-BBBBBBBBBBBB"] {
            assert!(applied(&[installation(id, 1)]).is_err(), "{id}");
        }
        assert!(applied(&[installation(INSTALLATION, 0)]).is_err());
        // No role without an approved installation: no self-enrollment.
        assert!(applied(&[role(INSTALLATION, DesktopRole::Connector)]).is_err());
        let resources = applied(&[installation(INSTALLATION, 1)]).unwrap();
        for verifier in ["", "has space", &"k".repeat(MAX_VERIFIER_BYTES + 1)] {
            let change = DesktopResourceChange::BindRole {
                installation_id: INSTALLATION.into(),
                role: DesktopRole::Executor,
                verifier: verifier.into(),
            };
            assert!(resources.clone().apply(&change).is_err());
        }
        // A stored executor with another unit, or a connector with one, is invalid.
        let mut stored = applied(&[installation(INSTALLATION, 1), role(INSTALLATION, DesktopRole::Executor)]).unwrap();
        stored.installation.as_mut().unwrap().roles[0].unit = Some("sshd.service".into());
        assert!(DesktopResources::decode(&serde_json::to_string(&stored).unwrap()).is_err());
        let change: Result<DesktopResourceChange, _> = serde_json::from_value(serde_json::json!({
            "change": "bind_role", "installation_id": INSTALLATION, "role": "executor",
            "verifier": "ed25519:k", "unit": "sshd.service"
        }));
        assert!(change.is_err());
    }
}

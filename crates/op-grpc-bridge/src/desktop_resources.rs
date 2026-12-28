//! Owner-scoped Linux desktop resources: the verified human owner's trusted
//! host services and its one approved installation with independent connector
//! and executor roles. These are resources of the existing identity, never a
//! principal, login or grant. A label, socket or service name cannot create or
//! select one; only the owner's committed Cozo record resolves a resource, and
//! only at its current binding revision.
use crate::{
    grant_document::{EffectiveGrants, GrantedResource},
    runtime::VerifiedCaller,
};
use anyhow::{Context as _, ensure};
use op_cozo_store::{
    CozoGraphShuttle, DesktopResourceChange, DesktopResourceOwner, DesktopResources, DesktopRole,
};
use serde::Deserialize;
use serde_json::Value as JsonValue;
use std::sync::Arc;

pub(crate) const GET_METHOD: &str = "get_own_desktop_resources";
pub(crate) const CHANGE_METHOD: &str = "change_own_desktop_resources";
/// The sealed owner read of native app access. It reports and never enables.
pub(crate) const ACCESS_METHOD: &str = "get_own_desktop_access";
pub(crate) const NATIVE_READ_CAPABILITY: &str = op_plugins::state_plugins::media_player::READ;
pub(crate) const NATIVE_CONTROL_CAPABILITY: &str = op_plugins::state_plugins::media_player::CONTROL;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeInput {
    expected_revision: u64,
    change: DesktopResourceChange,
}

/// The owner is the verified caller's own session, principal and genesis.
/// Nothing in a request selects another owner.
pub(crate) fn owner(caller: &VerifiedCaller) -> DesktopResourceOwner {
    DesktopResourceOwner {
        session_id: caller.session_id.clone(),
        principal_id: caller.principal_id.clone(),
        session_genesis: caller.session_genesis.clone(),
    }
}

/// The current binding revision of an exact granted resource in the owner's
/// committed record. A revoked, replaced or unbound resource has none.
pub(crate) fn binding_revision(
    resources: &DesktopResources,
    resource: &GrantedResource,
) -> Option<u64> {
    match resource {
        GrantedResource::HostService { host_id, service } => resources
            .host_service(host_id, service.as_str())
            .map(|host| host.binding_revision),
        GrantedResource::InstallationGuard { installation_id } => resources
            .installation
            .as_ref()
            .filter(|installation| {
                installation.installation_id == *installation_id
                    && installation.state == op_cozo_store::BindingState::Enabled
            })
            .map(|installation| installation.binding_revision),
        GrantedResource::InstallationUnit {
            installation_id,
            unit,
        } => resources
            .role(DesktopRole::Executor)
            .filter(|(installation, executor)| {
                installation.installation_id == *installation_id
                    && executor.unit.as_deref() == Some(unit.as_str())
            })
            .map(|(_, executor)| executor.binding_revision),
    }
}

/// Admit one exact resource: the effective capability, a current principal
/// row for this resource, and the owner's committed binding at that row's
/// revision. Any replacement or revocation stops every older row matching.
pub(crate) fn admit(
    grants: &EffectiveGrants,
    resources: &DesktopResources,
    capability: &str,
    resource: &GrantedResource,
    now: i64,
) -> Option<u64> {
    let revision = binding_revision(resources, resource)?;
    grants
        .admits_resource(capability, resource, revision, now)
        .then_some(revision)
}

/// Read the verified owner's committed resources.
pub(crate) async fn read_own(
    store: Arc<CozoGraphShuttle>,
    caller: &VerifiedCaller,
) -> anyhow::Result<DesktopResources> {
    let owner = owner(caller);
    tokio::task::spawn_blocking(move || store.read_desktop_resources(&owner))
        .await
        .context("desktop resource read task failed")?
        .map_err(anyhow::Error::from)
}

/// The sealed owner operations. The caller has already been authorized for
/// the exact method and verified against its own committed sled.
pub(crate) async fn owner_operation(
    store: Arc<CozoGraphShuttle>,
    caller: &VerifiedCaller,
    method: &str,
    args: &JsonValue,
) -> anyhow::Result<JsonValue> {
    let resources = match method {
        GET_METHOD => {
            ensure!(
                args.as_object().is_some_and(|args| args.is_empty()),
                "get_own_desktop_resources accepts no arguments"
            );
            read_own(store, caller).await?
        }
        CHANGE_METHOD => {
            let input: ChangeInput = serde_json::from_value(args.clone())
                .context("invalid desktop resource change")?;
            let credential = caller
                .sealed_identity
                .clone()
                .context("desktop resource change requires the caller's SID1")?;
            // Fence first: a backend disable stops the live slot before it
            // commits, and stays fenced if the commit fails.
            let _publication = crate::desktop_provider::BINDING_PUBLICATION.lock().await;
            let fenced = match input.change {
                op_cozo_store::DesktopResourceChange::DisableConnector { .. } => {
                    crate::desktop_provider::fence_connector(caller)
                }
                _ => None,
            };
            let owner = owner(caller);
            let resources = tokio::task::spawn_blocking(move || {
                store.change_desktop_resources(
                    &owner,
                    &credential,
                    input.expected_revision,
                    &input.change,
                )
            })
            .await
            .map_err(|error| {
                crate::desktop_provider::retire_obsolete(caller, None);
                crate::runtime::RuntimeError::unknown(error.into())
            })?
            .map_err(|error| match error {
                op_cozo_store::CozoError::DesktopCommitUncertain(_) => {
                    crate::desktop_provider::retire_obsolete(caller, None);
                    anyhow::Error::from(crate::runtime::RuntimeError::unknown(error.into()))
                }
                other => other.into(),
            })?;
            crate::desktop_provider::retire_obsolete(caller, Some(&resources));
            // Committed: the fenced connector learns the new pair and acknowledges it.
            if let Some(carrier) = fenced
                && let Some((_, binding)) = resources.role(DesktopRole::Connector)
            {
                crate::desktop_provider::revoke_connector(
                    &carrier,
                    (binding.revocation.local_floor, binding.revocation.remote_floor),
                );
            }
            resources
        }
        _ => anyhow::bail!("unknown desktop resource operation"),
    };
    Ok(serde_json::json!({ "resources": resources }))
}

/// Native app access for the verified owner: the connector's live local
/// consent intersected with current grants, or why there is none.
pub(crate) async fn access(
    store: Arc<CozoGraphShuttle>,
    caller: &VerifiedCaller,
    grants: &std::collections::HashSet<String>,
) -> anyhow::Result<JsonValue> {
    let resources = read_own(store, caller).await?;
    let connector = resources.role(DesktopRole::Connector);
    let state = match connector {
        None => "off",
        Some((_, binding)) if binding.revocation.pending_ack => "revocation_pending",
        Some(_) => match crate::desktop_provider::live_consent(caller) {
            None => "unavailable",
            Some(consent) => access_level(consent, grants),
        },
    };
    Ok(serde_json::json!({
        "state": state,
        "resources_revision": resources.revision,
        "installation_id": connector.map(|(installation, _)| installation.installation_id.clone()),
    }))
}

fn access_level(consent: crate::desktop_provider::Consent, grants: &std::collections::HashSet<String>) -> &'static str {
    use crate::desktop_provider::Consent;
    let read = grants.contains(NATIVE_READ_CAPABILITY);
    let control = read && grants.contains(NATIVE_CONTROL_CAPABILITY);
    match consent {
        Consent::Control if control => "controllable",
        Consent::Control | Consent::Inspect if read => "inspection_only",
        _ => "off",
    }
}

#[cfg(test)]
#[test]
fn access_is_consent_intersected_with_grants() {
    use crate::desktop_provider::Consent;
    let grants = |caps: &[&str]| caps.iter().map(|cap| cap.to_string()).collect::<std::collections::HashSet<_>>();
    let both = grants(&[NATIVE_READ_CAPABILITY, NATIVE_CONTROL_CAPABILITY]);
    assert_eq!(access_level(Consent::Control, &both), "controllable");
    assert_eq!(access_level(Consent::Inspect, &both), "inspection_only");
    assert_eq!(access_level(Consent::Control, &grants(&[NATIVE_READ_CAPABILITY])), "inspection_only");
    assert_eq!(access_level(Consent::Control, &grants(&[NATIVE_CONTROL_CAPABILITY])), "off");
    assert_eq!(access_level(Consent::Off, &both), "off");
}

/// Non-secret setting naming this host's opaque resource ID (envdir file
/// `/etc/op-dbus/env/OP_HOST_RESOURCE_ID`). Absent or malformed means this
/// bridge offers no host-scoped resource route at all.
pub(crate) const HOST_RESOURCE_ID_ENV: &str = "OP_HOST_RESOURCE_ID";

fn configured_host_id(read: impl Fn(&str) -> Option<String>) -> Option<String> {
    read(HOST_RESOURCE_ID_ENV)
        .map(|value| value.trim().to_owned())
        .filter(|id| uuid::Uuid::parse_str(id).is_ok_and(|parsed| !parsed.is_nil() && parsed.to_string() == *id))
}

/// The one execution location of an action. A subsidiary caller is always
/// its own guest; nothing reinterprets a guest action as a host action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ActionScope {
    /// Bridge-owned state of the verified caller; no native location.
    Owner,
    /// The verified subsidiary's own guest supervisor.
    Guest { native_uuid: String },
    /// This host. `host_id` is set exactly when a host resource was resolved.
    Host { host_id: Option<String> },
    /// The owner's managed installation, reached only through its protected
    /// executor at this executor binding revision.
    Installation { installation_id: String, executor_revision: u64 },
}

/// The private, immutable admission decision for one operation. It is built
/// once from committed state in preflight and compared, never re-resolved,
/// at every later boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedAction {
    pub(crate) principal_id: String,
    pub(crate) session_id: String,
    pub(crate) session_genesis: String,
    pub(crate) operation_id: uuid::Uuid,
    /// Nested call path that produced this request.
    pub(crate) origin: Vec<(String, String)>,
    /// The requesting principal when an executor acts under delegation.
    pub(crate) delegated_by: Option<String>,
    pub(crate) plugin: String,
    pub(crate) method: String,
    pub(crate) schema_hash: String,
    pub(crate) arguments_digest: String,
    pub(crate) scope: ActionScope,
    pub(crate) resource: Option<GrantedResource>,
    pub(crate) binding_revision: Option<u64>,
    pub(crate) resources_revision: Option<u64>,
    /// The consumed, human-accepted proposal that releases this exact
    /// disruptive action once. Never set by resolution itself.
    pub(crate) confirmation: Option<String>,
}

/// Plugins whose effects have a host provider and a guest provider. Their
/// location is resolved here and nowhere else.
fn routed(plugin: &str) -> bool {
    crate::runtime::guest::supports(plugin)
}

/// The host service resource named by a `service` request. Only the
/// declared `name` argument is read; no location selector exists.
fn requested_host_service(host_id: &str, args: &JsonValue) -> Option<GrantedResource> {
    let name = args.get("name")?.as_str()?;
    let service = op_plugins::service_def::ServiceName::new(name).ok()?;
    Some(GrantedResource::HostService {
        host_id: host_id.to_owned(),
        service,
    })
}

/// Preflight resolution. Reads committed identity, subsidiary and resource
/// state and the materialized grant document only; performs no provider I/O.
/// Every refusal has the same public message so a hidden host, service or
/// binding is never disclosed.
pub(crate) async fn resolve_action(
    runtime: &crate::runtime::Runtime,
    caller: &VerifiedCaller,
    origin: &[(String, String)],
    target: &crate::runtime::CheckpointTarget,
    args: &JsonValue,
) -> Result<ResolvedAction, crate::runtime::RuntimeError> {
    use crate::runtime::RuntimeError;
    let mut action = ResolvedAction {
        principal_id: caller.principal_id.clone(),
        session_id: caller.session_id.clone(),
        session_genesis: caller.session_genesis.clone(),
        operation_id: target.operation_id,
        origin: origin.to_vec(),
        delegated_by: target
            .attribution
            .as_ref()
            .map(|attribution| attribution.requestor_principal_id.clone()),
        plugin: target.plugin_id.clone(),
        method: target.method.clone(),
        schema_hash: target.schema_hash.clone(),
        arguments_digest: target.arguments_digest.clone(),
        scope: ActionScope::Owner,
        resource: None,
        binding_revision: None,
        resources_revision: None,
        confirmation: None,
    };
    if action.plugin == op_plugins::state_plugins::linux_desktop::PLUGIN {
        return resolve_installation(runtime, caller, target, action).await;
    }
    if !routed(&action.plugin) {
        return Ok(action);
    }
    // Subsidiary status first: an inconsistent marked binding is an error,
    // never an implicit host route.
    if let Some(guest) = crate::runtime::subsidiary::caller_scope(runtime, caller).await? {
        action.scope = ActionScope::Guest {
            native_uuid: guest.native_uuid().to_owned(),
        };
        return Ok(action);
    }
    if action.plugin != "service" {
        action.scope = ActionScope::Host { host_id: None };
        return Ok(action);
    }
    let refused = || RuntimeError::denied("host service is not available to this caller");
    let host_id = configured_host_id(|name| std::env::var(name).ok()).ok_or_else(refused)?;
    let resource = requested_host_service(&host_id, args).ok_or_else(refused)?;
    let (grants, _) = runtime.current_effective_grants(caller).await?;
    let now = chrono::Utc::now().timestamp();
    let (resources, requester_grants) = owner_resources(runtime, caller, target).await.ok_or_else(refused)?;
    let revision = admit_for_both(
        &grants,
        requester_grants.as_ref(),
        &resources,
        crate::grant_document::HOST_SERVICE_ACCESS,
        &resource,
        now,
    )
    .ok_or_else(refused)?;
    action.scope = ActionScope::Host {
        host_id: Some(host_id),
    };
    action.resource = Some(resource);
    action.binding_revision = Some(revision);
    action.resources_revision = Some(resources.revision);
    Ok(action)
}

/// The resources the action acts on and, under delegation, the requester's
/// own grants. A delegated executor never widens authority: the resource is
/// the requester's own binding, and both the requester's and the executor's
/// current grants must admit it at the same revision. None on any failure.
async fn owner_resources(
    runtime: &crate::runtime::Runtime,
    caller: &VerifiedCaller,
    target: &crate::runtime::CheckpointTarget,
) -> Option<(DesktopResources, Option<EffectiveGrants>)> {
    match &target.attribution {
        None => Some((read_own(runtime.identity_store().clone(), caller).await.ok()?, None)),
        Some(attribution) => {
            let owner = DesktopResourceOwner {
                session_id: attribution.requestor_session_id.clone(),
                principal_id: attribution.requestor_principal_id.clone(),
                session_genesis: attribution.requestor_session_genesis.clone(),
            };
            let store = runtime.identity_store().clone();
            let principal = owner.principal_id.clone();
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let resources = store.read_desktop_resources(&owner)?;
                let snapshot = crate::admission::current_grant_snapshot()?;
                Ok((
                    resources,
                    Some(crate::grant_document::effective_grants_for_principal(
                        &snapshot.document,
                        &principal,
                    )),
                ))
            })
            .await
            .ok()?
            .ok()
        }
    }
}

/// The executor's (caller's) admission, and the requester's at the same
/// revision when one delegated the call.
fn admit_for_both(
    grants: &EffectiveGrants,
    requester: Option<&EffectiveGrants>,
    resources: &DesktopResources,
    capability: &str,
    resource: &GrantedResource,
    now: i64,
) -> Option<u64> {
    let revision = admit(grants, resources, capability, resource, now)?;
    match requester {
        Some(requester) if admit(requester, resources, capability, resource, now) != Some(revision) => None,
        _ => Some(revision),
    }
}

/// Native desktop methods are applicable only to an enabled standalone
/// installation and executor, not to the container which holds the identity.
/// The identity's shared sealed schema is retained for remote desktop clients.
fn installation_target(
    resources: &DesktopResources,
    method: &str,
) -> Option<(String, u64, GrantedResource)> {
    use op_plugins::state_plugins::linux_desktop::{PILOT_UNIT, required_capability, targets_unit};
    required_capability(method)?;
    let (installation, executor) = resources.role(DesktopRole::Executor)?;
    if executor.unit.as_deref() != Some(PILOT_UNIT) {
        return None;
    }
    let installation_id = installation.installation_id.clone();
    let resource = if targets_unit(method) {
        GrantedResource::InstallationUnit {
            installation_id: installation_id.clone(),
            unit: PILOT_UNIT.to_owned(),
        }
    } else {
        GrantedResource::InstallationGuard { installation_id: installation_id.clone() }
    };
    Some((installation_id, executor.binding_revision, resource))
}

/// Discovery is optional for ordinary containers. Failure to resolve an owned
/// standalone installation with its enabled executor hides only this plugin;
/// it cannot make the rest of the container catalog fail.
pub(crate) async fn standalone_installation_available(
    runtime: &crate::runtime::Runtime,
    caller: &VerifiedCaller,
) -> bool {
    read_own(runtime.identity_store().clone(), caller)
        .await
        .ok()
        .is_some_and(|resources| installation_target(&resources, "get_enforcement_state").is_some())
}

/// Direct mounted operation authorization has the same installation/resource
/// condition as execution. A native desktop reaches this through its existing
/// container identity; no separate principal is introduced.
pub(crate) async fn authorize_mounted_installation(
    runtime: &crate::runtime::Runtime,
    caller: &VerifiedCaller,
    method: &str,
) -> Result<(), crate::runtime::RuntimeError> {
    use op_plugins::state_plugins::linux_desktop::required_capability;
    let refused = || crate::runtime::RuntimeError::denied("the managed installation is not available to this caller");
    if crate::runtime::subsidiary::caller_scope(runtime, caller).await?.is_some() {
        return Err(refused());
    }
    let capability = required_capability(method).ok_or_else(refused)?;
    let resources = read_own(runtime.identity_store().clone(), caller)
        .await
        .map_err(|_| refused())?;
    let (_, _, resource) = installation_target(&resources, method).ok_or_else(refused)?;
    let (grants, _) = runtime.current_effective_grants(caller).await?;
    admit(&grants, &resources, capability, &resource, chrono::Utc::now().timestamp())
        .ok_or_else(refused)?;
    Ok(())
}

/// A `linux_desktop` operation acts on the owner's one enabled installation:
/// the guard for the enforcement read, the approved unit for the other
/// three. It needs the exact method grant on that resource at its current
/// binding revision and an enabled executor role naming the approved unit.
/// The arguments select nothing; the binding is the only source.
async fn resolve_installation(
    runtime: &crate::runtime::Runtime,
    caller: &VerifiedCaller,
    target: &crate::runtime::CheckpointTarget,
    mut action: ResolvedAction,
) -> Result<ResolvedAction, crate::runtime::RuntimeError> {
    use op_plugins::state_plugins::linux_desktop::required_capability;
    let refused = || crate::runtime::RuntimeError::denied("the managed installation is not available to this caller");
    let capability = required_capability(&action.method).ok_or_else(refused)?;
    // A subsidiary has no installation of its own and never reaches its owner's.
    if crate::runtime::subsidiary::caller_scope(runtime, caller).await?.is_some() {
        return Err(refused());
    }
    let (grants, _) = runtime.current_effective_grants(caller).await?;
    let now = chrono::Utc::now().timestamp();
    let (resources, requester_grants) = owner_resources(runtime, caller, target).await.ok_or_else(refused)?;
    let (installation_id, executor_revision, resource) =
        installation_target(&resources, &action.method).ok_or_else(refused)?;
    let revision = admit_for_both(&grants, requester_grants.as_ref(), &resources, capability, &resource, now)
        .ok_or_else(refused)?;
    action.scope = ActionScope::Installation { installation_id, executor_revision };
    action.resource = Some(resource);
    action.binding_revision = Some(revision);
    action.resources_revision = Some(resources.revision);
    Ok(action)
}

/// Disruptive: a mutation of a resolved host resource. Inspection and
/// guest-scoped lifecycle are not proposals.
pub(crate) fn requires_confirmation(
    action: &ResolvedAction,
    declaration: &op_state_store::MethodDecl,
) -> bool {
    matches!(action.scope, ActionScope::Host { host_id: Some(_) })
        && action.resource.is_some()
        && declaration.side_effect == op_state_store::SideEffect::Mutation
}

fn impact(action: &ResolvedAction) -> String {
    let service = match &action.resource {
        Some(GrantedResource::HostService { service, .. }) => Some(service.as_str()),
        _ => None,
    };
    match (action.plugin.as_str(), action.method.as_str(), service) {
        ("service", "run", Some(service)) => {
            format!("Starts {service} on this host. Anything that depends on it may change behaviour.")
        }
        ("service", "shutdown", Some(service)) => format!(
            "Stops {service} on this host. Anything that uses it is interrupted until it is started again."
        ),
        ("service", "init", Some(service)) => {
            format!("Enables the installed {service} definition on this host's supervisor.")
        }
        (plugin, method, _) => format!("Runs {plugin}.{method} on this host."),
    }
}

/// The exact action a human is shown and accepts. Re-admission rebuilds it
/// from fresh resolution and must reproduce it field for field.
pub(crate) fn proposal_action(
    action: &ResolvedAction,
    args: &JsonValue,
) -> anyhow::Result<op_plugins::state_plugins::gemma_brain::workspace::UiProposalAction> {
    let (scope, target) = match &action.scope {
        ActionScope::Owner => ("owner", None),
        ActionScope::Guest { native_uuid } => ("guest", Some(native_uuid.clone())),
        ActionScope::Host { host_id } => ("host", host_id.clone()),
        ActionScope::Installation { installation_id, .. } => ("installation", Some(installation_id.clone())),
    };
    Ok(op_plugins::state_plugins::gemma_brain::workspace::UiProposalAction {
        plugin: action.plugin.clone(),
        method: action.method.clone(),
        arguments: args.clone(),
        arguments_digest: action.arguments_digest.clone(),
        schema_hash: action.schema_hash.clone(),
        scope: scope.into(),
        target,
        resource: action.resource.as_ref().map(serde_json::to_value).transpose()?,
        binding_revision: action.binding_revision,
        resources_revision: action.resources_revision,
    })
}

/// The private proposal for one resolved disruptive action. Its effect ID is
/// reserved now and is distinct from the proposing operation.
pub(crate) fn proposal(
    action: &ResolvedAction,
    args: &JsonValue,
    turn_operation_id: Option<&str>,
    now: i64,
) -> anyhow::Result<op_plugins::state_plugins::gemma_brain::workspace::UiProposal> {
    use op_plugins::state_plugins::gemma_brain::workspace::{
        UI_PROPOSAL_TTL_SECONDS, UiProposal, UiProposalOrigin, UiProposalStatus,
    };
    Ok(UiProposal {
        proposal_id: uuid::Uuid::new_v4().to_string(),
        revision: 1,
        effect_operation_id: uuid::Uuid::new_v4().to_string(),
        request_operation_id: action.operation_id.to_string(),
        origin: match turn_operation_id {
            Some(turn) => UiProposalOrigin::Chat {
                turn_operation_id: turn.to_owned(),
            },
            None => UiProposalOrigin::Direct,
        },
        action: proposal_action(action, args)?,
        impact: impact(action),
        created_at: now,
        expires_at: now + UI_PROPOSAL_TTL_SECONDS,
        status: UiProposalStatus::Pending,
        decision: None,
    })
}

/// Repeat resolution at an execution boundary and require the identical
/// decision. A changed grant, binding, subsidiary status or seal denies; a
/// replacement is never resolved in its place.
pub(crate) async fn confirm_unchanged(
    runtime: &crate::runtime::Runtime,
    caller: &VerifiedCaller,
    saved: &ResolvedAction,
    target: &crate::runtime::CheckpointTarget,
    args: &JsonValue,
) -> Result<(), crate::runtime::RuntimeError> {
    let mut current = resolve_action(runtime, caller, &saved.origin, target, args).await?;
    // The consumed confirmation is carried, not resolved; compare the rest.
    current.confirmation = saved.confirmation.clone();
    if &current != saved {
        return Err(crate::runtime::RuntimeError::denied(
            "admitted action changed before execution",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grant_document::{
        HOST_SERVICE_ACCESS, INSTALLATION_GOVERNANCE_READ, effective_grants_for_principal,
    };
    use op_cozo_store::{
        BindingState, DESKTOP_PILOT_UNIT, HostServiceResource, InstallationResource, RoleBinding,
    };

    const PRINCIPAL: &str = "937d6d2b-ecae-4d53-b3a2-d7bd09f544ff";
    const HOST: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const INSTALLATION: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    fn resources(executor_revision: u64, state: BindingState) -> DesktopResources {
        DesktopResources {
            revision: 4,
            last_binding_revision: 4,
            host_services: vec![HostServiceResource {
                resource_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd".into(),
                host_id: HOST.into(),
                service: "nginx".into(),
                binding_revision: 1,
                state: BindingState::Enabled,
            }],
            installation: Some(InstallationResource {
                installation_id: INSTALLATION.into(),
                policy_revision: 1,
                binding_revision: 2,
                state: BindingState::Enabled,
                roles: vec![RoleBinding {
                    role: DesktopRole::Executor,
                    verifier: "ed25519:executor".into(),
                    binding_revision: executor_revision,
                    state,
                    unit: Some(DESKTOP_PILOT_UNIT.into()),
                    revocation: Default::default(),
                }],
            }),
        }
    }

    fn grants(rows: serde_json::Value, capabilities: &[&str]) -> EffectiveGrants {
        effective_grants_for_principal(
            &serde_json::json!({
                PRINCIPAL: { "capabilities": capabilities, "resource_grants": rows }
            }),
            PRINCIPAL,
        )
    }

    fn row(capability: &str, resource: serde_json::Value, revision: u64) -> serde_json::Value {
        serde_json::json!({
            "capability": capability,
            "resource": resource,
            "binding_revision": revision,
            "not_before": 0,
            "expires_at": 4_000_000_000_i64,
        })
    }

    #[test]
    fn standalone_desktop_is_conditional_on_the_resource_not_the_identity_container() {
        for method in ["get_enforcement_state", "inspect_service", "start_service", "stop_service"] {
            assert!(installation_target(&DesktopResources::default(), method).is_none());
            assert!(installation_target(&resources(3, BindingState::Revoked), method).is_none());
            let bound = resources(3, BindingState::Enabled);
            let (installation, executor_revision, _) = installation_target(&bound, method).unwrap();
            assert_eq!(installation, INSTALLATION);
            assert_eq!(executor_revision, 3);
        }
        assert!(installation_target(&resources(3, BindingState::Enabled), "restart_service").is_none());
    }

    #[test]
    fn only_the_committed_binding_at_the_granted_revision_admits_a_resource() {
        let unit = serde_json::json!({
            "kind": "installation_unit", "installation_id": INSTALLATION, "unit": DESKTOP_PILOT_UNIT
        });
        let host = serde_json::json!({ "kind": "host_service", "host_id": HOST, "service": "nginx" });
        let guard = serde_json::json!({ "kind": "installation_guard", "installation_id": INSTALLATION });
        let start = "cap.linux.desktop.service.start@v1";
        let effective = grants(
            serde_json::json!([
                row(start, unit.clone(), 3),
                row(HOST_SERVICE_ACCESS, host.clone(), 1),
                row(INSTALLATION_GOVERNANCE_READ, guard.clone(), 2),
            ]),
            &[start, HOST_SERVICE_ACCESS, INSTALLATION_GOVERNANCE_READ],
        );
        let parse = |value: &serde_json::Value| -> GrantedResource {
            serde_json::from_value(value.clone()).unwrap()
        };
        let current = resources(3, BindingState::Enabled);
        assert_eq!(admit(&effective, &current, start, &parse(&unit), 1), Some(3));
        assert_eq!(admit(&effective, &current, HOST_SERVICE_ACCESS, &parse(&host), 1), Some(1));
        assert_eq!(
            admit(&effective, &current, INSTALLATION_GOVERNANCE_READ, &parse(&guard), 1),
            Some(2)
        );
        // A rebound executor has a new revision; the old row stops matching.
        assert_eq!(admit(&effective, &resources(4, BindingState::Enabled), start, &parse(&unit), 1), None);
        // A revoked executor binds no unit at any revision.
        assert_eq!(admit(&effective, &resources(3, BindingState::Revoked), start, &parse(&unit), 1), None);
        // A capability without its exact row, or a row for another capability, admits nothing.
        let stop = "cap.linux.desktop.service.stop@v1";
        assert_eq!(admit(&effective, &current, stop, &parse(&unit), 1), None);
        // An unrecorded host or service name resolves to nothing.
        let other = serde_json::json!({ "kind": "host_service", "host_id": HOST, "service": "sshd" });
        assert_eq!(admit(&effective, &current, HOST_SERVICE_ACCESS, &parse(&other), 1), None);
        // An empty owner record admits nothing even with matching rows.
        assert_eq!(
            admit(&effective, &DesktopResources::default(), start, &parse(&unit), 1),
            None
        );
    }

    #[test]
    fn host_resolution_reads_only_a_canonical_configured_host_and_a_valid_name() {
        let env = |value: &'static str| move |_: &str| Some(value.to_owned());
        assert_eq!(configured_host_id(env(HOST)), Some(HOST.to_owned()));
        assert_eq!(configured_host_id(env(" aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa\n")), Some(HOST.to_owned()));
        for invalid in ["", "antix1", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "00000000-0000-0000-0000-000000000000"] {
            assert_eq!(configured_host_id(env(invalid)), None, "{invalid}");
        }
        assert_eq!(configured_host_id(|_| None), None);
        let resolved = requested_host_service(HOST, &serde_json::json!({"name": "op-desktop-pilot"})).unwrap();
        assert_eq!(
            serde_json::to_value(&resolved).unwrap(),
            serde_json::json!({"kind": "host_service", "host_id": HOST, "service": "op-desktop-pilot"})
        );
        // A guest-looking or path-like name never becomes a host resource,
        // and no argument other than the declared name selects a location.
        for args in [
            serde_json::json!({}),
            serde_json::json!({"name": ""}),
            serde_json::json!({"name": "../op-desktop-pilot"}),
            serde_json::json!({"name": 7}),
        ] {
            assert!(requested_host_service(HOST, &args).is_none(), "{args}");
        }
        let located = requested_host_service(
            HOST,
            &serde_json::json!({"name": "nginx", "host_id": "cccccccc-cccc-4ccc-8ccc-cccccccccccc"}),
        )
        .unwrap();
        assert_eq!(
            located,
            GrantedResource::HostService {
                host_id: HOST.into(),
                service: op_plugins::service_def::ServiceName::new("nginx").unwrap(),
            }
        );
    }

    fn action(scope: ActionScope, resource: Option<GrantedResource>) -> ResolvedAction {
        ResolvedAction {
            principal_id: PRINCIPAL.into(),
            session_id: "session".into(),
            session_genesis: "genesis".into(),
            operation_id: uuid::Uuid::new_v4(),
            origin: Vec::new(),
            delegated_by: None,
            plugin: "service".into(),
            method: "shutdown".into(),
            schema_hash: "a".repeat(64),
            arguments_digest: "b".repeat(64),
            scope,
            resource,
            binding_revision: Some(3),
            resources_revision: Some(5),
            confirmation: None,
        }
    }

    fn declaration(side_effect: op_state_store::SideEffect) -> op_state_store::MethodDecl {
        op_state_store::MethodDecl {
            name: "shutdown".into(),
            args: simd_json::json!({"type": "object"}),
            returns: None,
            side_effect,
            idempotent: false,
            required_capability: Some("cap.service.lifecycle.shutdown@v1".into()),
            subid: "mut.service.lifecycle.shutdown@v1".into(),
        }
    }

    #[test]
    fn re_admission_releases_only_the_exact_accepted_action() {
        let host = GrantedResource::HostService {
            host_id: HOST.into(),
            service: op_plugins::service_def::ServiceName::new("op-desktop-pilot").unwrap(),
        };
        let accepted = action(ActionScope::Host { host_id: Some(HOST.into()) }, Some(host.clone()));
        let args = serde_json::json!({"name": "op-desktop-pilot"});
        let shown = proposal_action(&accepted, &args).unwrap();
        // A fresh resolution for another operation reproduces the same action.
        let mut again = accepted.clone();
        again.operation_id = uuid::Uuid::new_v4();
        assert_eq!(proposal_action(&again, &args).unwrap(), shown);
        // Changed arguments, policy revision or resource do not.
        let mut changed = again.clone();
        changed.arguments_digest = "c".repeat(64);
        assert_ne!(proposal_action(&changed, &args).unwrap(), shown);
        let mut changed = again.clone();
        changed.resources_revision = Some(6);
        assert_ne!(proposal_action(&changed, &args).unwrap(), shown);
        let mut changed = again.clone();
        changed.scope = ActionScope::Host { host_id: Some("cccccccc-cccc-4ccc-8ccc-cccccccccccc".into()) };
        assert_ne!(proposal_action(&changed, &args).unwrap(), shown);
        assert_ne!(proposal_action(&again, &serde_json::json!({"name": "other"})).unwrap(), shown);
    }

    #[test]
    fn only_a_host_resource_mutation_becomes_a_private_proposal() {
        use op_state_store::SideEffect;
        let host = GrantedResource::HostService {
            host_id: HOST.into(),
            service: op_plugins::service_def::ServiceName::new("op-desktop-pilot").unwrap(),
        };
        let on_host = action(ActionScope::Host { host_id: Some(HOST.into()) }, Some(host.clone()));
        assert!(requires_confirmation(&on_host, &declaration(SideEffect::Mutation)));
        // Inspection, guest lifecycle and unresolved host routes are not proposals.
        assert!(!requires_confirmation(&on_host, &declaration(SideEffect::Read)));
        let guest = action(ActionScope::Guest { native_uuid: INSTALLATION.into() }, None);
        assert!(!requires_confirmation(&guest, &declaration(SideEffect::Mutation)));
        let bare = action(ActionScope::Host { host_id: None }, None);
        assert!(!requires_confirmation(&bare, &declaration(SideEffect::Mutation)));

        let args = serde_json::json!({"name": "op-desktop-pilot", "force": false});
        let chat = proposal(&on_host, &args, Some("turn-7"), 1_000).unwrap();
        assert_ne!(chat.effect_operation_id, chat.request_operation_id);
        assert_eq!(chat.request_operation_id, on_host.operation_id.to_string());
        assert_eq!(
            chat.origin,
            op_plugins::state_plugins::gemma_brain::workspace::UiProposalOrigin::Chat {
                turn_operation_id: "turn-7".into()
            }
        );
        assert_eq!(chat.action.arguments, args);
        assert_eq!(chat.action.scope, "host");
        assert_eq!(chat.action.target.as_deref(), Some(HOST));
        assert_eq!(chat.action.binding_revision, Some(3));
        assert_eq!(chat.action.resource, Some(serde_json::to_value(&host).unwrap()));
        assert!(chat.impact.starts_with("Stops op-desktop-pilot on this host."));
        assert!(chat.is_open(1_000) && !chat.is_open(chat.expires_at));
        let direct = proposal(&on_host, &args, None, 1_000).unwrap();
        assert_eq!(
            direct.origin,
            op_plugins::state_plugins::gemma_brain::workspace::UiProposalOrigin::Direct
        );
        assert_ne!(direct.proposal_id, chat.proposal_id);
        assert_ne!(direct.effect_operation_id, chat.effect_operation_id);
    }
}

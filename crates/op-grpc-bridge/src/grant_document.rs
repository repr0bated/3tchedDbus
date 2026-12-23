/// Closed grant groups. A principal belongs to zero or more of these and
/// inherits their capabilities. The names are not caller ids.
pub const GRANT_GROUPS: &[&str] = &[
    "$ROOT",
    "$ADMIN",
    "$SUPERADMIN",
    "$SUBSIDIARY",
    "$EXTERNAL-MCP",
    "$VENDOR",
    "$GUEST",
    "$AGENT-L1",
    "$AGENT-L2",
    "$AGENT-L3",
    "$AGENT-L4",
    "$EXECUTION-AGENT",
];

/// Host resource authority for one exact host and service. It restricts an
/// eligible host route; it never creates one or stands in for a method grant.
pub const HOST_SERVICE_ACCESS: &str = "cap.service.host.access@v1";
/// The protected installation guard's enforcement read.
pub const INSTALLATION_GOVERNANCE_READ: &str = op_plugins::state_plugins::linux_desktop::GOVERNANCE_READ;
/// The only fixed unit a managed installation exposes in V1.
pub const INSTALLATION_PILOT_UNIT: &str = op_plugins::state_plugins::linux_desktop::PILOT_UNIT;
/// Exact per-action grants on that fixed unit.
pub const INSTALLATION_UNIT_CAPABILITIES: &[&str] = &[
    op_plugins::state_plugins::linux_desktop::SERVICE_INSPECT,
    op_plugins::state_plugins::linux_desktop::SERVICE_START,
    op_plugins::state_plugins::linux_desktop::SERVICE_STOP,
];

/// One closed resource that a principal's exact grant entry may name. Each
/// kind is an opaque provisioned reference, never a hostname, alias or URI.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantedResource {
    HostService {
        host_id: String,
        service: op_plugins::service_def::ServiceName,
    },
    InstallationGuard {
        installation_id: String,
    },
    InstallationUnit {
        installation_id: String,
        unit: String,
    },
}

impl GrantedResource {
    fn validate(&self, capability: &str) -> Result<(), String> {
        let canonical =
            |id: &str| uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id);
        let (id, allowed) = match self {
            Self::HostService { host_id, .. } => (host_id, capability == HOST_SERVICE_ACCESS),
            Self::InstallationGuard { installation_id } => (
                installation_id,
                capability == INSTALLATION_GOVERNANCE_READ,
            ),
            Self::InstallationUnit {
                installation_id,
                unit,
            } => {
                if unit != INSTALLATION_PILOT_UNIT {
                    return Err(format!("installation unit {unit} is not grantable"));
                }
                (
                    installation_id,
                    INSTALLATION_UNIT_CAPABILITIES.contains(&capability),
                )
            }
        };
        if !canonical(id) {
            return Err("resource reference is not a canonical UUID".into());
        }
        if !allowed {
            return Err(format!(
                "capability {capability} cannot be granted on this resource kind"
            ));
        }
        Ok(())
    }
}

/// One exact resource row on a canonical principal entry. A row adds no
/// capability string: admission also needs the effective capability itself.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGrant {
    pub capability: String,
    pub resource: GrantedResource,
    pub binding_revision: u64,
    pub not_before: i64,
    pub expires_at: i64,
}

impl ResourceGrant {
    fn validate(&self) -> Result<(), String> {
        self.resource.validate(&self.capability)?;
        if self.binding_revision == 0 {
            return Err("resource grant binding revision must be positive".into());
        }
        if self.not_before < 0 || self.expires_at < 0 || self.not_before >= self.expires_at {
            return Err("resource grant interval is invalid".into());
        }
        Ok(())
    }

    /// Start inclusive, end exclusive, at one caller-supplied Unix time.
    pub fn current_at(&self, now: i64) -> bool {
        self.not_before <= now && now < self.expires_at
    }
}

fn validate_resource_grants(key: &str, value: &serde_json::Value) -> Result<(), String> {
    let canonical_principal =
        uuid::Uuid::parse_str(key).is_ok_and(|parsed| parsed.to_string() == key);
    if !canonical_principal {
        return Err(format!(
            "resource grants for {key} require a canonical principal UUID entry"
        ));
    }
    let rows: Vec<ResourceGrant> = serde_json::from_value(value.clone())
        .map_err(|error| format!("resource grants for {key} are invalid: {error}"))?;
    let mut unique = std::collections::HashSet::with_capacity(rows.len());
    for row in &rows {
        row.validate()
            .map_err(|error| format!("resource grant for {key}: {error}"))?;
        if !unique.insert((row.capability.as_str(), &row.resource)) {
            return Err(format!(
                "resource grants for {key} repeat capability {} on one resource",
                row.capability
            ));
        }
    }
    Ok(())
}

/// The capability strings and exact resource rows one principal holds in
/// one validated grant document. Resolve both from the same document per
/// decision; neither half authorizes a resource on its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveGrants {
    pub capabilities: std::collections::HashSet<String>,
    pub resources: Vec<ResourceGrant>,
}

impl EffectiveGrants {
    /// The effective capability plus a matching row for that same capability,
    /// exact resource and current binding revision, inside its interval.
    pub fn admits_resource(
        &self,
        capability: &str,
        resource: &GrantedResource,
        binding_revision: u64,
        now: i64,
    ) -> bool {
        self.capabilities.contains(capability)
            && self.resources.iter().any(|row| {
                row.capability == capability
                    && &row.resource == resource
                    && row.binding_revision == binding_revision
                    && row.current_at(now)
            })
    }
}

/// Capability strings plus exact-principal resource rows. Groups never carry
/// resource rows, and an invalid document yields nothing at all.
pub fn effective_grants_for_principal(
    document: &serde_json::Value,
    principal_id: &str,
) -> EffectiveGrants {
    let capabilities = capabilities_for_principal(document, principal_id);
    if capabilities.is_empty() {
        // Rows without any effective capability can never admit a resource.
        return EffectiveGrants::default();
    }
    let rows = document
        .get(principal_id)
        .and_then(|entry| entry.get("resource_grants"))
        .map(|rows| serde_json::from_value::<Vec<ResourceGrant>>(rows.clone()))
        .transpose();
    match rows {
        Ok(rows) => EffectiveGrants {
            capabilities,
            resources: rows.unwrap_or_default(),
        },
        Err(_) => EffectiveGrants::default(),
    }
}

fn legacy_footprint_key(key: &str) -> bool {
    key.len() == 64 && key.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn grant_document_rejected(keys: impl Iterator<Item = impl AsRef<str>>) -> bool {
    keys.into_iter().any(|key| {
        let key = key.as_ref();
        key == "*"
            || legacy_footprint_key(key)
            || (key.starts_with('$') && !GRANT_GROUPS.contains(&key))
    })
}

/// Validate a durable grant document.
///
/// Principal entries keep an exact id and a `capabilities` array. Optional
/// `groups` names must be members of [`GRANT_GROUPS`] and must exist as
/// entries in the same document. A `*` key, a legacy 64-hex footprint key, or
/// an unknown `$` name rejects the document.
pub fn validate_grant_document(bytes: &[u8]) -> Result<(), String> {
    let document: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|error| format!("grant document is not JSON: {error}"))?;
    validated_grant_entries(&document).map(|_| ())
}

/// Share the complete document contract between publication and every reader.
/// Runtime expansion must not salvage authority from a document the materializer
/// would reject, including malformed entries for other principals or groups.
pub fn validated_grant_entries(
    document: &serde_json::Value,
) -> Result<&serde_json::Map<String, serde_json::Value>, String> {
    let entries = document.as_object().ok_or_else(|| {
        "grant document must be a JSON object keyed by principal_id or group".to_string()
    })?;
    if grant_document_rejected(entries.keys()) {
        return Err("prohibited wildcard, legacy footprint, or unknown group key".to_string());
    }
    let mut has_chatbot_owner = false;
    for (key, entry) in entries {
        let entry = entry
            .as_object()
            .ok_or_else(|| format!("grant entry for {key} must be an object"))?;
        let capabilities = entry
            .get("capabilities")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| format!("grant entry for {key} must own a capabilities array"))?;
        let mut unique = std::collections::HashSet::with_capacity(capabilities.len());
        for capability in capabilities {
            let capability = capability
                .as_str()
                .ok_or_else(|| format!("grant entry for {key} contains a non-string capability"))?;
            if capability.trim().is_empty() {
                return Err(format!(
                    "grant entry for {key} contains an empty capability"
                ));
            }
            if !unique.insert(capability) {
                return Err(format!(
                    "grant entry for {key} repeats capability {capability}"
                ));
            }
        }
        if let Some(alias) = entry.get("display_alias")
            && !alias.is_string()
        {
            return Err(format!("display_alias for {key} must be a string"));
        }
        if let Some(target) = entry.get("owned_chatbot_principal_id") {
            let valid_principal =
                |id: &str| uuid::Uuid::parse_str(id).is_ok_and(|parsed| parsed.to_string() == id);
            let target = target
                .as_str()
                .ok_or_else(|| format!("chatbot target for {key} must be a principal ID"))?;
            if has_chatbot_owner
                || !valid_principal(key)
                || !valid_principal(target)
                || key == target
                || !entries.contains_key(target)
            {
                return Err(
                    "chatbot ownership requires one distinct owner and target principal".into(),
                );
            }
            has_chatbot_owner = true;
        }
        if key.starts_with('$') {
            if entry.contains_key("groups") {
                return Err(format!("group {key} cannot belong to another group"));
            }
            // Resource rows belong to one exact principal, never to a group,
            // and not even an empty list may appear there.
            if entry.contains_key("resource_grants") {
                return Err(format!("group {key} cannot own resource grants"));
            }
            continue;
        }
        if key.is_empty() {
            return Err("grant document contains an empty principal_id".to_string());
        }
        if let Some(rows) = entry.get("resource_grants") {
            validate_resource_grants(key, rows)?;
        }
        if let Some(groups) = entry.get("groups") {
            let groups = groups
                .as_array()
                .ok_or_else(|| format!("groups for {key} must be an array"))?;
            let mut seen = std::collections::HashSet::with_capacity(groups.len());
            for group in groups {
                let group = group
                    .as_str()
                    .ok_or_else(|| format!("groups for {key} contains a non-string"))?;
                if !GRANT_GROUPS.contains(&group) || !entries.contains_key(group) {
                    return Err(format!("principal {key} references unknown group {group}"));
                }
                if !seen.insert(group) {
                    return Err(format!("principal {key} repeats group {group}"));
                }
            }
        }
    }
    Ok(entries)
}

pub(crate) fn chatbot_owner(document: &serde_json::Value) -> Result<Option<(&str, &str)>, String> {
    let entries = validated_grant_entries(document)?;
    Ok(entries.iter().find_map(|(principal, entry)| {
        entry["owned_chatbot_principal_id"]
            .as_str()
            .map(|target| (principal.as_str(), target))
    }))
}

/// Parse one principal's grants from a document of principals and groups.
///
/// The complete document must pass the same validation used by the grant
/// materializer. Looking up a group name returns nothing: groups are not callers.
pub fn capabilities_for_principal(
    document: &serde_json::Value,
    principal_id: &str,
) -> std::collections::HashSet<String> {
    if principal_id.is_empty() || principal_id == "*" || principal_id.starts_with('$') {
        return std::collections::HashSet::new();
    }
    let Ok(entries) = validated_grant_entries(document) else {
        return std::collections::HashSet::new();
    };
    let Some(entry) = entries.get(principal_id) else {
        return std::collections::HashSet::new();
    };
    let mut granted = std::collections::HashSet::new();
    let Some(own) = entry
        .get("capabilities")
        .and_then(serde_json::Value::as_array)
    else {
        return std::collections::HashSet::new();
    };
    granted.extend(
        own.iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_string),
    );
    let Some(groups) = entry.get("groups") else {
        return granted;
    };
    let Some(groups) = groups.as_array() else {
        return std::collections::HashSet::new();
    };
    for group in groups {
        let Some(name) = group.as_str() else {
            return std::collections::HashSet::new();
        };
        if !GRANT_GROUPS.contains(&name) {
            return std::collections::HashSet::new();
        }
        let Some(capabilities) = entries
            .get(name)
            .and_then(|group_entry| group_entry.get("capabilities"))
            .and_then(serde_json::Value::as_array)
        else {
            return std::collections::HashSet::new();
        };
        granted.extend(
            capabilities
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_string),
        );
    }
    granted
}

#[cfg(test)]
mod resource_grant_tests {
    use super::*;
    use serde_json::json;

    const DEMO: &str = "11111111-1111-4111-8111-111111111111";
    const OTHER: &str = "33333333-3333-4333-8333-333333333333";
    const HOST: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const INSTALLATION: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    fn host_row(service: &str) -> serde_json::Value {
        json!({
            "capability": HOST_SERVICE_ACCESS,
            "resource": {"kind": "host_service", "host_id": HOST, "service": service},
            "binding_revision": 4, "not_before": 100, "expires_at": 200
        })
    }

    fn document(rows: serde_json::Value) -> serde_json::Value {
        json!({
            "$ROOT": {"capabilities": []},
            (DEMO): {"capabilities": [HOST_SERVICE_ACCESS, "cap.service.lifecycle.inspect@v1"],
                     "resource_grants": rows},
            (OTHER): {"capabilities": [HOST_SERVICE_ACCESS]}
        })
    }

    fn valid(document: &serde_json::Value) -> bool {
        validated_grant_entries(document).is_ok()
    }

    fn host(service: &str) -> GrantedResource {
        GrantedResource::HostService {
            host_id: HOST.into(),
            service: op_plugins::service_def::ServiceName::new(service).unwrap(),
        }
    }

    #[test]
    fn legacy_documents_and_empty_principal_rows_stay_valid() {
        assert!(valid(&json!({(DEMO): {"capabilities": ["cap.a@v1"]}})));
        assert!(valid(&document(json!([]))));
        let grants = effective_grants_for_principal(&document(json!([])), DEMO);
        assert!(grants.resources.is_empty());
        assert!(!grants.admits_resource(HOST_SERVICE_ACCESS, &host("op-desktop-pilot"), 4, 150));
    }

    #[test]
    fn only_a_canonical_principal_entry_owns_resource_rows() {
        for group in ["$ROOT", "$SUBSIDIARY", "$GUEST"] {
            for rows in [json!([]), json!([host_row("op-desktop-pilot")])] {
                let mut document = document(json!([]));
                document[group] = json!({"capabilities": [], "resource_grants": rows});
                assert!(!valid(&document), "{group}");
            }
        }
        for key in ["person", "11111111-1111-4111-8111-11111111111A", "{11111111-1111-4111-8111-111111111111}"] {
            let document = json!({(key): {"capabilities": [], "resource_grants": []}});
            assert!(!valid(&document), "{key}");
        }
        // Groups still cannot nest.
        let document = json!({
            "$GUEST": {"capabilities": [HOST_SERVICE_ACCESS], "groups": []},
            (DEMO): {"capabilities": []}
        });
        assert!(!valid(&document));
    }

    #[test]
    fn rows_are_closed_typed_and_unique() {
        let mut duplicate = vec![host_row("op-desktop-pilot"), host_row("op-desktop-pilot")];
        assert!(!valid(&document(json!(duplicate.clone()))));
        // Another service on the same host is a distinct pair.
        duplicate.pop();
        duplicate.push(host_row("op-web"));
        assert!(valid(&document(json!(duplicate))));

        let mut invalid = Vec::new();
        for service in ["*", "", "-pilot", "op desktop", "a/b"] {
            invalid.push(host_row(service));
        }
        let mut row = host_row("op-desktop-pilot");
        row["resource"]["host_id"] = json!("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA");
        invalid.push(row);
        let mut row = host_row("op-desktop-pilot");
        row["resource"]["kind"] = json!("hostname");
        invalid.push(row);
        let mut row = host_row("op-desktop-pilot");
        row["resource"]["address"] = json!("10.0.0.2");
        invalid.push(row);
        let mut row = host_row("op-desktop-pilot");
        row["scope"] = json!("host");
        invalid.push(row);
        let mut row = host_row("op-desktop-pilot");
        row["capability"] = json!("cap.service.lifecycle.run@v1");
        invalid.push(row);
        for revision in [json!(0), json!(-1), json!("4"), json!(1.5)] {
            let mut row = host_row("op-desktop-pilot");
            row["binding_revision"] = revision;
            invalid.push(row);
        }
        for (start, end) in [(200, 200), (201, 200), (-1, 200), (100, -1)] {
            let mut row = host_row("op-desktop-pilot");
            row["not_before"] = json!(start);
            row["expires_at"] = json!(end);
            invalid.push(row);
        }
        invalid.push(json!({
            "capability": INSTALLATION_GOVERNANCE_READ,
            "resource": {"kind": "installation_unit", "installation_id": INSTALLATION,
                         "unit": INSTALLATION_PILOT_UNIT},
            "binding_revision": 1, "not_before": 0, "expires_at": 1
        }));
        invalid.push(json!({
            "capability": "cap.linux.desktop.service.start@v1",
            "resource": {"kind": "installation_unit", "installation_id": INSTALLATION,
                         "unit": "sshd.service"},
            "binding_revision": 1, "not_before": 0, "expires_at": 1
        }));
        invalid.push(json!({
            "capability": "cap.linux.desktop.service.start@v1",
            "resource": {"kind": "installation_guard", "installation_id": INSTALLATION},
            "binding_revision": 1, "not_before": 0, "expires_at": 1
        }));
        for row in invalid {
            assert!(!valid(&document(json!([row.clone()]))), "{row}");
        }
        let mut installation = Vec::new();
        installation.push(json!({
            "capability": INSTALLATION_GOVERNANCE_READ,
            "resource": {"kind": "installation_guard", "installation_id": INSTALLATION},
            "binding_revision": 1, "not_before": 0, "expires_at": 1
        }));
        for capability in INSTALLATION_UNIT_CAPABILITIES {
            installation.push(json!({
                "capability": capability,
                "resource": {"kind": "installation_unit", "installation_id": INSTALLATION,
                             "unit": INSTALLATION_PILOT_UNIT},
                "binding_revision": 1, "not_before": 0, "expires_at": 1
            }));
        }
        assert!(valid(&document(json!(installation))));
    }

    #[test]
    fn a_resource_admits_only_with_its_capability_revision_and_interval() {
        let document = document(json!([host_row("op-desktop-pilot")]));
        let grants = effective_grants_for_principal(&document, DEMO);
        let pilot = host("op-desktop-pilot");
        assert!(grants.admits_resource(HOST_SERVICE_ACCESS, &pilot, 4, 100));
        assert!(grants.admits_resource(HOST_SERVICE_ACCESS, &pilot, 4, 199));
        // Interval bounds: start inclusive, end exclusive.
        assert!(!grants.admits_resource(HOST_SERVICE_ACCESS, &pilot, 4, 99));
        assert!(!grants.admits_resource(HOST_SERVICE_ACCESS, &pilot, 4, 200));
        assert!(!grants.admits_resource(HOST_SERVICE_ACCESS, &pilot, 5, 150));
        assert!(!grants.admits_resource(HOST_SERVICE_ACCESS, &host("op-web"), 4, 150));
        // A method grant is no resource row, and a row adds no capability.
        assert!(!grants.admits_resource("cap.service.lifecycle.inspect@v1", &pilot, 4, 150));
        let mut without_capability = document.clone();
        without_capability[DEMO]["capabilities"] = json!(["cap.service.lifecycle.inspect@v1"]);
        let grants = effective_grants_for_principal(&without_capability, DEMO);
        assert!(!grants.admits_resource(HOST_SERVICE_ACCESS, &pilot, 4, 150));
        assert!(!grants.capabilities.contains(HOST_SERVICE_ACCESS));
        // Another principal holding the capability string has no row.
        let other = effective_grants_for_principal(&document, OTHER);
        assert!(!other.admits_resource(HOST_SERVICE_ACCESS, &pilot, 4, 150));
    }

    #[test]
    fn an_expired_row_does_not_invalidate_unrelated_principals_but_a_broken_one_does() {
        let mut expired = host_row("op-desktop-pilot");
        expired["not_before"] = json!(0);
        expired["expires_at"] = json!(1);
        let document = document(json!([expired]));
        assert!(valid(&document));
        assert!(effective_grants_for_principal(&document, OTHER).capabilities.contains(HOST_SERVICE_ACCESS));
        let mut broken = document.clone();
        broken[DEMO]["resource_grants"][0]["resource"]["kind"] = json!("anything");
        assert!(effective_grants_for_principal(&broken, OTHER).capabilities.is_empty());
        assert!(capabilities_for_principal(&broken, OTHER).is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::{capabilities_for_principal, chatbot_owner, validate_grant_document};

    #[test]
    fn chatbot_ownership_is_unique_and_adds_no_ambient_capabilities() {
        const HUMAN: &str = "11111111-1111-4111-8111-111111111111";
        const CHATBOT: &str = "22222222-2222-4222-8222-222222222222";
        const OTHER: &str = "33333333-3333-4333-8333-333333333333";
        let mut document = serde_json::json!({
            (HUMAN): {"capabilities": [], "owned_chatbot_principal_id": CHATBOT},
            (CHATBOT): {"capabilities": []}
        });
        assert_eq!(chatbot_owner(&document), Ok(Some((HUMAN, CHATBOT))));
        assert!(capabilities_for_principal(&document, HUMAN).is_empty());

        document[OTHER] =
            serde_json::json!({"capabilities": [], "owned_chatbot_principal_id": CHATBOT});
        assert!(chatbot_owner(&document).is_err());
    }

    #[test]
    fn accepts_exact_principals_and_declared_groups() {
        assert!(validate_grant_document(
            br#"{"$GUEST":{"capabilities":["read"]},"person":{"groups":["$GUEST"],"capabilities":["write"]}}"#
        )
        .is_ok());
    }

    #[test]
    fn rejects_prohibited_keys_and_missing_groups() {
        for invalid in [
            br#"{"*":{"capabilities":[]}}"#.as_slice(),
            br#"{"$UNKNOWN":{"capabilities":[]}}"#.as_slice(),
            br#"{"person":{"groups":["$GUEST"],"capabilities":[]}}"#.as_slice(),
            br#"{"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef":{"capabilities":[]}}"#.as_slice(),
        ] {
            assert!(validate_grant_document(invalid).is_err());
        }
    }

    #[test]
    fn grants_only_exact_principals_from_a_valid_complete_document() {
        let mut document = serde_json::json!({
            "$GUEST": {"capabilities": ["read"]},
            "person": {"groups": ["$GUEST"], "capabilities": ["write"]}
        });
        let grants = capabilities_for_principal(&document, "person");
        assert_eq!(grants.len(), 2);
        assert!(grants.contains("read") && grants.contains("write"));
        assert!(capabilities_for_principal(&document, "$GUEST").is_empty());
        assert!(capabilities_for_principal(&document, "other").is_empty());
        document["*"] = serde_json::json!({"capabilities": ["admin"]});
        assert!(capabilities_for_principal(&document, "person").is_empty());
    }

    #[test]
    fn source_chatbot_executes_and_delegates() {
        // Temporary (owner, 2026-12-22): the control-plane chatbot executes
        // ($EXECUTION-AGENT) while the re-provisioned control plane is
        // repaired. Making no-execution active again is the last step; then
        // this asserts the chatbot lacks EXEC. $ROOT never carries it.
        const EXEC: &str = "cap.service.identity-sled.container.exec@v1";
        let bytes = include_bytes!("../../../deploy/security/capability-grants.json");
        assert!(validate_grant_document(bytes).is_ok());
        let document: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        assert!(
            !document["$ROOT"]["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|capability| capability.as_str() == Some(EXEC))
        );
        let (_, principal) = chatbot_owner(&document).unwrap().unwrap();
        let grants = capabilities_for_principal(&document, principal);
        assert!(grants.contains(EXEC));
        for capability in [
            "cap.service.execution-delegation.manage@v1",
            "cap.service.execution-delegation.read@v1",
            "cap.service.execution-delegation.resolve@v1",
        ] {
            assert!(grants.contains(capability));
        }
    }
}

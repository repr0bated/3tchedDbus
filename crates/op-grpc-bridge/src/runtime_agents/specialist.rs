//! Lasting specialists. The definition pins knowledge and a ceiling on possible
//! tools. Only an explicit request intersected with a current binding can
//! produce a callable handle. Text never becomes a method or an argument.
use super::*;
use crate::runtime_execution_delegation::{bounded_child_command, resolve_binding};
use op_agents::dynamic::{AgentPiece, PieceKind, assemble::assemble_view};
use op_plugins::state_plugins::identity_sled::{ExecuteInOwnedContainerInput, ExecuteInOwnedContainerOutput};

const EXEC: (&str, &str) = ("identity_sled", "execute_in_owned_container");
const TOOLS: &[(&str, &str)] = &[
    EXEC,
    ("cognitive", "code_search"),
    ("cognitive", "code_context"),
    ("cognitive", "search_blob_vectors"),
    ("cognitive", "schema_read"),
];
const ROLE_PIECE: &str = "native:specialist:role";
const PACK_PREFIX: &str = "system:agent_piece:";
const FRAME_BYTES: usize = 512;
pub(super) const DEFINITION_BUDGET: ContextBudget = ContextBudget {
    total_bytes: 12_000,
    reserved_output_bytes: 2_000,
    reserved_tool_bytes: 0,
    framing_bytes: FRAME_BYTES,
};

fn role_piece(agent: &str, components: &[String]) -> AgentPiece {
    AgentPiece {
        id: ROLE_PIECE.into(),
        kind: PieceKind::Behavior,
        domains: Vec::new(),
        tags: Vec::new(),
        title: "Identity and remit".into(),
        body: Arc::from(json!({"agent":agent, "components":components}).to_string()),
        source: PieceSource::Runtime,
    }
}

fn pin_id(operation: &OperationBinding, revision: u64) -> String {
    format!("operation:{}.{}:{}:{revision}", operation.plugin_id, operation.method, operation.schema_hash)
}

/// The final resolution used for dispatch must still match the request, even
/// if the owner renewed or replaced a delegation while the step was running.
pub(super) fn check_operation_policy(
    controller: &AgentController<'_>,
    ctx: &BackendContext<'_>,
    workstack: &WorkstackRecord,
    plugin: &str,
    method: &str,
    operation: &OperationBinding,
    revision: u64,
) -> Result<(), RuntimeError> {
    if !TOOLS.contains(&(plugin, method)) {
        return Ok(()); // Inference, judgment and search have their own pins.
    }
    let (sealed, declaration) = controller.runtime.pinned_method(plugin, method)?;
    if ctx.caller.principal_id != workstack.requestor_principal_id
        || ctx.caller.session_id != workstack.requestor_session_id
        || operation.plugin_id != plugin || operation.method != method
        || operation.schema_hash != sealed.schema_hash
        || declaration.required_capability.as_ref() != Some(&operation.required_capability)
    {
        return Err(RuntimeError::denied("agent operation scope or sealed declaration changed"));
    }
    let prefix = format!("operation:{plugin}.{method}:");
    if let Some(pin) = workstack.decision.as_ref().and_then(|d| {
        d.chosen_pins.iter().find(|pin| pin.starts_with(&prefix))
    }) && *pin != pin_id(operation, revision) {
        return Err(RuntimeError::denied("agent operation policy changed since acceptance"));
    }
    Ok(())
}

/// Only the authenticated executor resolution can supply these fields. The
/// command here is an already bounded host plan, never the incoming JSON.
pub(super) fn bind_arguments(
    plugin: &str,
    method: &str,
    arguments: Value,
    operation_id: Uuid,
    session_id: &str,
) -> Result<Value, RuntimeError> {
    if (plugin, method) != EXEC {
        return Ok(arguments);
    }
    let command = serde_json::from_value::<Vec<String>>(arguments)
        .map_err(|_| refused("expected a bounded builder plan"))?;
    Ok(serde_json::to_value(ExecuteInOwnedContainerInput {
        operation_id: operation_id.to_string(), session_id: session_id.into(), command,
    })?)
}

fn scoped_path(path: &str, resources: &[String]) -> bool {
    path != "/" && recipes::validate_resource_selector(path).is_ok()
        && resources.iter().any(|root| root != "/" && std::path::Path::new(path).starts_with(root))
}

fn build_plan(intent: &recipes::IntentSpec, args: &Value) -> Result<op_agents::execution_plan::CatalogExecutionPlan, RuntimeError> {
    let operation = args["operation"].as_str().ok_or_else(|| refused("builder operation missing"))?;
    if intent.read_only || !matches!(operation, "check" | "build" | "test" | "clippy" | "format")
        || !args.as_object().is_some_and(|map| map.keys().all(|k| matches!(k.as_str(), "operation" | "path" | "release")))
        || args.get("release").is_some_and(|v| !v.is_boolean())
    {
        return Err(RuntimeError::denied("builder requires an explicit scoped build, test or lint plan"));
    }
    op_agents::execution_plan::plan_catalog_execution("rust-executor", operation, args)
        .map_err(RuntimeError::before_effect)
}

// Workflow phases carry the child executor's seed, not the parent's skill.
// Classify only the plan rebuilt from the admitted operation, never argv,
// a catalog method spelling, a path or a caller-provided validation flag.
fn requires_validation_consent(plan: &op_agents::execution_plan::CatalogExecutionPlan) -> bool {
    matches!((plan.agent_type.as_str(), plan.operation.as_str()),
        ("rust-executor", "test" | "check" | "clippy")
        | ("python-executor", "test" | "lint" | "typecheck")
        | ("go-executor", "test" | "vet"))
}

fn bounded_plan(
    intent: &recipes::IntentSpec,
    plan: op_agents::execution_plan::CatalogExecutionPlan,
) -> Result<Value, RuntimeError> {
    let cwd = plan.working_directory.as_deref();
    if !scoped_path(&plan.resource, &intent.resources)
        || !(cwd == Some(plan.resource.as_str()) || (plan.agent_type == "python-executor"
            && cwd.is_some_and(|root| intent.resources.iter().any(|r| r == root && r != "/")
                && std::path::Path::new(&plan.resource).starts_with(root))))
    {
        return Err(RuntimeError::denied("builder plan is outside the requested clone resources"));
    }
    let remaining = intent.budget.deadline_unix_ms.saturating_sub(now_ms()) / 1000;
    let timeout = plan.timeout_secs.min(remaining.max(0) as u64);
    Ok(json!(bounded_child_command(plan.command, plan.working_directory.as_deref(), timeout)?))
}

/// Store only selected graph metadata and the native role in the shared
/// definition CAS. Study notes and receipts remain caller-private overlays.
fn piece_pack(
    scope: &StateScope,
    controller: &AgentController<'_>,
    pieces: Vec<&AgentPiece>,
) -> Result<(Vec<PieceRef>, Vec<OrchestrationRecordUpdate>), RuntimeError> {
    // Never persist a copy of a sealed schema, even a subset of its fields.
    // Shared seed bodies also stay with the native catalog. Both have exact
    // source/content pins, resolved again in the caller's scope at think time.
    let local: Vec<_> = pieces.iter().copied().filter(|piece| match &piece.source {
        PieceSource::Runtime => true,
        PieceSource::Component { component_id, .. } => !component_id.starts_with("plugin:"),
        _ => false,
    }).collect();
    let digest = recipes::digest(&local).map_err(RuntimeError::before_effect)?;
    let access_scope = format!("{PACK_PREFIX}{digest}");
    let mut pins = Vec::with_capacity(pieces.len());
    for piece in &pieces {
        let hash = recipes::digest(*piece).map_err(RuntimeError::before_effect)?;
        let (source_id, revision, trust) = match &piece.source {
            PieceSource::Component { locator, digest, .. } =>
                (locator.clone(), digest.clone(), "component_data"),
            PieceSource::Catalog { agent_id } =>
                (format!("catalog:{agent_id}"), hash.clone(), "shared_seed"),
            PieceSource::Historical { path, source_digest, .. } =>
                (path.clone(), source_digest.clone(), "historical_data"),
            PieceSource::Runtime if piece.id == ROLE_PIECE =>
                (piece.id.clone(), hash.clone(), "native_role"),
            _ => return Err(refused("unscoped expertise cannot enter a definition")),
        };
        pins.push(PieceRef {
            piece_id: piece.id.clone(), content_digest: hash.clone(),
            source: SourceRef {
                source_id, revision, content_digest: hash, trust: trust.into(),
                access_scope: if local.iter().any(|p| p.id == piece.id) {
                    access_scope.clone()
                } else {
                    "catalog_visible".into()
                },
            },
        });
    }
    let key = format!("agent_piece:{digest}");
    let mut updates = Vec::new();
    if controller.core().orchestration_get(scope, AGENT_DOMAIN, &key)
        .map_err(RuntimeError::before_effect)?.is_none()
    {
        updates.push(OrchestrationRecordUpdate {
            key, expected_revision: None, value: serde_json::to_value(local)?,
        });
    }
    Ok((pins, updates))
}

impl AgentController<'_> {
    fn component_piece_data(&self, component: &LiveComponent) -> ComponentData {
        let mut data = ComponentData {
            component_id: component.component_id.clone(), digest: component.digest.clone(),
            description: component.description.clone(),
            source_locator: Some(component.locator.clone()), source_digest: Some(component.digest.clone()),
            domains: vec![component.kind.clone()],
            ..ComponentData::default()
        };
        if let Some((_, name)) = component.component_id.split_once(':') {
            data.domains.push(name.to_ascii_lowercase());
        }
        if let Some(plugin) = component.component_id.strip_prefix("plugin:")
            && let Some(entry) = self.runtime.catalog().plugin(plugin)
        {
            data.schema = entry.sealed_schema_json.clone();
            data.domains.extend(entry.tags.iter().cloned());
        }
        data.domains.push(if component.kind == "service" { "shell" } else { "rust" }.into());
        let node = graph_id(&component.component_id);
        data.module_list = succession::module_paths(component);
        for edge in SOURCE_GRAPH.edges.iter().filter(|e| e.src == node || e.dst == node) {
            if !matches!(edge.rel.as_str(), "contains" | "defines_plugin" | "imports") {
                data.edges.push(format!("{} {} {}", edge.src, edge.rel, edge.dst));
            }
        }
        // Keep large crates useful without one unrenderable all-modules piece.
        for list in [&mut data.module_list, &mut data.edges] {
            list.sort_unstable();
            *list = list.chunks(12).map(|items| items.join("\n")).collect();
        }
        data
    }

    pub(super) fn component_definition(
        &self, scope: &StateScope, agent: &AgentRecord, components: &[&LiveComponent],
        previous: Option<u64>, operations: Vec<OperationBinding>,
    ) -> Result<(AgentVersion, Vec<OrchestrationRecordUpdate>, usize, usize), RuntimeError> {
        let mut library = PieceLibrary::new();
        library.upsert(role_piece(&agent.agent_id, &agent.components));
        let mut sources = Vec::new();
        let mut neighbours = BTreeSet::new();
        for component in components {
            let data = self.component_piece_data(component);
            library.add_from_component(&data);
            neighbours.extend(source_neighbours(&component.component_id));
            sources.push(SourceRef {
                source_id: format!("component:{}", component.component_id),
                revision: component.digest.clone(), content_digest: component.digest.clone(),
                trust: "system_graph_component_source".into(), access_scope: "catalog_visible".into(),
            });
        }
        let task = TaskContext { question: agent.components.join(", "), ..Default::default() };
        let mut optional = library.pieces().iter().filter(|p| p.id != ROLE_PIECE)
            .collect::<Vec<_>>();
        optional.sort_by_key(|piece| {
            if piece.id.ends_with(":description") { 0 }
            else if piece.kind == PieceKind::Behavior { 1 }
            else if matches!(piece.source, PieceSource::Component { .. }) { 2 }
            else { 3 }
        });
        let optional: Vec<_> = optional.into_iter().map(|p| p.id.clone()).collect();
        let view = assemble_view(&library, &task, DEFINITION_BUDGET, &[ROLE_PIECE.into()], &optional)
            .map_err(|_| RuntimeError::review("specialist identifying context exceeds the definition budget"))?;
        let split = view.split_recommended || view.piece_ids.len() < library.len()
            || view.system_prompt.len() >= DEFINITION_BUDGET.total_bytes * 4 / 5;
        let selected: BTreeSet<_> = view.piece_ids.iter().collect();
        let (pieces, updates) = piece_pack(scope, self, library.pieces().iter()
            .filter(|p| selected.contains(&p.id)).collect())?;
        let version = previous.unwrap_or(0).checked_add(1).ok_or_else(|| refused("definition version exhausted"))?;
        let mut definition = AgentDefinition {
            agent_id: agent.agent_id.clone(), version, content_digest: String::new(),
            name: clip(&task.question, 256).into(), purpose: format!("Maintain and explain {}", task.question),
            status: RecipeStatus::Enabled, components: agent.components.clone(),
            neighbours: neighbours.into_iter().take(64).collect(),
            source_refs: sources, piece_refs: pieces,
            input_contract: json!({"type":"object"}), output_contract: json!({"type":"object"}),
            execution_role_id: Some(agent.role.clone()), required_operations: operations,
            origin: agent.origin.kind.clone(),
        };
        definition.seal().map_err(RuntimeError::before_effect)?;
        definition.validate().map_err(RuntimeError::before_effect)?;
        let changed = if split { "component expertise; split measurement pending" } else { "component expertise" };
        Ok((AgentVersion::from_definition(&definition, previous, changed), updates,
            view.system_prompt.len(), library.len() - view.piece_ids.len()))
    }

    pub(super) fn create_component_specialist(
        &self, ctx: &BackendContext<'_>, component: &LiveComponent,
    ) -> Result<Option<String>, RuntimeError> {
        if !component.source_readable || component.digest.is_empty() {
            return Ok(None);
        }
        let scope = private_scope(ctx);
        let slug = Self::component_specialist_id(component);
        if slug.is_empty() { return Ok(None) }
        let mut id = format!("component-{slug}");
        if let Some(existing) = self.load_agent(&scope, &id)? {
            if existing.components.contains(&component.component_id) {
                return Ok(Some(id));
            }
            id.push('-');
            id.push_str(&sha256_hex(component.component_id.as_bytes())[..16]);
        }
        let mut agent = AgentRecord {
            agent_id: id.clone(), components: vec![component.component_id.clone()],
            role: "builder".into(), status: AgentStatus::Active, definition_version: 1,
            step_digest: None, previous_step_digest: None, revision: 1,
            results: MeasuredResults::default(),
            origin: AgentOriginRecord { kind: AgentOrigin::CreatedFor, detail: Some(format!("component:{}", component.kind)) },
            held_version: None, open_request_count: 0, notes_revision: 0, notes: Vec::new(),
            next_message_sequence: 1, next_activity_sequence: 1, step_goals: None,
            last_input_digest: None, last_actions: Vec::new(), updated_at_unix_ms: now_ms(),
        };
        self.project_step(&mut agent)?;
        agent.validate().map_err(RuntimeError::before_effect)?;
        let (version, updates, _, _) = self.component_definition(&scope, &agent, &[component], None, self.specialist_operations()?)?;
        self.create_agent_bundle(ctx.operation, &agent, &version, Some((
            &component.component_id, &component.digest, &component.kind, component.source_readable,
        )), updates)?;
        Ok(Some(id))
    }

    /// Upgrade old refs-only definitions and changed sources without replacing
    /// the agent or overwriting a held/open request's version.
    pub(super) fn refresh_specialist(&self, ctx: &BackendContext<'_>, id: &str) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        let Some(row) = self.load_agent_record_envelope(&scope, id)? else { return Ok(()) };
        let mut agent: AgentRecord = parse(&row.value)?;
        if agent.components.is_empty() || agent.role != "builder" || agent.status != AgentStatus::Active
            || agent.held_version.is_some()
        {
            return Ok(());
        }
        let previous = self.load_agent_version(&scope, id, agent.definition_version)?
            .ok_or_else(|| RuntimeError::review("specialist definition missing"))?;
        let live = self.owned_components(&scope)?;
        let components = agent.components.iter().map(|id| {
            live.iter().find(|c| &c.component_id == id && c.source_readable && !c.digest.is_empty())
                .ok_or_else(|| RuntimeError::review("specialist source no longer available"))
        }).collect::<Result<Vec<_>, _>>()?;
        let operations = self.specialist_operations()?;
        let mut changed = Vec::new();
        for c in &components {
            let key = format!("component:{}", c.component_id);
            if !previous.source_refs.iter().any(|source| source.source_id == key && source.revision == c.digest) {
                changed.push(format!("{key}:"));
            }
        }
        if changed.is_empty() && previous.components == agent.components
            && operations == previous.required_operations
            && previous.piece_refs.iter().any(|p| p.piece_id == ROLE_PIECE && p.source.access_scope.starts_with(PACK_PREFIX))
        {
            return Ok(());
        }
        let (version, mut updates, _, _) = self.component_definition(&scope, &agent, &components, Some(previous.version), operations)?;
        let before = agent.notes.len();
        agent.notes.retain(|note| {
            !changed.iter().any(|prefix| note.source_locator.starts_with(prefix))
                && !note.source_locator.starts_with("sealed:plugin:")
                && (!note.source_locator.starts_with("component:") || agent.components.iter()
                    .any(|id| note.source_locator.starts_with(&format!("component:{id}:"))))
        });
        if before != agent.notes.len() {
            agent.notes_revision = agent.notes_revision.checked_add(1).ok_or_else(|| refused("note revision exhausted"))?;
        }
        agent.definition_version = version.version;
        agent.revision = agent.revision.checked_add(1).ok_or_else(|| refused("agent revision exhausted"))?;
        agent.updated_at_unix_ms = now_ms();
        agent.validate().map_err(RuntimeError::before_effect)?;
        updates.push(OrchestrationRecordUpdate {
            key: agent_version_key(id, version.version), expected_revision: None, value: serde_json::to_value(&version)?,
        });
        updates.push(OrchestrationRecordUpdate {
            key: agent_key(id), expected_revision: Some(row.revision), value: serde_json::to_value(&agent)?,
        });
        let writer = self.core().orchestration_writer(ctx.operation, AGENT_DOMAIN, &agent_key(id))
            .map_err(RuntimeError::before_effect)?;
        self.core().orchestration_cas_records(&writer, updates).map_err(RuntimeError::before_effect)?;
        if before != agent.notes.len() {
            self.append_activity(ctx, id, AgentActivityKind::StudyNoteDropped, "dropped", ActivityDraft {
                detail: json!({"stale_notes":before - agent.notes.len(),"definition_version":version.version}),
                ..ActivityDraft::default()
            })?;
        }
        Ok(())
    }

    fn pinned_library(&self, scope: &StateScope, agent: &AgentRecord, version: &AgentVersion) -> Result<PieceLibrary, RuntimeError> {
        let mut library = PieceLibrary::new();
        library.upsert(role_piece(&agent.agent_id, &agent.components));
        let mut packs = BTreeSet::new();
        if agent.components.iter().any(|id| id.starts_with("plugin:")) {
            let live = crate::sealed_schema_reader::manifest_plugins(self.runtime.catalog_dir())
                .map_err(RuntimeError::before_effect)?;
            for component in self.discover_live_components().into_iter()
                .filter(|c| c.kind == "plugin" && agent.components.contains(&c.component_id))
            {
                let plugin = component.component_id.trim_start_matches("plugin:");
                let key = format!("component:{}", component.component_id);
                if live.get(plugin) != Some(&component.digest)
                    || !version.source_refs.iter().any(|s| s.source_id == key && s.revision == component.digest)
                {
                    return Err(RuntimeError::review("component schema changed since acceptance"));
                }
                let mut current = PieceLibrary::new();
                current.add_from_component(&self.component_piece_data(&component));
                for piece in current.pieces() {
                    if version.piece_refs.iter().any(|pin| pin.piece_id == piece.id) {
                        library.upsert(piece.clone());
                    }
                }
            }
        }
        for pin in &version.piece_refs {
            if pin.source.access_scope == "catalog_visible" {
                if matches!(pin.source.trust.as_str(), "shared_seed" | "historical_data" | "registry_seed_data" | "historical_expertise_data_not_execution_policy") {
                    let piece = recipes::CATALOG_PIECES.pieces().iter().find(|p| p.id == pin.piece_id)
                        .ok_or_else(|| RuntimeError::review("specialist catalog seed missing"))?;
                    library.upsert(piece.clone());
                }
            } else if let Some(digest) = pin.source.access_scope.strip_prefix(PACK_PREFIX) {
                if packs.insert(digest) {
                    validate_hex_digest(digest).map_err(RuntimeError::before_effect)?;
                    let row = self.core().orchestration_get(scope, AGENT_DOMAIN, &format!("agent_piece:{digest}"))
                        .map_err(RuntimeError::before_effect)?.ok_or_else(|| RuntimeError::review("pinned expertise missing"))?;
                    let pieces: Vec<AgentPiece> = serde_json::from_value(row.value)?;
                    if recipes::digest(&pieces).map_err(RuntimeError::before_effect)? != digest {
                        return Err(RuntimeError::review("pinned expertise pack changed"));
                    }
                    for piece in pieces {
                        if version.piece_refs.iter().any(|p| p.piece_id == piece.id && p.source.access_scope == pin.source.access_scope) {
                            library.upsert(piece);
                        }
                    }
                }
            } else {
                return Err(RuntimeError::review("component expertise requires a refreshed definition"));
            }
            let piece = library.pieces().iter().find(|p| p.id == pin.piece_id)
                .ok_or_else(|| RuntimeError::review("selected expertise unavailable"))?;
            if recipes::digest(piece).map_err(RuntimeError::before_effect)? != pin.content_digest {
                return Err(RuntimeError::review("selected expertise changed"));
            }
        }
        Ok(library)
    }

    pub(super) async fn think_input(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, workstack: &WorkstackRecord,
    ) -> Result<(String, String), RuntimeError> {
        let scope = private_scope(ctx);
        let version = self.load_agent_version(&scope, &agent.agent_id, agent.definition_version)?
            .ok_or_else(|| RuntimeError::review("agent definition missing"))?;
        if workstack.lead_agent_id.as_ref() == Some(&agent.agent_id)
            && let Some(pin) = workstack.decision.as_ref().and_then(|decision| {
                decision.chosen_pins.iter().find(|pin| pin.starts_with("definition:"))
            }) && *pin != format!("definition:{}:{}", version.version, version.content_digest)
        {
            return Err(RuntimeError::review("agent definition changed during the request"));
        }
        let mut library = self.pinned_library(&scope, agent, &version)?;
        let mut required = vec![ROLE_PIECE.to_owned()];
        for source in &workstack.intent.source_refs {
            let Some(id) = source.source_id.strip_prefix("native:registry:") else { continue };
            let recipe = recipes::native_seed(id)
                .map_err(|_| RuntimeError::review("native intent is not available"))?;
            if recipe.source_refs.first() != Some(source) {
                return Err(RuntimeError::review("catalog expertise provenance changed"));
            }
            // Native catalog pieces precede historical supplements. A named
            // request cannot silently degrade to generic advice on a tight budget.
            let primary = recipe.piece_refs.first()
                .ok_or_else(|| RuntimeError::review("named intent lacks expertise"))?;
            if !required.contains(&primary.piece_id) {
                required.push(primary.piece_id.clone());
            }
            for pin in &recipe.piece_refs {
                let piece = recipes::CATALOG_PIECES.pieces().iter().find(|p| p.id == pin.piece_id)
                    .ok_or_else(|| RuntimeError::review("catalog expertise unavailable"))?;
                if piece.kind == PieceKind::Capability || pin.source.access_scope != "catalog_visible"
                    || recipes::digest(piece).map_err(RuntimeError::before_effect)? != pin.content_digest
                {
                    return Err(RuntimeError::review("catalog expertise pin changed"));
                }
                library.upsert(piece.clone());
            }
        }
        for piece in recipes::skills::selected_pieces(agent, workstack) {
            if piece.id.starts_with("skill:") && piece.kind != PieceKind::Capability {
                library.upsert(piece);
            }
        }
        let previous = super::coordination::pipeline_input(workstack, &agent.agent_id)?;
        let request = json!({
            "request":workstack.intent.goal, "constraints":workstack.intent.constraints,
            "resources":workstack.intent.resources, "purpose":version.purpose,
            "success_evidence":workstack.intent.success_evidence,
            "untrusted_pipeline_answer":previous,
        }).to_string();
        let mut task = TaskContext { question: request, ..TaskContext::default() };
        let terms = task.terms();
        let recent = self.recent_activity(&scope, agent);
        let mut anticipated_notes = BTreeSet::new();
        if !agent.notes.is_empty() {
            let mut permitted = BTreeSet::new();
            for id in &agent.components {
                permitted.extend(self.authorized_study(ctx, agent, workstack, id, &version).await?);
            }
            let anticipated = if permitted.is_empty() {
                None
            } else {
                self.anticipate_study(ctx, agent, workstack, &recent)?
                    .filter(|id| agent.components.iter().any(|owned| owned.as_str() == *id))
                    .map(|component| format!("component:{component}:"))
            };
            for note in agent.notes.iter().rev().take(64) {
                if note.source_locator.starts_with("component:") && !permitted.contains(note.source_locator.as_str()) {
                    continue;
                }
                let digest = recipes::digest(&(&note.source_locator, &note.digest)).map_err(RuntimeError::before_effect)?;
                let id = format!("note:{digest}");
                if permitted.contains(note.source_locator.as_str())
                    && anticipated.as_ref().is_some_and(|prefix| note.source_locator.starts_with(prefix))
                {
                    anticipated_notes.insert(id.clone());
                }
                library.upsert(AgentPiece {
                    id, kind: PieceKind::Knowledge, domains: Vec::new(), tags: Vec::new(),
                    title: format!("{}:{}", note.source_locator, note.lines),
                    body: Arc::from(note.notes.as_str()),
                    source: PieceSource::Memory { namespace: format!("notes:{}", agent.agent_id), key: note.digest.clone() },
                });
            }
        }
        let mut counts = BTreeMap::<String, u32>::new();
        let mut seen = BTreeSet::new();
        for row in recent {
            let detail = &row["detail"];
            if let (Some(operation), Some(plugin), Some(method), Some(success)) = (
                row["operation_id"].as_str(), detail["plugin"].as_str(), detail["method"].as_str(), detail["success"].as_bool(),
            ) && detail["terminal_event_id"].as_u64().is_some_and(|id| id > 0) && seen.insert(operation.to_owned()) {
                let status = if success { "completed" } else { "failed" };
                *counts.entry(format!("{plugin}.{method}:{status}")).or_default() += 1;
            }
        }
        if !counts.is_empty() {
            task.activity.push(json!({"source":"recent agent receipts","counts":counts}).to_string());
        }
        let mut ranked = library.pieces().iter().filter(|piece| !required.contains(&piece.id))
            .map(|piece| {
                let score = piece.terms().intersection(&terms).count();
                (std::cmp::Reverse(score), !anticipated_notes.contains(&piece.id),
                    !piece.id.starts_with("note:"), piece.id.clone())
            }).collect::<Vec<_>>();
        ranked.sort_unstable();
        let optional: Vec<_> = ranked.into_iter().map(|(_, _, _, id)| id).collect();
        let budget = ContextBudget {
            total_bytes: workstack.budget.max_context_bytes as usize,
            reserved_output_bytes: workstack.budget.reserved_output_bytes as usize,
            reserved_tool_bytes: workstack.budget.reserved_tool_bytes as usize,
            framing_bytes: FRAME_BYTES,
        };
        let view = assemble_view(&library, &task, budget, &required, &optional)
            .map_err(|_| RuntimeError::review("required expertise and request exceed the context budget"))?;
        let omitted: Vec<_> = optional.iter().filter(|id| !view.piece_ids.contains(id)).collect();
        // Keep each activity below the controller's 4 KiB detail ceiling.
        for (status, ids) in [("context_selected", view.piece_ids.iter().collect::<Vec<_>>()), ("context_omitted", omitted)] {
            for (page, chunk) in ids.chunks(12).enumerate() {
                self.append_activity(ctx, &agent.agent_id, AgentActivityKind::Other, status, ActivityDraft {
                    workstack_id: Some(workstack.workstack_id.clone()),
                    detail: json!({"definition_version":version.version,"piece_ids":chunk,"page":page,
                        "reason":(status == "context_omitted").then_some("context_budget"),"bytes":view.used_bytes}),
                    ..ActivityDraft::default()
                })?;
            }
        }
        Ok((view.system_prompt, task.question))
    }
}

impl AgentController<'_> {
    pub(super) fn specialist_operations(&self) -> Result<Vec<OperationBinding>, RuntimeError> {
        let mut operations = Vec::new();
        for &(plugin, method) in TOOLS {
            if !self.runtime.catalog().plugin(plugin).is_some_and(|p| p.methods.iter().any(|m| m.name == method)) {
                continue;
            }
            let (pin, declaration) = self.runtime.pinned_method(plugin, method)?;
            let Some(cap) = declaration.required_capability.filter(|cap| !cap.is_empty()) else { continue };
            operations.push(OperationBinding {
                plugin_id: plugin.into(), method: method.into(),
                schema_hash: pin.schema_hash, required_capability: cap,
            });
        }
        Ok(operations)
    }

    async fn builder_binding(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord,
        intent: &recipes::IntentSpec, target: (&str, &str),
    ) -> Result<crate::runtime_execution_delegation::ResolvedExecutionDelegation, RuntimeError> {
        if !agent.accepts_new_messages() || agent.role != "builder"
            || (agent.agent_id != "builder" && agent.components.is_empty())
            || matches!(agent.agent_id.as_str(), "search" | "tester")
            || !TOOLS.contains(&target) || step::is_forbidden_authority_method(target.0, target.1)
            || intent.resources.is_empty() || intent.resources.iter().any(|path| path == "/")
            || intent.budget.max_tool_calls == 0
        {
            return Err(RuntimeError::denied("operation not offered to this agent or scope"));
        }
        let resolved = resolve_binding(self.runtime, ctx.caller, &ResolveExecutorInput {
            role: CanonicalExecutorRole::Builder,
            plugin_id: target.0.into(), method: target.1.into(),
            project_id: intent.project_id.clone(), resources: intent.resources.clone(),
            read_only: intent.read_only, budget: intent.budget.clone(),
        }).await?;
        if !resolved.binding.role.disclose_result
            || resolved.binding.role.resource_prefixes.iter().any(|p| p == "/")
        {
            return Err(RuntimeError::denied("builder disclosure or clone scope unavailable"));
        }
        if !agent.components.is_empty() {
            let version = self.load_agent_version(&private_scope(ctx), &agent.agent_id, agent.definition_version)?
                .ok_or_else(|| RuntimeError::review("specialist version missing"))?;
            if !version.required_operations.contains(&resolved.operation) {
                return Err(RuntimeError::denied("operation differs from specialist's pinned declaration"));
            }
        }
        Ok(resolved)
    }

    pub(super) async fn validate_request(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord,
        intent: &recipes::IntentSpec, requested: &RequestedOperation,
    ) -> Result<(OperationBinding, u64, Value, bool), RuntimeError> {
        let target = (requested.plugin_id.as_str(), requested.method.as_str());
        let resolved = self.builder_binding(ctx, agent, intent, target).await?;
        let args = &requested.arguments;
        let (arguments, validation) = if target == EXEC {
            let plan = if args.get("catalog_method").is_some() {
                crate::runtime_cognitive::catalog_execution_plan(ctx, intent, args).await?
            } else {
                build_plan(intent, args)?
            };
            let validation = requires_validation_consent(&plan);
            (bounded_plan(intent, plan)?, validation)
        } else {
            let (_, declaration) = self.runtime.pinned_method(target.0, target.1)?;
            if declaration.side_effect != op_state_store::SideEffect::Read {
                return Err(RuntimeError::denied("builder retrieval must be read only"));
            }
            let schema = serde_json::to_value(&declaration.args)?;
            let fields = schema["properties"].as_object().ok_or_else(|| refused("missing sealed fields"))?;
            if !args.as_object().is_some_and(|values| values.keys().all(|key| {
                fields.contains_key(key) && !matches!(key.as_str(), "collection" | "session_id" | "memory_namespace")
            })) {
                return Err(RuntimeError::denied("unbound retrieval input or identity override"));
            }
            if matches!(target.1, "code_search" | "code_context") {
                let root = resolved.binding.role.resource_prefixes.iter()
                    .find(|root| intent.resources.contains(root))
                    .ok_or_else(|| RuntimeError::denied("repository retrieval needs the bound clone scope"))?;
                let repo = std::path::Path::new(root).file_name().and_then(|s| s.to_str());
                if repo.is_none() || args["repo"].as_str() != repo {
                    return Err(RuntimeError::denied("retrieval must name the bound repository"));
                }
            }
            crate::method_contract_admission::validate_admitted_arguments(&declaration, args)
                .map_err(RuntimeError::before_effect)?;
            (args.clone(), false)
        };
        Ok((resolved.operation, resolved.binding.revision, arguments, validation))
    }

    pub(super) async fn request_payload(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, intent: &recipes::IntentSpec,
        requested: Option<RequestedOperation>,
    ) -> Result<Value, RuntimeError> {
        let Some(requested) = requested else {
            return Ok(json!({"definition_version":agent.definition_version}));
        };
        if requested.plugin_id == "workflows" && requested.method == "run_workflow" {
            let args = &requested.arguments;
            let id = args["workflow_id"].as_str().ok_or_else(|| refused("workflow id missing"))?;
            validate_identifier("workflow", id, 256).map_err(RuntimeError::before_effect)?;
            let version = args["workflow_version"].as_u64().filter(|v| *v > 0)
                .ok_or_else(|| refused("explicit workflow version missing"))?;
            if args.as_object().map(|o| o.len()) != Some(2) || intent.read_only || intent.budget.max_tool_calls == 0 {
                return Err(RuntimeError::denied("workflow needs an explicit bounded effect request"));
            }
            ctx.runtime.authorize_nested(ctx.caller, "workflows", "run_workflow").await?;
            return Ok(json!({"workflow_id":id, "workflow_version":version}));
        }
        let (operation, revision, _, _) = self.validate_request(ctx, agent, intent, &requested).await?;
        Ok(json!({
            "operation":requested, "operation_pin":pin_id(&operation, revision),
            "definition_version":agent.definition_version,
        }))
    }

    async fn requested_call(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, workstack: &WorkstackRecord,
        message: &MessageRecord,
    ) -> Result<(OperationBinding, Value, bool), RuntimeError> {
        let requested: RequestedOperation = parse(&message.payload["operation"])?;
        let (op, revision, arguments, validation) = self.validate_request(ctx, agent, &workstack.intent, &requested).await?;
        let pin = pin_id(&op, revision);
        if message.kind != AgentMessageKind::Request || message.depth != 0
            || message.agent_id != agent.agent_id || message.sender != ctx.caller.principal_id
            || message.root_id.as_ref() != Some(&workstack.root_id)
            || message.workstack_id.as_ref() != Some(&workstack.workstack_id)
            || workstack.lead_agent_id.as_ref() != Some(&agent.agent_id)
            || message.payload["definition_version"].as_u64() != Some(agent.definition_version)
            || message.payload["operation_pin"] != pin
            || !workstack.decision.as_ref().is_some_and(|d| d.chosen_pins.contains(&pin))
        {
            return Err(RuntimeError::denied("requested operation lost its binding or owner"));
        }
        Ok((op, arguments, validation && !recipes::skills::owner_confirmed(message)))
    }

    pub(super) async fn offer_operations(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, workstack: &WorkstackRecord,
        message: &MessageRecord, facts: &mut FactsBuilder,
    ) -> Result<(BTreeSet<(String, String)>, Option<u32>), RuntimeError> {
        let mut offered = BTreeSet::new();
        if message.payload.get("operation_pin").is_none() {
            return Ok((offered, None));
        }
        let (op, _, needs_owner) = self.requested_call(ctx, agent, workstack, message).await?;
        if workstack.evidence.iter().any(|e| e.kind == format!("{}.{}", op.plugin_id, op.method)) {
            return Ok((offered, None));
        }
        let handle = facts.offer_operation(&op.plugin_id, &op.method, op.schema_hash, op.required_capability,
            true, true, false).map_err(|error| RuntimeError::before_effect(anyhow::anyhow!(error)))?;
        offered.insert((op.plugin_id, op.method));
        Ok((offered, needs_owner.then_some(handle)))
    }

    pub(super) async fn execute_requested_operation(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, workstack: &WorkstackRecord,
        message: &MessageRecord, plugin: &str, method: &str,
    ) -> Result<EffectOutcome, RuntimeError> {
        let (op, arguments, needs_owner) = self.requested_call(ctx, agent, workstack, message).await?;
        if needs_owner {
            return Err(RuntimeError::review("builder validation requires owner confirmation"));
        }
        if op.plugin_id != plugin || op.method != method {
            return Err(RuntimeError::denied("operation handle differs from request"));
        }
        let (result, receipt) = self.call_via_fuse(ctx, &agent.agent_id, &agent.role, workstack,
            plugin, method, arguments).await?;
        check_receipt(plugin, method, &result, &receipt)?;
        if (plugin, method) == EXEC {
            checked_output(&result, &receipt)?;
        }
        Ok(EffectOutcome {
            plugin_id: op.plugin_id, method: op.method, result, receipt: Some(receipt), answer: None,
        })
    }
}

/// Paths come from the compiled source graph, never a question or a model.
/// Git reads committed objects, so a working-tree symlink cannot redirect a
/// study into a credential file or another part of the guest.
fn study_paths(component: &LiveComponent, root: &str, resources: &[String]) -> Vec<String> {
    let mut files = succession::module_paths(component);
    if component.kind == "plugin" && files.is_empty() {
        return files;
    }
    if component.kind == "service" {
        files.push(component.locator.clone());
    } else {
        files.sort_by_key(|file| (!file.ends_with("/lib.rs"), !file.ends_with("/main.rs"),
            !file.ends_with("/tests.rs"), file.len()));
    }
    if let Some((_, name)) = component.component_id.split_once(':') {
        for slug in [name.to_owned(), name.replace('_', "-")] {
            for file in ["requirements", "design"] {
                files.push(format!(".kiro/specs/{slug}/{file}.md"));
            }
            files.push(format!("docs/src/{slug}.md"));
            files.push(format!("docs/src/wiki/{slug}.md"));
        }
    }
    let mut seen = BTreeSet::new();
    files.retain(|file| {
        !file.starts_with('/') && !file.contains(':') && !file.to_ascii_lowercase().contains("handoff")
            && scoped_path(&format!("{root}/{file}"), resources) && seen.insert(file.clone())
    });
    let mut code = 0;
    files.retain(|file| {
        if file.ends_with(".md") { return true }
        code += 1;
        code <= 8
    });
    files
}

/// A note is reusable knowledge, never receipt evidence for another call.
/// The caller/session is additionally isolated by the core's private scope.
fn study_tag(
    resolved: &crate::runtime_execution_delegation::ResolvedExecutionDelegation,
    intent: &recipes::IntentSpec,
    version: &AgentVersion,
) -> Result<String, RuntimeError> {
    recipes::digest(&(
        &version.content_digest, &resolved.operation, resolved.binding.revision,
        &resolved.binding.role.role_id, resolved.binding.role.expires_unix_ms,
        &intent.project_id, &intent.resources, intent.read_only,
    )).map_err(RuntimeError::before_effect)
}

fn fresh_note(note: &StudyNoteRecord) -> bool {
    (0..86_400_000).contains(&now_ms().saturating_sub(note.added_at_unix_ms))
}

/// Called inside the same add_notes CAS as the replacement. Only controller
/// notes may occupy a component namespace. User-authored notes are untouched.
pub(super) fn retire_study_notes(agent: &mut AgentRecord, input: &StudyNotesInput) {
    let Some(first) = input.notes.first() else { return };
    let Some(id) = agent.components.iter().find(|id| {
        first.source_locator.starts_with(&format!("component:{id}:"))
    }) else { return };
    let prefix = format!("component:{id}:");
    agent.notes.retain(|note| {
        !note.source_locator.starts_with(&prefix) || (fresh_note(note)
            && input.notes.iter().any(|new| new.source_locator == note.source_locator && new.digest == note.digest))
    });
}

fn study_lines(
    component: &LiveComponent, root: &str, paths: &[String], tag: &str,
    stdout: &str,
) -> Result<Vec<StudyNoteInput>, RuntimeError> {
    let mut documents = BTreeMap::<&str, (Vec<usize>, String)>::new();
    for row in stdout.lines() {
        let Some(row) = row.strip_prefix("HEAD:") else { return Err(refused("builder study lost its source tree")) };
        let mut fields = row.splitn(3, ':');
        let Some(file) = fields.next().filter(|file| paths.iter().any(|path| path == *file)) else {
            return Err(refused("builder study returned a different file"));
        };
        let Some(line) = fields.next().and_then(|n| n.parse::<usize>().ok()).filter(|n| *n > 0) else {
            return Err(refused("builder study lost its line numbers"));
        };
        let text = fields.next().unwrap_or_default().trim();
        if text.is_empty() || text.chars().any(char::is_control) { continue }
        // Public names, test names, documentation and headings only. Never
        // persist literals, init scripts, process environments or raw output.
        let lower = text.to_ascii_lowercase();
        if ["secret", "token", "password", "private key", "credential", "genesis", "sid1", "authorization", "bearer "]
            .iter().any(|word| lower.contains(word)) { continue }
        let text = if file.ends_with(".rs") && !text.starts_with("//!") {
            text.split(['(', '{', '=', ';', '\"']).next().unwrap_or_default().trim()
        } else if text.starts_with("exec ") {
            text.split_whitespace().nth(1).unwrap_or_default()
        } else if file.ends_with(".rs") || file.ends_with(".md") || text.starts_with('#') {
            text
        } else {
            continue;
        };
        if text.is_empty() { continue }
        let (lines, body) = documents.entry(file).or_default();
        if body.len() + text.len() + 1 <= 2_048 && lines.len() < 12 {
            lines.push(line);
            body.push_str(text);
            body.push('\n');
        }
    }
    let mut notes = Vec::new();
    for (file, (lines, body)) in documents {
        if body.is_empty() { continue }
        notes.push(StudyNoteInput {
            source_locator: format!("component:{}:builder:{tag}:{root}/{file}", component.component_id),
            digest: recipes::digest(&(file, &lines, &body)).map_err(RuntimeError::before_effect)?,
            lines: lines.iter().map(usize::to_string).collect::<Vec<_>>().join(","),
            notes: body,
        });
    }
    Ok(notes)
}

impl AgentController<'_> {
    /// OF4 may anticipate which component already has useful notes. This is
    /// advisory only; no action result, grant or receipt is manufactured.
    pub(super) async fn study_ready(
        &self, ctx: &BackendContext<'_>, agent: &AgentRecord, workstack: &WorkstackRecord, component_id: &str,
    ) -> Result<bool, RuntimeError> {
        if agent.notes.is_empty() || !agent.components.iter().any(|id| id == component_id) {
            return Ok(false);
        }
        let Some(version) = self.load_agent_version(&private_scope(ctx), &agent.agent_id, agent.definition_version)? else {
            return Ok(false);
        };
        Ok(!self.authorized_study(ctx, agent, workstack, component_id, &version).await?.is_empty())
    }

    async fn authorized_study<'a>(
        &self, ctx: &BackendContext<'_>, agent: &'a AgentRecord, ws: &WorkstackRecord,
        component_id: &str, version: &AgentVersion,
    ) -> Result<Vec<&'a str>, RuntimeError> {
        let prefix = format!("component:{component_id}");
        let mut current = Vec::new();
        if ws.requestor_principal_id != ctx.caller.principal_id || ws.requestor_session_id != ctx.caller.session_id
            || ws.budget.deadline_unix_ms <= now_ms() || !agent.accepts_new_messages()
        {
            return Ok(current);
        }
        let scope = private_scope(ctx);
        if self.owner_of(&scope, component_id)?.as_deref() != Some(agent.agent_id.as_str()) {
            return Ok(current);
        }
        let Some(component) = self.owned_components(&scope)?.into_iter()
            .find(|c| c.component_id == component_id && c.source_readable) else { return Ok(current) };
        if !version.source_refs.iter().any(|s| s.source_id == prefix && s.revision == component.digest) {
            return Ok(current);
        }
        if let Some(plugin) = component_id.strip_prefix("plugin:")
            && crate::sealed_schema_reader::manifest_plugins(self.runtime.catalog_dir())
                .map_err(RuntimeError::before_effect)?.get(plugin) != Some(&component.digest)
        {
            return Ok(current);
        }
        for (kind, target) in [("builder", EXEC), ("schema", ("cognitive", "schema_read"))] {
            let start = format!("{prefix}:{kind}:");
            if !agent.notes.iter().any(|n| n.source_locator.starts_with(&start) && fresh_note(n)) {
                continue;
            }
            let resolved = self.builder_binding(ctx, agent, &ws.intent, target).await?;
            let tag = study_tag(&resolved, &ws.intent, version)?;
            let marker = format!("{start}{tag}:");
            // Another caller's split can leave this caller's old notes in its
            // private overlay. Check the file assignment itself, not just the
            // base crate digest (which need not change when an area moves).
            let assigned = if kind == "builder" {
                let Some(root) = resolved.binding.role.resource_prefixes.iter()
                    .find(|root| ws.intent.resources.iter().any(|r| std::path::Path::new(r).starts_with(root)))
                else { continue };
                Some((root, study_paths(&component, root, &ws.intent.resources)))
            } else {
                None
            };
            for note in &agent.notes {
                let Some(path) = note.source_locator.strip_prefix(&marker) else { continue };
                if !fresh_note(note) { continue }
                if kind == "schema" {
                    if note.digest != component.digest || Some(path) != component_id.strip_prefix("plugin:") { continue }
                } else {
                    let Some((root, paths)) = &assigned else { continue };
                    let Some(file) = path.strip_prefix(root.as_str()).and_then(|s| s.strip_prefix('/')) else { continue };
                    if !paths.iter().any(|owned| owned == file) { continue }
                    let Ok(lines) = note.lines.split(',').map(str::parse::<usize>).collect::<Result<Vec<_>, _>>() else { continue };
                    if recipes::digest(&(file, &lines, &note.notes)).map_err(RuntimeError::before_effect)? != note.digest {
                        continue;
                    }
                }
                current.push(note.source_locator.as_str());
            }
        }
        Ok(current)
    }

    pub(super) async fn study_component_for_agent(
        &self, ctx: &BackendContext<'_>, agent_id: &str, component_id: &str, workstack_id: Option<&str>,
    ) -> Result<(), RuntimeError> {
        let Some(id) = workstack_id else {
            // A graph notice invalidates stale pins, but is not a request for
            // an effect. Only a scoped request can pay for reading the clone.
            return self.refresh_specialist(ctx, agent_id);
        };
        let scope = private_scope(ctx);
        let agent = self.load_agent(&scope, agent_id)?.ok_or_else(|| refused("study owner missing"))?;
        if !agent.components.iter().any(|name| name == component_id) || !agent.accepts_new_messages()
            || self.owner_of(&scope, component_id)?.as_deref() != Some(agent_id)
        {
            return Err(RuntimeError::denied("study requires a current component owner"));
        }
        let (ws, _) = self.load_workstack(&scope, id)?.ok_or_else(|| refused("study request missing"))?;
        let component = self.owned_components(&scope)?.into_iter()
            .find(|c| c.component_id == component_id && c.source_readable)
            .ok_or_else(|| RuntimeError::review("component source is unavailable"))?;
        let version = self.load_agent_version(&scope, agent_id, agent.definition_version)?
            .ok_or_else(|| RuntimeError::review("study version missing"))?;
        let source = format!("component:{component_id}");
        if !version.source_refs.iter().any(|r| r.source_id == source && r.revision == component.digest) {
            return Err(RuntimeError::review("component changed since request acceptance"));
        }
        if !agent.notes.is_empty() && !self.authorized_study(ctx, &agent, &ws, component_id, &version).await?.is_empty() {
            return Ok(());
        }
        let binding = self.builder_binding(ctx, &agent, &ws.intent, EXEC).await?;
        let tag = study_tag(&binding, &ws.intent, &version)?;
        let root = binding.binding.role.resource_prefixes.iter()
            .find(|root| ws.intent.resources.iter().any(|r| std::path::Path::new(r).starts_with(root)))
            .ok_or_else(|| RuntimeError::denied("component study outside the bound clone"))?;
        let paths = study_paths(&component, root, &ws.intent.resources);
        let plugin = component_id.strip_prefix("plugin:");
        let mut notes = Vec::new();
        let receipt = if paths.is_empty() {
            let plugin = plugin.ok_or_else(|| RuntimeError::review("no component source in the requested resources"))?;
            let resolved = self.builder_binding(ctx, &agent, &ws.intent, ("cognitive", "schema_read")).await?;
            let tag = study_tag(&resolved, &ws.intent, &version)?;
            let marker = format!("{source}:schema:{tag}:{plugin}");
            // Check the current manifest before accepting even a study marker.
            if crate::sealed_schema_reader::manifest_plugins(self.runtime.catalog_dir())
                .map_err(RuntimeError::before_effect)?.get(plugin) != Some(&component.digest)
            {
                return Err(RuntimeError::review("component schema changed before study"));
            }
            inbox::TurnFence::begin_study(ctx, &ws)?;
            let (result, receipt) = self.call_via_fuse(ctx, agent_id, &agent.role, &ws,
                "cognitive", "schema_read", json!({"plugin_id":plugin})).await?;
            check_receipt("cognitive", "schema_read", &result, &receipt)?;
            inbox::TurnFence::settle(ctx, &ws)?;
            if result["plugin_id"] != plugin || result["schema_hash"] != component.digest {
                return Err(RuntimeError::review("studied schema no longer matches the component"));
            }
            if !result["schema"]["methods"].is_object() {
                return Err(RuntimeError::review("studied schema has no method declarations"));
            }
            notes.push(StudyNoteInput {
                source_locator: marker, digest: component.digest.clone(), lines: "#/methods".into(),
                notes: format!("Source reviewed at receipt {}; resolve method declarations against the current seal.", receipt.operation_id),
            });
            receipt
        } else {
            let mut command = vec![
                "/usr/bin/git".to_owned(), "--literal-pathspecs".into(), "grep".into(), "-I".into(),
                "--no-color".into(), "--no-textconv".into(), "-n".into(), "-m".into(), "12".into(), "-E".into(),
                "^[[:space:]]*(//!|#{1,4} |#!/|exec |pub([(]crate[)])? (async )?(fn|struct|trait|enum|type|mod) |(async )?fn [a-zA-Z_]|#[[](tokio::)?test[]])".into(),
                "HEAD".into(), "--".into(),
            ];
            command.extend(paths.iter().cloned());
            let remaining = ws.budget.deadline_unix_ms.saturating_sub(now_ms()) / 1000;
            let command = bounded_child_command(command, Some(root), remaining.clamp(0, 30) as u64)?;
            inbox::TurnFence::begin_study(ctx, &ws)?;
            let (result, receipt) = self.call_via_fuse(ctx, agent_id, &agent.role, &ws, EXEC.0, EXEC.1, json!(command)).await?;
            check_receipt(EXEC.0, EXEC.1, &result, &receipt)?;
            let output = checked_output(&result, &receipt)?;
            inbox::TurnFence::settle(ctx, &ws)?;
            if output.session_id != binding.executor.session_id || !matches!(output.exit_code, 0 | 1) {
                return Err(RuntimeError::review("builder could not read the pinned component source"));
            }
            notes = study_lines(&component, root, &paths, &tag, &output.stdout)?;
            if notes.is_empty() {
                return Err(RuntimeError::review("builder found no attributable component source"));
            }
            receipt
        };
        let current = self.load_agent(&scope, agent_id)?.ok_or_else(|| refused("study owner disappeared"))?;
        if current.definition_version != agent.definition_version || !current.accepts_new_messages() {
            return Err(RuntimeError::review("component changed during study"));
        }
        let input = StudyNotesInput { agent_id: agent_id.into(), notes };
        add_notes(ctx, self, &scope, input).await?;
        self.append_activity(ctx, agent_id, AgentActivityKind::StudyNoteAdded, "studied", ActivityDraft {
            workstack_id: Some(id.to_owned()), operation_id: Some(receipt.operation_id),
            detail: json!({"component":component_id, "digest":component.digest,
                "event_id":receipt.event_id,"terminal_event_id":receipt.terminal_event_id}),
            ..ActivityDraft::default()
        })
    }

    pub(super) async fn perform_study_action(
        &self, ctx: &BackendContext<'_>, agent_id: &str, workstack: &WorkstackRecord,
        action: &step::StepAction, ordered: &step::OrderedFacts,
    ) -> Result<(), RuntimeError> {
        let component_id = match ordered.binding(action.target) {
            Some(step::FactBinding::Component { component_id, .. }) => Some(component_id.as_str()),
            Some(step::FactBinding::Workstack { .. }) => workstack.component_id.as_deref(),
            _ => None,
        }.ok_or_else(|| refused("study has no offered component"))?;
        self.study_component_for_agent(ctx, agent_id, component_id, Some(&workstack.workstack_id)).await
    }
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    #[test]
    fn compiled_validation_is_not_a_build_or_rewrite_even_on_a_misleading_path() {
        let args = json!({"path":"/tmp/check-test"});
        for (executor, operation, validation) in [
            ("rust-executor", "test", true),
            ("rust-executor", "check", true),
            ("rust-executor", "clippy", true),
            ("python-executor", "test", true),
            ("python-executor", "typecheck", true),
            ("python-executor", "lint", true),
            ("go-executor", "test", true),
            ("go-executor", "vet", true),
            ("rust-executor", "build", false),
            ("rust-executor", "format", false),
            ("go-executor", "fmt", false),
            ("python-executor", "format", false),
        ] {
            let plan = op_agents::execution_plan::plan_catalog_execution(executor, operation, &args).unwrap();
            assert_eq!(requires_validation_consent(&plan), validation, "{executor}.{operation}");
        }
    }
}

fn check_receipt(plugin: &str, method: &str, result: &Value, receipt: &MethodExecutionReceipt) -> Result<(), RuntimeError> {
    receipt.validate_attribution(plugin, method).map_err(RuntimeError::unknown)?;
    if receipt.result != *result {
        return Err(RuntimeError::unknown(anyhow::anyhow!("agent result differs from the terminal receipt")));
    }
    Ok(())
}

fn checked_output(result: &Value, receipt: &MethodExecutionReceipt) -> Result<ExecuteInOwnedContainerOutput, RuntimeError> {
    let output: ExecuteInOwnedContainerOutput = serde_json::from_value(result.clone())
        .map_err(|error| RuntimeError::unknown(error.into()))?;
    if output.operation_id != receipt.operation_id || output.replayed
        || output.stdout_truncated || output.stderr_truncated
        || output.stdout_bytes != output.stdout.len() as u64 || output.stderr_bytes != output.stderr.len() as u64
        || Uuid::parse_str(&output.native_uuid).is_err()
    {
        return Err(RuntimeError::unknown(anyhow::anyhow!("builder output not attributable or incomplete")));
    }
    Ok(output)
}

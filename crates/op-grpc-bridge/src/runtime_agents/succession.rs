//! Measured changes of ownership. A proposal conveys no execution rights.
//! Immutable definitions, owners, mail, dispositions and the 24h fence are
//! published together. A conflicting snapshot is never retried here.
use super::*;
use inbox::{TurnFence, append, change, update};

const DAY_MS: i64 = 86_400_000;
const SPLIT_WINDOW: usize = 100;
const MERGE_WINDOW: usize = 50;

fn next(n: u64) -> Result<u64, RuntimeError> {
    n.checked_add(1).ok_or_else(|| refused("succession sequence exhausted"))
}

fn participates(ws: &WorkstackRecord, id: &str) -> bool {
    ws.lead_agent_id.as_deref() == Some(id) || ws.agents_asked.iter().any(|a| a == id)
}

fn relative(path: &str) -> &str {
    path.strip_prefix("/srv/git/3tchedDbus/").unwrap_or(path).trim_start_matches('/')
}

/// The `foo.rs` module and `foo/...` subtree form one indivisible area.
/// Keep tests/, benches/ etc. distinct from similarly named src/ modules.
fn module_root(path: &str) -> &str {
    let Some((dir, rest)) = path.split_once('/') else { return path };
    if dir != "src" { return dir; }
    let name = rest.split('/').next().unwrap_or(rest);
    &path[..4 + name.strip_suffix(".rs").unwrap_or(name).len()]
}

pub(super) fn module_paths(component: &LiveComponent) -> Vec<String> {
    if let Some(paths) = &component.modules { return paths.clone(); }
    let id = graph_id(&component.component_id);
    let mut paths = BTreeSet::new();
    if component.kind == "plugin" {
        for edge in &SOURCE_GRAPH.edges {
            if edge.rel == "defines_plugin" && edge.dst == id
                && let Some(path) = edge.src.strip_prefix("mod:")
            { paths.insert(path.to_owned()); }
        }
    } else if component.kind == "crate" {
        let plugins: BTreeSet<_> = SOURCE_GRAPH.edges.iter()
            .filter(|edge| edge.rel == "defines_plugin").map(|edge| &edge.src).collect();
        for edge in &SOURCE_GRAPH.edges {
            if edge.rel == "contains" && edge.src == id && !plugins.contains(&edge.dst)
                && let Some(path) = edge.dst.strip_prefix("mod:")
            { paths.insert(path.to_owned()); }
        }
    }
    paths.into_iter().collect()
}

fn area(base: &LiveComponent, id: String, paths: Vec<String>) -> Result<LiveComponent, RuntimeError> {
    let digest = recipes::digest(&(&base.digest, &paths)).map_err(RuntimeError::before_effect)?;
    Ok(LiveComponent {
        component_id: id, kind: base.kind.clone(), digest, modules: Some(paths),
        description: base.description.clone(), locator: base.locator.clone(),
        source_readable: base.source_readable,
    })
}

/// The base owner retains all roots not explicitly transferred. Project from
/// current graph edges, never from a saved copy of the source tree.
impl AgentController<'_> {
    fn each_record(&self, scope: &StateScope, prefix: &str,
        mut visit: impl FnMut(String, OrchestrationRecord) -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        let mut after = None;
        loop {
            let page = self.core().orchestration_list(scope, AGENT_DOMAIN, prefix, after.as_deref(), 256)?;
            let last = page.len() < 256;
            if !last { after = page.last().map(|(key, _)| key.clone()); }
            for (key, row) in page { visit(key, row)?; }
            if last { return Ok(()); }
        }
    }

    fn area_owners(&self, scope: &StateScope, prefix: &str)
        -> Result<BTreeMap<String, BTreeMap<String, String>>, RuntimeError>
    {
        let mut areas = BTreeMap::<String, BTreeMap<String, String>>::new();
        self.each_record(scope, prefix, |key, row| {
            let Some(id) = key.strip_prefix("owner:") else { return Ok(()) };
            let Some((base, _)) = id.split_once('/') else { return Ok(()) };
            if row.value["retired"] == true { return Ok(()) }
            let roots: Vec<String> = parse(&row.value["module_roots"])?;
            if roots.is_empty() || row.value["component_id"] != id || row.value["agent_id"].as_str().is_none() {
                return Err(RuntimeError::review("invalid module owner"));
            }
            let owners = areas.entry(base.into()).or_default();
            for root in roots {
                if owners.insert(root, id.into()).is_some() {
                    return Err(RuntimeError::review("overlapping module ownership"));
                }
            }
            Ok(())
        })?;
        Ok(areas)
    }

    pub(super) fn owned_components(&self, scope: &StateScope) -> Result<Vec<LiveComponent>, RuntimeError> {
        let areas = self.area_owners(scope, "owner:crate:")?;
        let mut live = self.discover_live_components();
        let mut parts = Vec::new();
        for base in &mut live {
            let Some(owners) = areas.get(&base.component_id) else { continue };
            let mut paths = BTreeMap::<&str, Vec<String>>::new();
            let mut retained = Vec::new();
            let prefix = format!("{}/", base.locator);
            for file in module_paths(base) {
                if let Some(id) = file.strip_prefix(&prefix).and_then(|path| owners.get(module_root(path))) {
                    paths.entry(id).or_default().push(file);
                } else { retained.push(file); }
            }
            for (id, files) in paths { parts.push(area(base, id.into(), files)?); }
            base.modules = Some(retained);
        }
        live.extend(parts);
        Ok(live)
    }

    pub(super) fn owned_resource(&self, scope: &StateScope, path: &str) -> Result<Option<String>, RuntimeError> {
        let path = relative(path);
        let Some(base) = resource_component(path) else { return Ok(None) };
        let module = format!("mod:{path}");
        if let Some(edge) = SOURCE_GRAPH.edges.iter().find(|e| e.rel == "defines_plugin" && e.src == module) {
            return Ok(Some(edge.dst.clone()));
        }
        let owners = self.area_owners(scope, &format!("owner:{base}/"))?;
        if let Some(roots) = owners.get(&base)
            && let Some(dir) = SOURCE_GRAPH.nodes.iter().find(|node| node.id == base).and_then(|n| n.props["path"].as_str())
            && let Some(file) = path.strip_prefix(dir).and_then(|p| p.strip_prefix('/'))
            && let Some(id) = roots.get(module_root(file))
            && SOURCE_GRAPH.edges.iter().any(|e| e.rel == "contains" && e.src == base && e.dst == module)
        { return Ok(Some(id.clone())); }
        Ok(Some(base))
    }

    /// Follow only durable retirement links, never aliases guessed from names.
    pub(super) fn current_successor(&self, scope: &StateScope, id: &str) -> Result<Option<String>, RuntimeError> {
        let mut current = id.to_owned();
        let mut seen = BTreeSet::new();
        loop {
            let Some(agent) = self.load_agent(scope, &current)? else { return Ok(None) };
            if agent.status != AgentStatus::Retired {
                return Ok((current != id && agent.accepts_new_messages()).then_some(current));
            }
            if !seen.insert(current.clone()) { return Err(RuntimeError::review("cyclic agent succession")); }
            let Some(link) = self.core().orchestration_get(scope, AGENT_DOMAIN, &format!("successor:{current}"))?
                else { return Ok(None) };
            if link.value["retired_agent_id"] != current { return Err(refused("invalid agent redirect")); }
            let Some(next) = link.value["successor_agent_id"].as_str() else { return Ok(None) };
            current = next.into();
        }
    }

    pub(super) fn agent_request_history(&self, scope: &StateScope, id: &str, limit: usize)
        -> Result<Vec<WorkstackRecord>, RuntimeError>
    {
        let mut recent = BTreeMap::new();
        self.each_record(scope, "workstack:", |key, row| {
            if row.value["lead_agent_id"] != id && !row.value["agents_asked"].as_array()
                .is_some_and(|ids| ids.iter().any(|other| other == id)) { return Ok(()) }
            let ws: WorkstackRecord = serde_json::from_value(row.value)?;
            ws.validate()?;
            recent.insert((ws.created_at_unix_ms, key), ws);
            if recent.len() > limit { recent.pop_first(); }
            Ok(())
        })?;
        Ok(recent.into_values().rev().collect())
    }
}

/// Each bit represents a distinct request, not an occurrence of a path or
/// of an ask. Items sharing requests stay together; otherwise balance by
/// graph size. Only a completely attributable window can establish affinity.
#[derive(Default)]
struct Unit { weight: usize, requests: u128 }

struct Partition {
    moved: BTreeSet<String>,
    modules: bool,
    measurement: Value,
}

fn partition(components: &[&LiveComponent], recent: &[WorkstackRecord], bytes: usize, omitted: usize)
    -> Option<Partition>
{
    let modules = components.len() == 1;
    if modules && components[0].kind != "crate" { return None }
    let mut units = BTreeMap::<String, Unit>::new();
    let mut by_path = BTreeMap::new();
    for component in components {
        let prefix = format!("{}/", component.locator);
        if !modules { units.entry(component.component_id.clone()).or_default().weight = 1; }
        for path in module_paths(component) {
            let key = if modules { module_root(path.strip_prefix(&prefix)?).to_owned() }
                else { component.component_id.clone() };
            units.entry(key.clone()).or_default().weight += 1;
            by_path.insert(path, key);
        }
    }
    if units.len() < 2 { return None }
    for (index, ws) in recent.iter().take(SPLIT_WINDOW).enumerate() {
        let bit = 1u128 << index;
        for path in &ws.intent.resources {
            if let Some(unit) = by_path.get(relative(path)).and_then(|key| units.get_mut(key)) {
                unit.requests |= bit;
            }
        }
        if !modules && let Some(unit) = ws.component_id.as_ref().and_then(|id| units.get_mut(id)) {
            unit.requests |= bit;
        }
    }
    let pressure = omitted != 0 || bytes * 5 > specialist::DEFINITION_BUDGET.total_bytes * 4;
    let mut ranked: Vec<_> = units.into_iter().collect();
    ranked.sort_by_key(|(_, u)| std::cmp::Reverse((u.requests.count_ones(), u.weight)));
    let mut groups = [BTreeSet::new(), BTreeSet::new()];
    let mut weight = [0usize; 2];
    let mut mask = [0u128; 2];
    for (name, unit) in ranked {
        let affinity = mask.map(|m| (m & unit.requests).count_ones());
        let side = if pressure || affinity[0] == affinity[1] { usize::from(weight[0] > weight[1]) }
            else { usize::from(affinity[1] > affinity[0]) };
        weight[side] += unit.weight;
        mask[side] |= unit.requests;
        groups[side].insert(name);
    }
    let shared = (mask[0] & mask[1]).count_ones();
    let known = (mask[0] | mask[1]).count_ones();
    if weight.contains(&0) || (!pressure && (known != SPLIT_WINDOW as u32 || shared >= 10
        || mask.iter().any(|m| m.count_ones() == shared))) { return None }
    let moved = usize::from(weight[0] >= weight[1]);
    Some(Partition {
        moved: std::mem::take(&mut groups[moved]), modules,
        measurement: json!({"reason":if pressure {"context_pressure"} else {"low_overlap"},
            "prompt_bytes":bytes, "budget_bytes":specialist::DEFINITION_BUDGET.total_bytes,
            "omitted_pieces":omitted, "attributed_requests":known, "shared_requests":shared,
            "retained_weight":weight[1-moved], "moved_weight":weight[moved]}),
    })
}

struct Member {
    agent: AgentRecord,
    definition: AgentVersion,
    day_revision: Option<u64>,
}

impl Member {
    fn store(mut self, now: i64, measurement: &Value, updates: &mut Vec<OrchestrationRecordUpdate>)
        -> Result<(), RuntimeError>
    {
        let id = &self.agent.agent_id;
        let revision = self.agent.revision;
        self.agent.revision = next(revision)?;
        self.agent.updated_at_unix_ms = now;
        self.agent.validate()?;
        updates.push(update(agent_key(id), (revision != 0).then_some(revision), &self.agent)?);
        updates.push(update(format!("succession_day:{id}"), self.day_revision,
            json!({"agent_id":id,"at_unix_ms":now,"measurements":measurement}))?);
        Ok(())
    }
}

struct Plan {
    from: Member,
    to: Option<Member>,
    kind: &'static str,
    measurements: Value,
    updates: Vec<OrchestrationRecordUpdate>,
    // Exact paths for an intra-crate split. Other changes move whole components.
    paths: BTreeSet<String>,
    gone: BTreeSet<String>,
}

impl AgentController<'_> {
    fn member(&self, scope: &StateScope, agent: AgentRecord, removal: bool)
        -> Result<Option<Member>, RuntimeError>
    {
        if agent.role != "builder" || agent.components.is_empty() || agent.status == AgentStatus::Retired
            || (!removal && (agent.status != AgentStatus::Active || agent.held_version.is_some()))
        { return Ok(None) }
        let id = &agent.agent_id;
        if !removal {
            let (health, _) = self.step_progress(scope, id)?;
            if health.on_trial() || health.watch_estimate.is_some() { return Ok(None) }
        }
        let day = self.core().orchestration_get(scope, AGENT_DOMAIN, &format!("succession_day:{id}"))?;
        if let Some(row) = &day {
            let last = row.value["at_unix_ms"].as_i64().ok_or_else(|| refused("invalid succession date"))?;
            if now_ms().saturating_sub(last) < DAY_MS { return Ok(None) }
        } else {
            for kind in ["split_day", "merge_day"] {
                if let Some(row) = self.core().orchestration_get(scope, AGENT_DOMAIN, &format!("{kind}:{id}"))?
                    && row.value["date"] == chrono::Utc::now().format("%Y-%m-%d").to_string()
                { return Ok(None) }
            }
        }
        let Some(definition) = self.load_agent_version(scope, id, agent.definition_version)? else { return Ok(None) };
        if definition.agent_id != *id || definition.components != agent.components
            || definition.version != agent.definition_version || definition.execution_role_id.as_ref() != Some(&agent.role)
        { return Err(RuntimeError::review("ownership and specialist version disagree")); }
        Ok(Some(Member { agent, definition, day_revision: day.map(|r| r.revision) }))
    }

    fn owner_row(&self, scope: &StateScope, id: &str, agent: &str) -> Result<OrchestrationRecord, RuntimeError> {
        self.core().orchestration_get(scope, AGENT_DOMAIN, &owner_key(id))?
            .filter(|r| r.value["agent_id"] == agent && r.value["component_id"] == id)
            .ok_or_else(|| RuntimeError::review("component ownership changed"))
    }

    fn compose_member(&self, scope: &StateScope, member: &mut Member, live: &[LiveComponent],
        updates: &mut Vec<OrchestrationRecordUpdate>,
    ) -> Result<(usize, usize), RuntimeError> {
        let agent = &mut member.agent;
        let parts = owned_parts(agent, live)?;
        let previous = (agent.revision != 0).then_some(agent.definition_version);
        let (version, pack, bytes, omitted) = self.component_definition(scope, agent, &parts,
            previous, std::mem::take(&mut member.definition.required_operations))?;
        version.validate()?;
        agent.definition_version = version.version;
        updates.extend(pack);
        updates.push(update(agent_version_key(&agent.agent_id, version.version), None, &version)?);
        member.definition = version;
        Ok((bytes, omitted))
    }

    fn proposal(&self, scope: &StateScope, agent: AgentRecord) -> Result<Option<Plan>, RuntimeError> {
        let Some(member) = self.member(scope, agent, false)? else { return Ok(None) };
        let agent = &member.agent;
        let live = self.owned_components(scope)?;
        let parts = owned_parts(agent, &live)?;
        let recent = self.agent_request_history(scope, &agent.agent_id, SPLIT_WINDOW)?;
        if parts.len() > 1 || parts[0].kind == "crate" {
            let (_, _, bytes, omitted) = self.component_definition(scope, agent, &parts,
                Some(agent.definition_version), member.definition.required_operations.clone())?;
            if let Some(split) = partition(&parts, &recent, bytes, omitted) {
                return self.split_plan(scope, member, split, live);
            }
        }
        if recent.len() < MERGE_WINDOW { return Ok(None) }
        let mut counts = BTreeMap::<&str, usize>::new();
        for ws in recent.iter().take(MERGE_WINDOW) {
            let participants = ws.lead_agent_id.iter().chain(&ws.agents_asked).collect::<BTreeSet<_>>();
            for id in participants {
                if id != &agent.agent_id { *counts.entry(id).or_default() += 1; }
            }
        }
        let mut candidates: Vec<_> = counts.into_iter().filter(|(_, n)| *n * 5 >= MERGE_WINDOW * 4).collect();
        candidates.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        for (id, together) in candidates {
            let Some(partner) = self.load_agent(scope, id)? else { continue };
            let Some(partner) = self.member(scope, partner, false)? else { continue };
            if member.definition.required_operations != partner.definition.required_operations { continue }
            let other = self.agent_request_history(scope, id, MERGE_WINDOW)?;
            let reverse = other.iter().filter(|ws| participates(ws, &agent.agent_id)).count();
            if other.len() != MERGE_WINDOW || reverse * 5 < MERGE_WINDOW * 4 { continue }
            return self.merge_plan(scope, member, partner, &live, together, reverse);
        }
        Ok(None)
    }

    pub(super) fn offer_succession(&self, scope: &StateScope, agent: &AgentRecord, facts: &mut FactsBuilder)
        -> Result<bool, RuntimeError>
    {
        if agent.components.is_empty() { return Ok(false) }
        let Some(plan) = self.proposal(scope, agent.clone())? else { return Ok(false) };
        let split = plan.kind == "split";
        let target = if split || plan.from.agent.agent_id != agent.agent_id { plan.from.agent.agent_id }
            else { plan.to.ok_or_else(|| refused("missing merger partner"))?.agent.agent_id };
        facts.offer_succession(target, split).map_err(|e| RuntimeError::before_effect(anyhow::anyhow!(e)))?;
        Ok(true)
    }

    fn split_plan(&self, scope: &StateScope, mut from: Member, partition: Partition, mut live: Vec<LiveComponent>)
        -> Result<Option<Plan>, RuntimeError>
    {
        let mut updates = Vec::new();
        let mut paths = BTreeSet::new();
        let parent = &mut from.agent;
        let key = recipes::digest(&(&parent.agent_id, parent.definition_version, &partition.moved))?;
        let suffix = &key[..16];
        let id = format!("{}/{}", clip(&parent.agent_id, MAX_AGENT_ID_BYTES - 17), suffix);
        if self.load_agent_record_envelope(scope, &id)?.is_some() { return Ok(None) }
        let mut moved = Vec::new();
        for component in &parent.components {
            let mut row = self.owner_row(scope, component, &parent.agent_id)?;
            let base = live.iter_mut().find(|c| c.component_id == *component)
                .ok_or_else(|| refused("split source disappeared"))?;
            if row.value["retired"] == true || row.value["digest"] != base.digest { return Ok(None) }
            if partition.modules {
                let root = format!("{}/", base.locator);
                let (transfer, retained): (Vec<_>, Vec<_>) = module_paths(base).into_iter().partition(|path| {
                    path.strip_prefix(&root).is_some_and(|relative| partition.moved.contains(module_root(relative)))
                });
                if transfer.is_empty() || retained.is_empty() { return Ok(None) }
                paths.extend(transfer.iter().cloned());
                let area_id = format!("{}/{suffix}", graph_id(component));
                let mut child = area(base, area_id.clone(), transfer)?;
                base.modules = Some(retained);
                if component.contains('/') {
                    let mut roots: Vec<String> = parse(&row.value["module_roots"])?;
                    roots.retain(|root| !partition.moved.contains(root));
                    row.value["module_roots"] = json!(roots);
                    let tree = SOURCE_GRAPH.nodes.iter().find(|n| n.id == graph_id(component))
                        .and_then(|n| n.props["tree"].as_str()).ok_or_else(|| refused("crate tree unavailable"))?;
                    base.digest = recipes::digest(&(tree, &base.modules))?;
                    child.digest = recipes::digest(&(tree, &child.modules))?;
                    row.value["digest"] = json!(base.digest);
                }
                updates.push(update(owner_key(&area_id), None, json!({
                    "component_id":area_id, "agent_id":id, "digest":child.digest,
                    "kind":"crate", "locator":child.locator, "source_readable":true,
                    "module_roots":partition.moved, "retired":false, "pending_handover":false,
                    "updated_at_unix_ms":now_ms(),
                }))?);
                moved.push(area_id);
                live.push(child);
            } else if partition.moved.contains(component) {
                moved.push(component.clone());
                row.value["agent_id"] = json!(id);
            }
            row.value["updated_at_unix_ms"] = json!(now_ms());
            updates.push(update(owner_key(component), Some(row.revision), row.value)?);
        }
        parent.components.retain(|component| !moved.contains(component));
        let mut notes = Vec::new();
        for mut note in std::mem::take(&mut parent.notes) {
            if partition.modules && let Some((_, locator)) = note.source_locator.split_once(":builder:")
                && let Some((_, file)) = locator.split_once(':')
                && paths.iter().any(|path| std::path::Path::new(file).ends_with(path))
            {
                note.source_locator = format!("component:{}:builder:{locator}", moved[0]);
                notes.push(note);
            } else if moved.iter().any(|id| note.source_locator.starts_with(&format!("component:{id}:"))) {
                notes.push(note);
            } else { parent.notes.push(note); }
        }
        if !notes.is_empty() { parent.notes_revision = next(parent.notes_revision)?; }
        let child = AgentRecord {
            agent_id: id, components: moved, role: parent.role.clone(), status: AgentStatus::Active,
            definition_version: 1, step_digest: parent.step_digest.clone(), previous_step_digest: parent.previous_step_digest.clone(),
            revision: 0, results: MeasuredResults::default(), origin: AgentOriginRecord {
                kind: AgentOrigin::SplitFrom, detail: Some(format!("split_from:{}:{}", parent.agent_id, parent.definition_version)),
            }, held_version: None, open_request_count: 0, notes_revision: u64::from(!notes.is_empty()), notes,
            next_message_sequence: 1, next_activity_sequence: 1, step_goals: None, last_input_digest: None,
            last_actions: Vec::new(), updated_at_unix_ms: now_ms(),
        };
        let mut to = Member { agent: child, definition: from.definition.clone(), day_revision: None };
        self.compose_member(scope, &mut from, &live, &mut updates)?;
        self.compose_member(scope, &mut to, &live, &mut updates)?;
        Ok(Some(Plan { from, to: Some(to), kind: "split", measurements: partition.measurement,
            updates, paths, gone: BTreeSet::new() }))
    }

    fn merge_plan(&self, scope: &StateScope, a: Member, b: Member, live: &[LiveComponent],
        together: usize, reverse: usize,
    ) -> Result<Option<Plan>, RuntimeError> {
        let total = |m: &Member| m.agent.results.finished_requests + m.agent.results.failed_requests;
        let (mut from, mut to) = if (total(&a), &a.agent.agent_id) >= (total(&b), &b.agent.agent_id) { (b, a) } else { (a, b) };
        let mut updates = Vec::new();
        let retiring = &mut from.agent;
        let staying = &mut to.agent;
        for agent in [&*retiring, &*staying] {
            for component in &agent.components {
                let mut row = self.owner_row(scope, component, &agent.agent_id)?;
                if row.value["retired"] == true || !live.iter().any(|c| c.component_id == *component
                    && c.source_readable && row.value["digest"] == c.digest) { return Ok(None) }
                row.value["agent_id"] = json!(staying.agent_id);
                row.value["updated_at_unix_ms"] = json!(now_ms());
                updates.push(update(owner_key(component), Some(row.revision), row.value)?);
            }
        }
        staying.components.append(&mut retiring.components);
        if !retiring.notes.is_empty() {
            staying.notes.extend(retiring.notes.iter().cloned());
            staying.notes_revision = next(staying.notes_revision)?;
        }
        staying.origin = AgentOriginRecord { kind: AgentOrigin::MergedFrom, detail: Some(format!("merged_from:{}:{}",
            retiring.agent_id, retiring.definition_version)) };
        retiring.status = AgentStatus::Retired;
        let (bytes, omitted) = self.compose_member(scope, &mut to, live, &mut updates)?;
        if omitted != 0 { return Ok(None) }
        Ok(Some(Plan { from, to: Some(to), kind: "merge", updates, paths: BTreeSet::new(), gone: BTreeSet::new(),
            measurements: json!({"reason":"co_occurrence", "requests_per_agent":MERGE_WINDOW,
                "proposer_shared":together, "partner_shared":reverse, "omitted_pieces":omitted, "prompt_bytes":bytes,
                "budget_bytes":specialist::DEFINITION_BUDGET.total_bytes}) }))
    }
}

fn owned_parts<'a>(agent: &AgentRecord, live: &'a [LiveComponent]) -> Result<Vec<&'a LiveComponent>, RuntimeError> {
    agent.components.iter().map(|id| live.iter().find(|c| c.component_id == *id && c.source_readable && !c.digest.is_empty())
        .ok_or_else(|| RuntimeError::review("specialist graph source unavailable"))).collect()
}

fn consume(mut message: MessageRecord, updates: &mut Vec<OrchestrationRecordUpdate>) -> Result<(), RuntimeError> {
    let revision = message.revision;
    message.revision = next(revision)?;
    message.read = true;
    message.validate()?;
    updates.push(update(message_key(&message.agent_id, message.sequence), Some(revision), message)?);
    Ok(())
}

impl Plan {
    /// A named component alone belongs to its primary owner. An exact module
    /// path can narrow that component, but not a different named component.
    fn transfer(&self, ws: &WorkstackRecord) -> bool {
        if self.from.agent.status == AgentStatus::Retired { return true }
        if self.kind == "retire" {
            return ws.component_id.as_ref().is_some_and(|id| self.gone.contains(id));
        }
        let Some(to) = &self.to else { return false };
        if !self.paths.is_empty() {
            return ws.intent.resources.iter().any(|resource| self.paths.contains(relative(resource)));
        }
        ws.component_id.as_ref().is_some_and(|id| to.agent.components.contains(id))
    }

    fn destination(&mut self, moved: bool, led_by_source: bool) -> Option<&mut Member> {
        if moved || !led_by_source { self.to.as_mut() } else { Some(&mut self.from) }
    }
}

/// A root with no effects may be selected again. Anything that could be a
/// continuation stays bound to its old decision, version and receipts.
fn fresh_root(ws: &WorkstackRecord, message: &MessageRecord, proposer: bool) -> bool {
    (matches!(ws.lifecycle, WorkstackLifecycle::Led | WorkstackLifecycle::Accepted | WorkstackLifecycle::Paused)
        || (proposer && ws.lifecycle == WorkstackLifecycle::Working))
        && ws.pending_reasons.is_empty() && ws.coordination.is_none() && ws.replies.is_empty()
        && ws.workflow_refs.is_empty() && ws.ask_refs.is_empty() && ws.agents_asked.is_empty()
        && ws.evidence.is_empty() && ws.result.is_none() && ws.decision_history.len() < 16
        && ws.phases.iter().all(|p| p.task_ids.is_empty() && p.receipts.is_empty())
        && ws.decision.as_ref().is_some_and(|d| d.chosen_agent_id == ws.lead_agent_id
            && d.child_receipts.is_empty() && !d.chosen_pins.iter().any(|pin| pin.starts_with("operation:")))
        && message.kind == AgentMessageKind::Request && message.depth == 0 && !message.read
        && message.sender == ws.requestor_principal_id && message.receipts.is_empty()
        && message.reply_to.is_none() && message.workstack_id.as_ref() == Some(&ws.workstack_id)
        && message.root_id.as_ref() == Some(&ws.root_id) && message.budget_share.as_ref() == Some(&ws.budget)
        && message.payload.as_object().is_some_and(|v| v.len() == 1 && v.get("definition_version").is_some_and(Value::is_u64))
        && message.scope.as_ref().is_some_and(|scope| scope.project_id == ws.intent.project_id
            && scope.resources == ws.intent.resources && scope.read_only == ws.intent.read_only)
}

fn redirect_request(ws: &mut WorkstackRecord, mut message: MessageRecord, destination: &mut Member,
    kind: &str,
) -> Result<OrchestrationRecordUpdate, RuntimeError> {
    let agent = &mut destination.agent;
    let previous = ws.decision.as_ref().ok_or_else(|| refused("missing selection provenance"))?;
    let mut decision = previous.clone();
    decision.decision_revision = next(previous.decision_revision)?;
    decision.outcome = format!("{kind}_before_dispatch");
    decision.candidates_considered = vec![agent.agent_id.clone()];
    decision.rejected.clear();
    decision.lead_choice = None;
    decision.stage1_request_digest = None;
    decision.stage1_question_revision = None;
    decision.stage2_request_digest = None;
    decision.stage2_question_revision = None;
    decision.utility_inputs = None;
    decision.utility_result = None;
    decision.chosen_agent_id = Some(agent.agent_id.clone());
    decision.chosen_pins.retain(|p| !p.starts_with("agent:") && !p.starts_with("definition:") && !p.starts_with("step:"));
    decision.chosen_pins.extend([
        format!("agent:{}:{}", agent.agent_id, next(agent.revision)?),
        format!("definition:{}:{}", destination.definition.version, destination.definition.content_digest),
        format!("step:{}", agent.pinned_step().unwrap_or(runtime_step::BASE_STEP_DIGEST)),
    ]);
    if let Some(prior) = ws.decision.replace(decision) { ws.decision_history.push(prior); }
    message.agent_id = agent.agent_id.clone();
    message.sequence = agent.next_message_sequence;
    agent.next_message_sequence = next(message.sequence)?;
    message.message_id = format!("message:{}:{}", message.agent_id, message.sequence);
    message.revision = 1;
    message.payload["definition_version"] = json!(agent.definition_version);
    message.validate()?;
    update(message_key(&message.agent_id, message.sequence), None, message)
}

impl AgentController<'_> {
    pub(super) fn perform_split_action(&self, ctx: &BackendContext<'_>, id: &str,
        ws: &WorkstackRecord, message: &MessageRecord,
    ) -> Result<(bool, String), RuntimeError> {
        self.apply_proposal(ctx, id, None, ws, message)
    }

    pub(super) fn perform_merge_action(&self, ctx: &BackendContext<'_>, id: &str, partner: &str,
        ws: &WorkstackRecord, message: &MessageRecord,
    ) -> Result<(bool, String), RuntimeError> {
        self.apply_proposal(ctx, id, Some(partner), ws, message)
    }

    fn apply_proposal(&self, ctx: &BackendContext<'_>, id: &str, partner: Option<&str>,
        ws: &WorkstackRecord, message: &MessageRecord,
    ) -> Result<(bool, String), RuntimeError> {
        let scope = private_scope(ctx);
        let Some(agent) = self.load_agent(&scope, id)? else { return Err(refused("proposing agent missing")) };
        if message.agent_id != id || ws.lead_agent_id.as_deref() != Some(id) || !fresh_root(ws, message, true)
            || message.payload["definition_version"] != agent.definition_version
        { return Err(RuntimeError::review("stale or effect-bearing succession proposal")); }
        let Some(plan) = self.proposal(&scope, agent)? else {
            return Ok((false, "measurements_or_availability_changed".into()));
        };
        let Some(to) = &plan.to else { return Err(refused("missing ownership destination")) };
        let target = if plan.from.agent.agent_id == id { &to.agent.agent_id } else { &plan.from.agent.agent_id };
        if (plan.kind == "merge").then_some(target.as_str()) != partner {
            return Ok((false, "measured_target_changed".into()));
        }
        let detail = format!("{}:committed:{}", plan.kind, to.agent.agent_id);
        self.commit_succession(ctx, plan, Some((ws, message)))?;
        Ok((true, detail))
    }

    /// The graph notice and pending owner marker are one earlier CAS. Consume
    /// all of this agent's gone notices together, including after a restart.
    pub(super) fn return_open_workstacks_for_retired(&self, ctx: &BackendContext<'_>,
        agent_id: &str, component_id: &str,
    ) -> Result<bool, RuntimeError> {
        let scope = private_scope(ctx);
        let Some(agent) = self.load_agent(&scope, agent_id)? else { return Err(refused("component owner absent")) };
        let Some(mut from) = self.member(&scope, agent, true)? else { return Ok(false) };
        let live = self.owned_components(&scope)?;
        let mut updates = Vec::new();
        let mut gone = BTreeSet::new();
        let mut replacements = BTreeSet::new();
        for id in &from.agent.components {
            let mut row = self.owner_row(&scope, id, agent_id)?;
            if row.value["pending_handover"] != true { continue }
            if row.value["retired"] != true || live.iter().any(|component| component.component_id == *id) {
                return Err(RuntimeError::review("removal no longer matches the component graph"));
            }
            replacements.insert(row.value["replacement_agent_id"].as_str().map(str::to_owned));
            gone.insert(id.clone());
            row.value["pending_handover"] = json!(false);
            row.value["former_agent_id"] = json!(agent_id);
            row.value["agent_id"] = Value::Null;
            row.value["updated_at_unix_ms"] = json!(now_ms());
            updates.push(update(owner_key(id), Some(row.revision), row.value)?);
        }
        if !gone.contains(component_id) { return Ok(false) }
        let mut notices = BTreeSet::new();
        for msg in self.core().unread_agent_messages(&scope, Some(agent_id), None)? {
            if msg.kind == AgentMessageKind::ComponentGone && msg.workstack_id.is_none()
                && msg.sender == "system" && let Some(id) = msg.payload["component_id"].as_str()
                && gone.contains(id)
            {
                notices.insert(id.to_owned());
                consume(msg, &mut updates)?;
            }
        }
        if notices != gone { return Err(RuntimeError::review("missing component removal notice")); }
        from.agent.components.retain(|id| !gone.contains(id));
        if from.agent.components.is_empty() {
            from.agent.status = AgentStatus::Retired;
        } else {
            if from.agent.held_version.is_some() { return Ok(false) }
            let before = from.agent.notes.len();
            from.agent.notes.retain(|note| !gone.iter().any(|id| note.source_locator.starts_with(&format!("component:{id}:"))));
            if before != from.agent.notes.len() { from.agent.notes_revision = next(from.agent.notes_revision)?; }
            self.compose_member(&scope, &mut from, &live, &mut updates)?;
        }
        let mut to = None;
        if replacements.len() == 1 && let Some(Some(id)) = replacements.pop_first()
            && id != agent_id && let Some(agent) = self.load_agent(&scope, &id)?
            && let Some(candidate) = self.member(&scope, agent, false)?
            && candidate.definition.required_operations == from.definition.required_operations
            && owned_parts(&candidate.agent, &live).is_ok()
        {
            for id in &candidate.agent.components {
                let row = self.owner_row(&scope, id, &candidate.agent.agent_id)?;
                if row.value["retired"] == true { return Ok(false) }
                updates.push(update(owner_key(id), Some(row.revision), row.value)?);
            }
            to = Some(candidate);
        }
        let retired = from.agent.status == AgentStatus::Retired;
        let measurements = json!({"reason":"component_gone","removed":gone,"agent_retired":retired});
        let plan = Plan { from, to, kind: "retire", updates, measurements, gone, paths: BTreeSet::new() };
        self.commit_succession(ctx, plan, None)?;
        Ok(retired)
    }

    fn commit_succession(&self, ctx: &BackendContext<'_>, mut plan: Plan,
        proposer: Option<(&WorkstackRecord, &MessageRecord)>,
    ) -> Result<(), RuntimeError> {
        let scope = private_scope(ctx);
        let now = now_ms();
        let source = plan.from.agent.agent_id.clone();
        let target = plan.to.as_ref().map(|m| m.agent.agent_id.clone());
        let retired = plan.from.agent.status == AgentStatus::Retired;
        let kind = plan.kind;
        let mut proposal_seen = false;
        let mut open = [0u32; 2];
        let mut moved_count = 0usize;
        let mut review_count = 0usize;
        let mut mail = BTreeMap::<String, Vec<MessageRecord>>::new();
        for message in self.core().unread_agent_messages(&scope, None, None)? {
            if message.agent_id != source && target.as_ref() != Some(&message.agent_id) { continue }
            if let Some(id) = &message.workstack_id {
                mail.entry(id.clone()).or_default().push(message);
            } else if retired && message.agent_id == source && message.kind != AgentMessageKind::ComponentGone {
                // In particular, a workflow wake cannot run with a different
                // lead or get silently discarded on retirement.
                return Err(RuntimeError::review("agent has an outstanding pinned notice"));
            }
        }
        self.each_record(&scope, "workstack:", |key, row| {
            let mut ws: WorkstackRecord = serde_json::from_value(row.value)?;
            if ws.is_terminal() { return Ok(()) }
            let involved = participates(&ws, &source);
            let other = target.as_ref().is_some_and(|id| participates(&ws, id));
            if !involved && !other { return Ok(()) }
            if key != workstack_key(&ws.workstack_id) || row.revision != ws.revision
                || ws.requestor_principal_id != ctx.caller.principal_id || ws.requestor_session_id != ctx.caller.session_id
            { return Err(RuntimeError::denied("workstack scope or revision changed")); }
            ws.validate()?;
            if !involved && kind == "retire" {
                // The replacement did not change definition. Fence its local
                // membership in the shared ownership CAS without re-selection.
                if ws.lifecycle == WorkstackLifecycle::NeedsReview {
                    return Err(RuntimeError::review("replacement has a pinned review"));
                }
                open[1] += 1;
                plan.updates.push(change(&mut ws)?);
                return Ok(());
            }
            let (fence, revision) = TurnFence::load(ctx, &ws)?;
            if fence.in_flight { return Err(RuntimeError::review("original receipt required before handover")); }
            plan.updates.push(update(format!("agent_turn:{}", ws.workstack_id), revision, fence)?);
            let led = ws.lead_agent_id.as_ref() == Some(&source);
            let moving = involved && plan.transfer(&ws);
            let mut unread = mail.remove(&ws.workstack_id).unwrap_or_default();
            let current = proposer.filter(|(request, _)| request.workstack_id == ws.workstack_id);
            if let Some((request, message)) = current {
                if request.revision != ws.revision || !unread.is_empty() {
                    return Err(RuntimeError::review("proposing request advanced"));
                }
                proposal_seen = true;
                unread.push(message.clone());
            }
            let mut redirected = false;
            if unread.len() == 1 && fresh_root(&ws, &unread[0], current.is_some())
                && ws.lead_agent_id.as_ref() == Some(&unread[0].agent_id)
                && let Some(number) = unread[0].payload["definition_version"].as_u64()
                && let Some(version) = self.load_agent_version(&scope, &unread[0].agent_id, number)?
                && version.agent_id == unread[0].agent_id && version.version == number
                && ws.decision.as_ref().is_some_and(|d| d.chosen_pins.contains(&format!(
                    "definition:{number}:{}", version.content_digest)))
                && let Some(destination) = plan.destination(moving, led)
                && destination.agent.accepts_new_messages()
                && ws.named_agent_id.as_ref().is_none_or(|id| id == &destination.agent.agent_id)
                && ws.decision.as_ref().is_some_and(|d| d.chosen_pins.contains(&format!("step:{}",
                    destination.agent.pinned_step().unwrap_or(runtime_step::BASE_STEP_DIGEST))))
            {
                let message = unread.pop().ok_or_else(|| refused("handover request missing"))?;
                let replacement = redirect_request(&mut ws, message.clone(), destination, kind)?;
                if current.is_none() { consume(message, &mut plan.updates)?; }
                plan.updates.push(replacement);
                redirected = true;
            }
            if moving {
                moved_count += 1;
                if led {
                    ws.lead_agent_id = target.clone();
                    for phase in &mut ws.phases {
                        if phase.lead_agent_id.as_ref() == Some(&source) && phase.receipts.is_empty()
                            && phase.task_ids.is_empty() && phase.status == "accepted"
                        { phase.lead_agent_id = target.clone(); }
                    }
                }
                if ws.agents_asked.contains(&source) {
                    ws.agents_asked.retain(|id| id != &source);
                    if let Some(id) = &target && !participates(&ws, id) { ws.agents_asked.push(id.clone()); }
                }
                if !plan.paths.is_empty() {
                    ws.component_id = plan.to.as_ref().and_then(|m| m.agent.components.first()).cloned();
                }
            }
            if !redirected {
                // Keep the original operation, evidence, approval pins, ask
                // chain and private payloads. Never recreate an effect-bearing
                // message for a different agent or make a paused effect runnable.
                review_count += 1;
                let reason = if moving && target.is_none() { "component_gone_returned_to_sender" }
                    else if moving { "handover_requires_original_pins" }
                    else { "definition_changed_original_pins_retained" };
                if ws.lifecycle != WorkstackLifecycle::CancelRequested { ws.lifecycle = WorkstackLifecycle::NeedsReview; }
                if !ws.pending_reasons.iter().any(|r| r == reason) { ws.pending_reasons.push(reason.into()); }
                for message in unread {
                    if message.agent_id == source && moving { consume(message, &mut plan.updates)?; }
                }
            }
            open[0] += u32::from(participates(&ws, &source));
            open[1] += u32::from(target.as_ref().is_some_and(|id| participates(&ws, id)));
            plan.updates.push(change(&mut ws)?);
            Ok(())
        })?;
        if proposer.is_some() && !proposal_seen { return Err(RuntimeError::review("proposing request disappeared")); }
        if open.iter().any(|count| *count > step::MAX_AGENT_REQUESTS) {
            return Err(RuntimeError::review("handover exceeds active request capacity"));
        }
        if retired {
            plan.updates.push(update(format!("successor:{source}"), None, json!({
                "retired_agent_id":source, "successor_agent_id":target, "retired_at_unix_ms":now,
                "reason":kind,
            }))?);
        }
        plan.measurements["change"] = json!(kind);
        plan.measurements["source"] = json!(source);
        plan.measurements["destination"] = json!(target);
        plan.measurements["moved_requests"] = json!(moved_count);
        plan.measurements["review_requests"] = json!(review_count);
        plan.from.agent.open_request_count = open[0];
        plan.from.store(now, &plan.measurements, &mut plan.updates)?;
        if let Some(mut to) = plan.to {
            to.agent.open_request_count = open[1];
            to.store(now, &plan.measurements, &mut plan.updates)?;
        }
        append(ctx, plan.updates)?;
        let activity = ActivityDraft { detail: plan.measurements, ..ActivityDraft::default() };
        if let Err(error) = self.append_activity(ctx, &source, AgentActivityKind::OwnershipChanged, kind, activity) {
            tracing::warn!(%error, "ownership committed; activity mirror unavailable");
        }
        Ok(())
    }
}

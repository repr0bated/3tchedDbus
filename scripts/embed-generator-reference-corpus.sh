#!/usr/bin/env bash
# Without arguments (or --manifest-only), regenerate source data from the two
# local checkouts. --index is an explicit, offline Malkovich operation; it never
# runs on a chat turn and needs no provider credentials in this process.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
case ${1:---manifest-only} in
  --manifest-only|--index) ;;
  *) echo "usage: $0 [--manifest-only|--index]" >&2; exit 2 ;;
esac
# Always use the helper's committed control-plane binding, not a host session.
unset OP_3TCHEDFS_MOUNT
exec node --input-type=module - "$root" "${1:---manifest-only}" <<'NODE'
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const [, , root, mode] = process.argv;
const file = join(root, 'schemas/json-render/generator-reference-corpus.manifest.json');
const catalogPath = 'schemas/json-render/popart-generator-catalog.v1.json';
const references = '3tched.com/references';
const dashboard = `${references}/operation-dashboard-ui-07`;
const design = readFileSync(join(root, '.kiro/specs/chat-canvas-ui/current-design.md'), 'utf8');
const read = path => JSON.parse(readFileSync(path, 'utf8'));
const hash = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const tokens = text => Math.ceil(Buffer.byteLength(text) / 4);
const collection = 'generator_reference_voyage_4_lite';
const excluded = /\b(?:s6|netmaker|pairing|legacy transport|gnoppix|xfce|react|jsx|antigravity|tched_router|grpc-web|zeroclaw|local grinder|op-ml)\b/i;
const dated = /\b(?:19|20)\d{2}\b|\b\d{1,2}[/-]\d{1,2}[/-]\d{2}\b/;

// Captured prose includes claims about live state and obsolete routes. Keep
// only field names, short headings, and reusable labels, never rows or values.
const contentLabels = new Set([
  'Inspector', 'Goal', 'Decision', 'Tools Consulted', 'Trigger', 'Exit', 'Confidence',
  'Reasoning Episode Search', 'All outcomes', 'All plugins', 'Import', 'Export',
  'CPU %', 'Auth Mode', 'Provider', 'Model', 'Source', 'Sessions', 'Memory',
  'Configuration', 'Tool Catalog', 'Arguments (JSON)', 'nodes', 'edges', 'Validate',
  'Dimensions', 'Uptime', 'Completed', 'Failed', 'Avg Latency', 'Usage', 'Dropped',
  'Drop rate', 'Policy', 'Rationale', 'cores', 'devices', 'VLAN', 'Table', 'Match',
  'Actions', 'Modified', 'Parent', 'Last sent', 'Transferred', 'Recovery Order',
  'Object Tree', 'Changed Value', 'New Value', 'Filter', 'Auto-follow', 'Unary RPCs',
  'Server Streams', 'Streaming Methods', 'Page size', 'Request (JSON)', 'Response',
]);

function pageText(item, outline, spec) {
  const facts = { label: item.label, section: item.section === 'ZeroClaw' ? 'threetched' : item.section };
  const seen = new Set([item.label.toLowerCase()]);
  function collect(key, list) {
    const labels = [];
    for (const raw of list) {
      const label = raw.replace(/&amp;/g, '&').replace(/:\s*'.*'$/, '')
        .replace(/(?:…|\.{3}|:)$/, '').replace(/ \( metrics\)/, '').trim();
      if (!label || excluded.test(label) || dated.test(label) || seen.has(label.toLowerCase())) continue;
      if (key === 'labels' && !contentLabels.has(label)) continue;
      seen.add(label.toLowerCase());
      labels.push(label);
    }
    if (labels.length) facts[key] = labels;
  }
  for (const key of ['headings', 'tabs', 'fields', 'columns']) collect(key, outline[key]);
  collect('labels', outline.texts);
  // Sparse outlines sometimes contain just a heading. Supplement from the
  // captured column definitions, not the sample records or component tree.
  const records = [];
  const groups = new Set();
  for (const el of Object.values(spec.elements)) {
    if (el.type !== 'dashboardTable') continue;
    // Keep jointly occurring fields together. A shared column (e.g. Name)
    // can belong to distinct records. Never retain sample rows or layout.
    const fields = [...new Set(el.props.columns.map(col => col.label.trim())
      .filter(field => field && !excluded.test(field) && !dated.test(field)))];
    const key = JSON.stringify(fields);
    if (fields.length && !groups.has(key)) records.push(fields);
    groups.add(key);
  }
  if (records.length) {
    facts.records = records;
    if (facts.columns?.every(field => records.some(group => group.includes(field)))) delete facts.columns;
  }
  return `Subject structure only: ${JSON.stringify(facts)}`;
}

// A compact prop signature, not a second schema. Preserve nested shapes,
// optionality, enums, literal constraints, and mandatory writable bindings.
function shape(schema, depth = 0) {
  if (schema['x-required-binding']) return '$bindState';
  if ('const' in schema) return JSON.stringify(schema.const);
  if (schema.enum) return schema.enum.join('|');
  if (schema.anyOf) return schema.anyOf.map(s => shape(s, depth)).join('|');
  if (schema.type === 'array') return `[${shape(schema.items, depth + 1)}]`;
  if (schema.properties && depth < 4) {
    const props = Object.entries(schema.properties).filter(([, s]) => s.type !== 'null');
    return '{' + props.map(([key, s]) => {
      const optional = schema.required?.includes(key) ? '' : '?';
      return `${key}${optional}:${shape(s, depth + 1)}`;
    }).join(',') + '}';
  }
  return Array.isArray(schema.type) ? schema.type.join('|') : schema.type ?? 'value';
}

function generate() {
  const chunks = [];
  const seen = new Set();
  const local = path => join(root, '..', path);
  function add(kind, id, source_path, text) {
    const reason = excluded.test(text) ? 'retired' : dated.test(text) ? 'dated' : seen.has(text) ? 'duplicate' : null;
    if (reason) {
      console.error(`drop ${kind}:${id}: ${reason}`);
      return;
    }
    seen.add(text);
    chunks.push({ id: `${kind}:${id}`, source_path, kind, text });
  }
  const outlines = read(local(`${dashboard}/outlines.json`));
  const { menu_items } = read(local(`${dashboard}/manifest.json`));
  for (const item of menu_items) {
    const id = item.id;
    if (item.placeholder || ['services', 'netmaker', 'antigravity-llm', 'tched-router-config', 'assistant'].includes(id)) {
      console.error(`drop page:${id}: ${item.placeholder ? 'no source' : 'retired subject'}`);
      continue;
    }
    add('page', id, `${dashboard}/outlines.json#${id}`,
      pageText(item, outlines[id], read(local(`${dashboard}/${item.exampleSpec}`))));
  }
  for (const c of read(join(root, catalogPath)).components) {
    if (!c.purpose || !c.when) throw new Error(`Missing component guidance for ${c.name}`);
    const purpose = c.purpose.split(', e.g.')[0];
    const notes = [`${c.name}: ${purpose}`, `When: ${c.when}`, `Props: ${shape(c.props_schema)}`];
    if (c.slots.length) notes.push(`Slots: ${c.slots.join(',')}`);
    if (c.events.length) notes.push(`Events: ${c.events.join(',')}`);
    add('component', c.name, `${catalogPath}#${c.name}`, notes.join(' '));
  }
  const dir = `${references}/exemplars`;
  for (const name of readdirSync(local(dir)).filter(n => n.endsWith('.json')).sort()) {
    const path = `${dir}/${name}`;
    add('exemplar', name.slice(0, -5), path,
      `Design study only; illustrative local state, not live facts: ${JSON.stringify(read(local(path)))}`);
  }
  const manifest = {
    collection, model: 'voyage-4-lite', dims: 1024, ingest_at: 'seal_or_activate', runtime_ingest: false,
    design_hash: hash(design), repo: `canvas-${hash([design, chunks])}`, chunks,
  };
  writeFileSync(file, JSON.stringify(manifest, null, 2) + '\n');
  console.log(`Generated ${chunks.length} source chunks. No indexing performed.`);
}

function call(plugin, method, args) {
  const raw = execFileSync(join(root, 'deploy/scripts/3tchedfs-invoke.sh'),
    [plugin, method, JSON.stringify(args), '--confirm-side-effects'],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
  const receipt = JSON.parse(raw);
  const engine = receipt.result;
  if (receipt.plugin_id !== plugin || receipt.method !== method || engine?.plugin_id !== plugin ||
      engine.method !== method || engine.success !== true || !engine.result) {
    throw new Error(`Missing or mismatched ${plugin}.${method} receipt`);
  }
  return engine.result;
}

function index() {
  const manifest = read(file);
  if (manifest.collection !== collection || manifest.design_hash !== hash(design) ||
      manifest.repo !== `canvas-${hash([design, manifest.chunks])}`) {
    throw new Error('Regenerate the manifest for the current design before indexing');
  }
  const { canvas_index: group } = read('/etc/op-dbus/jev-questions.json');
  const ids = ['current', 'consistent', 'reusable'];
  const questions = Object.fromEntries(ids.map(id => {
    const q = group?.[id];
    if (q?.type !== 'noul' || !q.instructions || !q.criteria?.true || !q.criteria?.false) {
      throw new Error(`Missing or invalid canvas_index.${id} Noul`);
    }
    return [id, { type: q.type, instructions: q.instructions, criteria: q.criteria }];
  }));
  const accepted = [];
  let before = 0, after = 0, indexed = 0;
  for (const chunk of manifest.chunks) {
    before += tokens(chunk.text);
    const answers = call('jev', 'judge', { state: { chunk, design }, questions }).answers;
    for (const id of ids) {
      const score = answers?.[id]?.noul;
      if (!Number.isFinite(score) || score < 0 || score > 1) throw new Error(`Invalid ${id} Noul for ${chunk.id}`);
    }
    // Same NO_BELOW as op_agents::judgment. Unsettled is not rejection.
    const failed = ids.filter(id => answers[id].noul < 0.3);
    if (failed.length) {
      console.error(`drop ${chunk.id}: ${failed.join(', ')}`);
      continue;
    }
    const result = call('cognitive', 'code_index', {
      mode: 'source', collection, repo: manifest.repo, file_path: chunk.source_path, content: chunk.text,
    });
    if (result.collection !== collection || result.errors !== 0 || result.chunks_created !== 1 || result.chunks_upserted !== 1) {
      throw new Error(`Index receipt did not confirm one ${chunk.id} point`);
    }
    accepted.push(chunk.id);
    after += tokens(chunk.text);
    indexed++;
  }
  const updated = call('json_render', 'set_generator_context', {
    reference_version: manifest.repo, reference_ids: accepted,
  });
  if (updated.reference_version !== manifest.repo || updated.reference_ids?.length !== indexed) {
    throw new Error('Renderer SHM index selection was not acknowledged');
  }
  console.log(`${collection}: ${indexed}/${manifest.chunks.length} indexed; estimated content tokens ${before} -> ${after}`);
}

if (mode === '--index') index();
else generate();
NODE

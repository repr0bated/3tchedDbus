#!/usr/bin/env node
/**
 * Generate the ONE pop-art generator catalog shared by:
 *   - sealed chat_canvas_profile / application prompt
 *   - canvas validators
 *   - Svelte browser registry and reference export
 *
 * Source of truth inputs (not hand-copied catalogs):
 *   - crates/op-plugins/.../json_render_catalog_v019.rs  (sealed shadcn 0.19 schemas)
 *   - vendor/kiroween-ui/.../comic-components.ts         (Burst/SpeechBalloon/ReceiptCard)
 *   - native Svelte component contracts and layout compositions below
 *
 * Outputs (generated; do not edit by hand):
 *   - schemas/json-render/popart-generator-catalog.v1.json
 *   - crates/op-plugins/.../json_render_chat_canvas_contract.rs
 *   - crates/op-plugins/.../json_render_application_profile.json
 *   - vendor/kiroween-ui/.../catalog/generated/popart-catalog.ts
 *   - vendor/kiroween-ui/.../catalog/generated/composites.ts
 */
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const rustCatalog = join(root, 'crates/op-plugins/src/state_plugins/json_render_catalog_v019.rs');
const comicPath = join(root, 'vendor/kiroween-ui/ui/src/lib/catalog/comic-components.ts');

function extractRustComponents(src) {
  const components = [];
  const re =
    /component\(\s*"([^"]+)",\s*"([^"]+)",\s*serde_json::json!\((\{[\s\S]*?\})\),\s*&\[([^\]]*)\],\s*&\[([^\]]*)\],\s*"((?:\\.|[^"\\])*)"\s*,?\s*\)/g;
  let m;
  while ((m = re.exec(src))) {
    const [, name, category, schemaRaw, slotsRaw, eventsRaw, description] = m;
    const props_schema = JSON.parse(schemaRaw);
    const slots = [...slotsRaw.matchAll(/"([^"]+)"/g)].map((x) => x[1]);
    const events = [...eventsRaw.matchAll(/"([^"]+)"/g)].map((x) => x[1]);
    components.push({
      name,
      category,
      description: description.replace(/\\"/g, '"'),
      slots,
      events,
      props_schema,
      kind: 'primitive',
    });
  }
  if (components.length < 30) {
    throw new Error(`expected ≥30 primitives from catalog_v019, got ${components.length}`);
  }
  return components;
}

function extractComicComponents(src) {
  // Minimal parse of the comicCatalogComponents array entries by name blocks.
  const names = ['Burst', 'SpeechBalloon', 'ReceiptCard'];
  const out = [];
  for (const name of names) {
    const idx = src.indexOf(`name: '${name}'`);
    if (idx < 0) throw new Error(`missing comic component ${name}`);
    const block = src.slice(idx, idx + 800);
    const cat = block.match(/category:\s*'([^']+)'/)?.[1] ?? 'content';
    const desc = block.match(/description:\s*((?:'[^']*')|(?:"[^"]*"))/)?.[1]?.slice(1, -1) ?? name;
    // props_schema is object literal — keep permissive closed object for generator
    let props_schema;
    if (name === 'Burst') {
      props_schema = {
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        properties: { event: { type: 'string' } },
        required: ['event'],
        additionalProperties: false,
      };
    } else if (name === 'SpeechBalloon') {
      props_schema = {
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        properties: {
          text: { type: 'string' },
          speaker: { type: ['string', 'null'] },
        },
        required: ['text'],
        additionalProperties: false,
      };
    } else {
      props_schema = {
        $schema: 'http://json-schema.org/draft-07/schema#',
        type: 'object',
        properties: {
          receipt: { type: 'object', additionalProperties: true },
          anchored: { type: ['boolean', 'null'] },
        },
        required: ['receipt'],
        additionalProperties: false,
      };
    }
    out.push({
      name,
      category: cat,
      description: desc,
      slots: [],
      events: [],
      props_schema,
      kind: 'primitive',
    });
  }
  return out;
}

const draft = 'http://json-schema.org/draft-07/schema#';
const str = (maxLength = 400) => ({ type: 'string', maxLength });
const label = { ...str(), pattern: '\\S' };
const bool = { type: 'boolean' };
const percent = { type: 'number', minimum: 0, maximum: 100 };
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const choice = (...values) => ({ type: 'string', enum: values });
const nullable = (schema) => ({ anyOf: [schema, { type: 'null' }] });
const list = (items, maxItems, minItems = 0) => ({ type: 'array', items, minItems, maxItems });
const record = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
const tone = choice('neutral', 'info', 'success', 'warning', 'danger');
const status = choice('default', 'ok', 'warn', 'danger', 'info');
const id = { ...str(80), pattern: '^[a-zA-Z][a-zA-Z0-9_-]*$' };
const localPath = { ...str(512), pattern: '^/[^/]' };
const target = { ...str(128), pattern: '^[A-Za-z_][A-Za-z0-9_.-]*$' };
const localUrl = { ...str(1024), pattern: '^(/[^/\\\\\\s]|#)[^\\\\\\s]*$' };

const usage = {
  Card: 'Group related details and actions under a short title.',
  Stack: 'Arrange a sequence with explicit spacing or alignment.',
  Grid: 'Compare peer records in responsive columns.',
  Separator: 'Mark a change of topic within a section.',
  Tabs: 'Switch between peer views using a shared selection.',
  Accordion: 'Let readers scan questions and expand answers.',
  Collapsible: 'Hide secondary content until requested.',
  Dialog: 'Focus attention on a short decision or form.',
  Drawer: 'Show secondary controls without replacing the main view.',
  Carousel: 'Browse a small ordered collection one item at a time.',
  Table: 'Compare uniform rows under simple column headings.',
  Heading: 'Introduce a section; preserve heading order.',
  Text: 'Explain a result or give short instructions.',
  Image: 'Show a local image with a meaningful text alternative.',
  Avatar: 'Identify a person or team alongside their name.',
  Badge: 'Mark a short category or state beside the subject.',
  Alert: 'Explain a problem or consequence and what to do next.',
  Progress: 'Show measurable progress toward a known total.',
  Skeleton: 'Reserve space while specific data is loading.',
  Spinner: 'Announce work whose duration is unknown.',
  Tooltip: 'Supplement a visible label with nonessential help.',
  Popover: 'Offer optional context on explicit activation.',
  Input: 'Collect a single line of local input.',
  Textarea: 'Edit a longer note or description.',
  Select: 'Choose one option from a list of strings.',
  Checkbox: 'Select independent options in a form.',
  Radio: 'Choose one of a few visible alternatives.',
  Switch: 'Toggle a local setting immediately.',
  Slider: 'Explore a bounded numeric range.',
  Button: 'Trigger one explicit action; label it with the outcome.',
  Link: 'Navigate to a local destination, never execute a command.',
  DropdownMenu: 'Offer a compact list of secondary choices.',
  Toggle: 'Switch a single pressed state.',
  ToggleGroup: 'Select related modes from a compact group.',
  ButtonGroup: 'Switch between mutually exclusive views.',
  Pagination: 'Navigate a long result set one page at a time.',
  Burst: 'Emphasize a real event, not an invented result.',
  SpeechBalloon: 'Attribute a short quote to its speaker.',
  ReceiptCard: 'Show an actual operation receipt, never simulate success.',
};

function tighten(component) {
  const { name, props_schema: schema } = component;
  const props = schema.properties;
  // Nullable upstream defaults may be omitted. CSS never comes from a spec.
  schema.required = (schema.required ?? []).filter((key) => {
    const field = props[key];
    return !field.type?.includes('null') && !field.anyOf?.some((s) => s.type === 'null');
  });
  if (props.className) props.className = { type: 'null' };
  if (props.checks) props.checks = { type: 'null' };
  if (props.validateOn) props.validateOn = { type: 'null' };
  if (props.label) props.label = label;
  if (props.name) props.name = label;
  if (props.src) props.src = nullable(localUrl);
  if (props.href) props.href = localUrl;
  if (props.openPath) props.openPath = localPath;
  if (name === 'Card' || name === 'Badge') props.tone = nullable(status);
  if (name === 'Grid') props.columns = nullable(integer(1, 6));
  if (name === 'ToggleGroup') {
    props.value = { anyOf: [props.value, { ...list(label, 128), uniqueItems: true }] };
  }
  if (name === 'Heading' || name === 'Badge') props.text = label;
  if (name === 'Image') Object.assign(props, {
    alt: label, src: localUrl, width: nullable(integer(1, 4096)), height: nullable(integer(1, 4096)),
  });
  if (name === 'Image') schema.required.push('src');
  if (name === 'Input') {
    props.type = nullable(choice('text', 'email', 'number'));
    component.events.push('change');
  }
  if (name === 'Textarea') {
    props.rows = nullable(integer(1, 30));
    component.events.push('change');
  }
  if (name === 'Skeleton') {
    props.width = props.height = { type: 'null' };
  }
  if (name === 'Table') {
    props.columns = list(label, 16, 1);
    props.rows = list(list(str(4000), 16), 500);
    props.caption = label;
    schema.required.push('caption');
  }
  if (name === 'Pagination') {
    props.page = nullable(integer(1, 10000));
    props.totalPages = integer(1, 10000);
  }
  if (name === 'Slider') props.step = nullable({ type: 'number', exclusiveMinimum: 0 });
  if (name === 'Progress') {
    props.value.minimum = 0;
    props.max = nullable({ type: 'number', exclusiveMinimum: 0 });
  }
  if (['Slider', 'Progress', 'Spinner'].includes(name)) schema.required.push('label');
  for (const [key, field] of Object.entries(props)) {
    if (field.type === 'array') {
      field.maxItems ??= 128;
      if (['tabs', 'items', 'buttons', 'options'].includes(key)) field.minItems = 1;
    }
  }
  if (name === 'ReceiptCard') {
    props.receipt = { type: 'object', maxProperties: 64 };
  }
  if (props.checks) component.description = usage[name];
  return { ...component, purpose: component.description, when: usage[name] };
}

function nativeComponents() {
  const long = str(20000);
  const title = label;
  const text = str();
  const tree = (depth) => list(record({
    label, detail: text, ...(depth > 1 ? { children: tree(depth - 1) } : {}),
  }, ['label']), 100);
  const element = (name, purpose, when, properties, required, extra = {}) => ({
    name, purpose, when, kind: 'primitive', category: 'content', events: [], slots: [],
    props_schema: { $schema: draft, ...record(properties, required) }, ...extra,
  });
  const group = { slots: ['default'], category: 'layout' };
  const input = {
    category: 'application', events: ['change'], required_bindings: ['value'],
  };
  return [
    element('container', 'Vertical layout.', 'Stack sections in reading order.',
      { className: { type: 'null' } }, [], group),
    element('row', 'Wrapping horizontal layout.', 'Place related labels or controls side by side.',
      { className: { type: 'null' } }, [], group),
    element('pageHeader', 'Page title and context.', 'Introduce the main task once, above its sections.',
      { title, subtitle: nullable(str(1200)) }, ['title']),
    element('stat', 'Compact metric with unit and trend.', 'Compare a few key quantities or status values.',
      { label, value: { type: ['string', 'number'], maxLength: 400 }, sub: text, variant: status,
        unit: nullable(text), trend: nullable(choice('up', 'down', 'flat')) }, ['label', 'value']),
    element('statusBanner', 'Titled status message.', 'Explain the scope or freshness of a whole view.',
      { title, message: str(4000), tone: status }, ['title', 'message']),
    element('splitPane', 'Two complementary regions.', 'Place an overview beside a detail view.',
      { direction: choice('vertical', 'horizontal') }, [], group),
    element('schemaRenderer', 'Schema renderer projection.', 'Inspect the schema renderer state exposed to this identity.', {}),
    element('notesPanel', 'Titled list of notes.', 'Explain steps, dependencies or policy in a compact block.',
      { title, subtitle: text, notes: list(record({ title, desc: str(4000) }), 64, 1) }, ['title', 'notes']),
    element('kv', 'One labeled value.', 'Present a field in a record or detail panel.',
      { label, value: { type: ['string', 'number', 'boolean'], maxLength: 4000 },
        kind: choice('schema', 'number', 'identity', 'datetime', 'locale', 'text') }, ['label', 'value']),
    element('streamObject', 'Read-only object from the mounted state feed.', 'Inspect data already disclosed by a plugin.',
      { pluginId: target, member: { ...str(512), minLength: 1 } }, ['pluginId']),
    element('catalogIndex', 'Index of available catalog components.', 'Discover the rendering vocabulary of this session.', {}),
    element('dashboardPanel', 'Titled dashboard section.', 'Organize related controls or reports beneath a shared explanation.',
      { title, subtitle: text, tone }, ['title'], group),
    element('dashboardDisclosure', 'Expandable details.', 'Keep secondary evidence or long explanations nearby.',
      { title, summary: text, initiallyOpen: bool }, ['title'], group),
    element('dashboardMetric', 'Metric with explanatory detail.', 'Highlight a single reading with its context.',
      { label, value: text, detail: text, tone }, ['label', 'value']),
    element('dashboardKeyValues', 'Labeled facts.', 'Summarize configuration or identity fields.',
      { title, rows: list(record({ label, value: long }), 100) }, ['rows']),
    element('dashboardTable', 'Captioned table with identified rows.', 'Compare records with named columns and a meaningful empty state.',
      { caption: label, columns: list(record({ id, label }), 16, 1),
        rows: list(record({ id: label, cells: list(text, 16) }), 500), emptyLabel: text }, ['caption', 'columns', 'rows']),
    element('dashboardTabs', 'Labeled text tabs.', 'Let readers switch between short peer explanations.',
      { label, initialTab: text, tabs: list(record({ id: label, label, content: long }), 12, 1) }, ['label', 'tabs']),
    element('dashboardFormPreview', 'Read-only form illustration.', 'Explain field choices, not collect or submit input.',
      { title, fields: list(record({ id, label, type: choice('text', 'email', 'number', 'textarea', 'select', 'toggle'),
        value: text, options: list(text, 30), checked: bool, help: text }, ['id', 'label', 'type']), 30) }),
    element('dashboardProgress', 'Labeled percentage.', 'Show completion or utilization on a 0–100 scale.',
      { label, value: percent, detail: text }, ['label', 'value']),
    element('dashboardBarChart', 'Labeled percentage bars.', 'Compare proportions on a common scale.',
      { title, bars: list(record({ label, value: percent }), 30) }),
    element('dashboardEventLog', 'Chronological events.', 'Explain what happened, when and in what order.',
      { title, entries: list(record({ time: label, title, detail: long, tone }, ['time', 'title']), 100) }),
    element('dashboardStatus', 'Health or state label.', 'Make a status explicit without relying on color.',
      { label, detail: text, tone }, ['label', 'tone']),
    element('dashboardCode', 'Escaped, non-executable text.', 'Show a configuration excerpt or structured output.',
      { title, language: text, code: long }, ['title', 'code']),
    element('dashboardTree', 'Nested resource hierarchy.', 'Explain parent and child relationships.',
      { title, nodes: tree(6) }),
    element('dashboardTopology', 'Labeled nodes and connections.', 'Compare linked resources rather than a strict hierarchy.',
      { title, nodes: list(record({ id: label, label, detail: text, x: percent, y: percent }, ['id', 'label', 'x', 'y']), 100),
        edges: list(record({ from: label, to: label, label: text }, ['from', 'to']), 200) }),
    element('notebookHeader', 'Notebook title and source count.', 'Identify the collection being explored.',
      { title, sourceCount: integer(0, 100000), url: { ...text, pattern: '^https://[^\\\\\\s]+$' }, emoji: str(16) },
      ['title', 'sourceCount']),
    element('notebookSourceList', 'Read-only source list.', 'Identify the documents behind a notebook.',
      { sources: list(record({ id: label, title }), 200) }),
    element('applicationButton', 'Explicit user action.', 'Run one labeled local change or granted operation on press.',
      { label, variant: nullable(choice('primary', 'secondary', 'danger')), disabled: nullable(bool) },
      ['label'], { category: 'application', events: ['press'] }),
    element('applicationInput', 'Labeled local text editor.', 'Bind a query or form value to writable local state.',
      { label, name: label, placeholder: nullable(text), value: str(4000) }, ['label', 'value'],
      { ...input, events: ['change', 'submit', 'focus', 'blur'] }),
    element('applicationSelect', 'Labeled choice from structured options.', 'Choose an id from a list of named records.',
      { label, name: label, value: text, options: list(record({ id: label, name: label }), 4096),
        valueField: { const: 'id' }, labelField: { const: 'name' } },
      ['label', 'value', 'options', 'valueField', 'labelField'],
      { ...input, string_item_fields: { options: ['valueField', 'labelField'] } }),
    element('applicationOverlay', 'Collapsible group of application controls.', 'Keep a supporting panel within reach of the main task.',
      { title, panel: choice('chat', 'models'), collapsed: bool }, ['title'],
      { ...group, category: 'application', events: ['open', 'close'] }),
  ];
}

const writable = {
  Input: 'value', Textarea: 'value', Select: 'value', Checkbox: 'checked', Switch: 'checked',
  Radio: 'value', Slider: 'value', Tabs: 'value', DropdownMenu: 'value', Toggle: 'pressed',
  ToggleGroup: 'value', ButtonGroup: 'selected', Pagination: 'page',
  applicationInput: 'value', applicationSelect: 'value',
};

function finalize(component) {
  const { name, purpose, when, props_schema: schema } = component;
  if (!purpose || !when) throw new Error(`missing component guidance: ${name}`);
  component.description = `${purpose} ${when}`;
  schema.description = purpose;
  schema['x-when'] = when;
  const writableKey = writable[name];
  if (writableKey) {
    schema.properties[writableKey] = { ...schema.properties[writableKey], 'x-bindable': true };
  }
  if (name === 'container' || name === 'row') {
    component.kind = 'composite';
    component.expansion = {
      root: 'layout',
      elements: {
        layout: {
          type: 'Stack',
          props: { direction: name === 'row' ? 'horizontal' : 'vertical', gap: 'md' },
          children: { $slot: 'default' },
        },
      },
    };
  }
  for (const key of component.required_bindings ?? []) schema.properties[key]['x-required-binding'] = true;
  function bound(field) {
    if (field.type?.includes('string')) field.maxLength ??= 4000;
    if (field.type === 'array') field.maxItems ??= 128;
    for (const child of Object.values(field.properties ?? {})) bound(child);
    for (const child of field.anyOf ?? []) bound(child);
    if (field.items) bound(field.items);
  }
  bound(schema);
  return component;
}

function actions(application = false) {
  const properties = {
    plugin: target, method: target, arguments: { type: 'object', maxProperties: 128 },
    resultStatePath: localPath,
  };
  const required = ['plugin', 'method', 'arguments'];
  if (application) {
    properties.capability = { ...str(256), minLength: 1 };
    required.push('capability');
  }
  return [
    {
      name: 'setState',
      description: 'Write local view state at a literal JSON pointer, never /plugins.',
      params_schema: { $schema: draft, ...record({ statePath: localPath, value: {} }) },
    },
    {
      name: 'invokePlugin',
      description: 'Only on explicit button press, request a granted method through the mounted door. No automatic retries.',
      params_schema: { $schema: draft, ...record(properties, required) },
    },
  ];
}

function sha256(text) {
  return createHash('sha256').update(text).digest('hex');
}

function main() {
  const rustSrc = readFileSync(rustCatalog, 'utf8');
  const comicSrc = readFileSync(comicPath, 'utf8');
  const primitives = [...extractRustComponents(rustSrc), ...extractComicComponents(comicSrc)].map(tighten);
  const byName = new Map();
  for (const component of [...primitives, ...nativeComponents()]) {
    const key = component.name.toLowerCase();
    if (byName.has(key)) throw new Error(`duplicate component ${component.name}`);
    byName.set(key, finalize(component));
  }
  const all = [...byName.values()].sort((a, b) => a.name.localeCompare(b.name, 'en'));

  const limits = { max_bytes: 200000, max_elements: 256, max_depth: 20 };
  const catalog = {
    format: '3tched.popart-generator-catalog.v1',
    style: 'pop-art',
    id: '3tched-chat-canvas-v1',
    limits,
    components: all,
    actions: actions(),
    evidence: {
      repository: 'github.com/repr0bated/odbus-verified',
      source: 'generated from json_render_catalog_v019 + comic-components + native Svelte contracts',
      assurance: 'source_checked',
    },
  };

  const catalogJson = `${JSON.stringify(catalog, null, 2)}\n`;
  const catalogPath = join(root, 'schemas/json-render/popart-generator-catalog.v1.json');
  mkdirSync(dirname(catalogPath), { recursive: true });
  writeFileSync(catalogPath, catalogJson);

  const chatExport = {
    format: '3tched.canvas-profile.v1',
    limits,
    components: all.map(({ name, category, description, slots, events, props_schema }) => ({
      name, category, description, slots, events, props_schema,
    })),
    actions: catalog.actions,
  };
  const compact = JSON.stringify(chatExport);
  const digest = sha256(compact);
  const revision = 'popart-generator-catalog';
  const contractOut = join(
    root,
    'crates/op-plugins/src/state_plugins/json_render_chat_canvas_contract.rs',
  );
  writeFileSync(
    contractOut,
    `//! Generated by scripts/generate-popart-catalog.mjs from the unified pop-art
//! generator catalog. Do not edit; re-run the generator instead.

pub(crate) const SOURCE_REPOSITORY: &str = "github.com/repr0bated/odbus-verified";
pub(crate) const SOURCE_REVISION: &str = "${revision}";
/// sha256 of PROFILE_JSON.
pub(crate) const PROFILE_SHA256: &str = "${digest}";
pub(crate) const PROFILE_JSON: &str = r####"${compact}"####;
`,
  );

  // Whole-application actions additionally carry an explicit target contract pin.
  const appProfile = {
    format: '3tched.application-profile.v1',
    limits,
    components: all.map((c) => {
      const row = {
        name: c.name,
        description: c.description,
        slots: c.slots,
        events: c.events ?? [],
        props_schema: c.props_schema,
      };
      if (c.required_bindings?.length) row.required_bindings = c.required_bindings;
      if (c.string_item_fields && Object.keys(c.string_item_fields).length) {
        row.string_item_fields = c.string_item_fields;
      }
      return row;
    }),
    actions: actions(true),
  };
  writeFileSync(
    join(root, 'crates/op-plugins/src/state_plugins/json_render_application_profile.json'),
    `${JSON.stringify(appProfile, null, 2)}\n`,
  );

  // TypeScript sealed list + composites map for the browser.
  const tsDir = join(root, 'vendor/kiroween-ui/ui/src/lib/catalog/generated');
  mkdirSync(tsDir, { recursive: true });
  const sealed = all.map(({ name, category, description, slots, events, props_schema, kind }) => ({
    name,
    category,
    description,
    slots,
    events: events ?? [],
    props_schema,
    kind,
  }));
  writeFileSync(
    join(tsDir, 'popart-catalog.ts'),
    `/* Generated by scripts/generate-popart-catalog.mjs — do not edit. */
import type { SealedComponent } from '../sealed-catalog';

export const POPART_CATALOG_ID = '3tched-chat-canvas-v1' as const;
export const POPART_STYLE = 'pop-art' as const;
export const POPART_CATALOG_SHA256 = '${sha256(catalogJson)}' as const;

export type PopartComponent = SealedComponent & { kind?: 'primitive' | 'composite' };

export const popartCatalogComponents: PopartComponent[] = ${JSON.stringify(sealed, null, 2)} as const;

export const popartPrimitiveNames = new Set(
  popartCatalogComponents.filter((c) => c.kind !== 'composite').map((c) => c.name)
);
`,
  );

  const expansions = Object.fromEntries(
    all.filter((c) => c.kind === 'composite').map((c) => [c.name, c.expansion]),
  );
  writeFileSync(
    join(tsDir, 'composites.ts'),
    `/* Generated by scripts/generate-popart-catalog.mjs — do not edit. */
/** Composite expansions: data trees of sealed primitives (no scripts). */
export type ExpansionNode = {
  type: string;
  props: Record<string, unknown>;
  children?: string[] | { $slot: string };
};

export type Expansion = {
  root: string;
  elements: Record<string, ExpansionNode>;
};

export const compositeExpansions: Record<string, Expansion> = ${JSON.stringify(expansions, null, 2)} as const;
`,
  );

  // Copy compact catalog for Rust include_str consumers.
  const genRustDir = join(root, 'crates/op-plugins/src/state_plugins/generated');
  mkdirSync(genRustDir, { recursive: true });
  writeFileSync(join(genRustDir, 'popart_generator_catalog.json'), catalogJson);
  writeFileSync(
    join(genRustDir, 'mod.rs'),
    `//! Generated pop-art catalog embeds. Re-run \`node scripts/generate-popart-catalog.mjs\`.
pub const POPART_GENERATOR_CATALOG_JSON: &str =
    include_str!("popart_generator_catalog.json");
`,
  );

  console.log(
    JSON.stringify(
      {
        primitives: all.length - Object.keys(expansions).length,
        composites: Object.keys(expansions).length,
        total: all.length,
        digest,
        catalogPath,
        contractOut,
      },
      null,
      2,
    ),
  );
}

main();

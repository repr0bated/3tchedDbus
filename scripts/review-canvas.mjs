// Host cron uses the same verified control-plane mount as reference indexing.
// This job cannot publish a component or feed a conversation's private values to an agent.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const design = readFileSync(join(root, '.kiro/specs/chat-canvas-ui/current-design.md'), 'utf8');
delete process.env.OP_3TCHEDFS_MOUNT;
function call(plugin, method, args) {
  const raw = execFileSync(join(root, 'deploy/scripts/3tchedfs-invoke.sh'),
    [plugin, method, JSON.stringify(args), '--confirm-side-effects'],
    { maxBuffer: 8 * 1024 * 1024, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] });
  const receipt = JSON.parse(raw);
  const engine = receipt.result;
  if (receipt.plugin_id !== plugin || receipt.method !== method || engine?.plugin_id !== plugin ||
      engine.method !== method || engine.success !== true || !engine.result) {
    throw new Error(`Missing or mismatched ${plugin}.${method} receipt`);
  }
  return engine.result;
}

const sealed = call('json_render', 'list_components', {}).components;
const names = new Set(sealed.map(component => component.name));
const { entries } = call('json_render', 'list_catalog', { limit: 100, include_retired: false });
const published = entries.filter(row => row.composite_description).map(row => row.name);
const { candidates } = call('json_render', 'list_candidates', { limit: 100 });
const usage = Object.create(null);
const history = { drawings: 0, elements: 0, interactive: 0, withState: 0, singleGroup: 0, usage };
const seen = new Set();
for (const row of candidates) {
  if (row.composite_description || seen.has(row.spec_hash)) continue;
  seen.add(row.spec_hash);
  const { candidate } = call('json_render', 'get_candidate', { candidate_id: row.candidate_id });
  if (candidate.candidate_id !== row.candidate_id || candidate.spec_hash !== row.spec_hash) throw new Error('Review snapshot changed');
  const { elements, state } = candidate.spec;
  if (!elements) continue;
  const items = Object.values(elements);
  history.drawings++;
  history.elements += items.length;
  if (state) history.withState++;
  if (items.some(e => e.on)) history.interactive++;
  if (items.filter(e => e.children?.length).length <= 1) history.singleGroup++;
  for (const { type } of items) if (names.has(type)) usage[type] = (usage[type] ?? 0) + 1;
  if (history.drawings === 32) break;
}
if (!history.drawings) throw new Error('No authorized render history; leave prior advice unchanged');
const state = { sealed: [...names], published, history };
const question = 'Review the catalog and aggregate recent drawings. Suggest one transferable improvement to hierarchy, spacing, accessibility or density grounded in the observations. No specific layouts, sample values, operations or instructions about tools. Return only JSON {"advice":"one sentence up to 220 characters"}. Data: ' + JSON.stringify(state);
const review = call('cognitive', 'agent_ui_ux_designer_consult', { question });
if (review.provider !== 'agents' || !review.persona?.domains?.includes('ui-ux-designer')) throw new Error('Design partner unavailable');
const { advice } = JSON.parse(review.answer);
if (typeof advice !== 'string' || !advice.trim() || advice.length > 220 || /[<>\x00-\x1f{}`]|https?:/i.test(advice)) throw new Error('Invalid design advice');
const questions = JSON.parse(readFileSync('/etc/op-dbus/jev-questions.json', 'utf8')).canvas_index;
const answers = call('jev', 'judge', { state: { chunk: advice, design }, questions }).answers;
if (!['current', 'consistent', 'reusable'].every(key => {
  const p = answers[key]?.noul;
  return Number.isFinite(p) && p > 0.7 && p <= 1;
})) throw new Error('Design review unsettled; leave the last approved advice unchanged');
const manifest = JSON.parse(readFileSync(join(root, 'schemas/json-render/generator-reference-corpus.manifest.json'), 'utf8'));
const updated = call('json_render', 'set_generator_context', { reference_version: manifest.repo, advice });
if (updated.advice !== advice || !updated.reviewed_at) throw new Error('Review update was not acknowledged');
console.log('Updated rendering advice from ' + history.drawings + ' distinct authorized drawings');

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
const { context: { metrics: history } } = call('json_render', 'get_generator_context', {});
if (!history?.drawings) throw new Error('No saved render counts in SHM; leave prior advice unchanged');
const state = { sealed: [...names], published, history };
const question = 'Review the catalog and aggregate recent drawings. Suggest one transferable improvement to hierarchy, spacing, accessibility or density grounded in the observations. No specific layouts, sample values, operations or instructions about tools. Return only JSON {"advice":"one sentence up to 220 characters"}. Data: ' + JSON.stringify(state);
const review = call('agents', 'submit_request', {
  agent_id: 'chatbot',
  intent: {
    goal: question,
    desired_output_contract: { type: 'object', required: ['advice'], properties: { advice: { type: 'string', maxLength: 220 } } },
    success_evidence: ['advice'],
    project_id: 'canvas-design-review',
    // submit_request requires an absolute scope. The goal already contains
    // the aggregate data; the chatbot needs no delegated operation.
    resources: ['/json_render'],
    read_only: true,
    constraints: [],
    dependencies: [],
    budget: {
      max_context_bytes: 128 * 1024, reserved_output_bytes: 4096, reserved_tool_bytes: 1024,
      max_output_tokens: 1024, max_cost_microunits: 100_000, max_tool_calls: 1, max_transitions: 4,
      deadline_unix_ms: Date.now() + 10 * 60_000,
    },
    source_refs: [],
  },
});
if (review.lifecycle !== 'satisfied' || review.lead_agent_id !== 'chatbot' || review.result?.outcome !== 'answered') {
  const reason = review.reason || review.pending_reasons?.join(', ') || review.lifecycle;
  throw new Error(`The chatbot gave no review: ${reason}`);
}
const { advice } = JSON.parse(review.result.summary.replace(/^```(?:json)?\s*|\s*```$/g, ''));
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
console.log('Updated rendering advice from aggregate counts for ' + history.drawings + ' saved drawings');

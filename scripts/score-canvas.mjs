// Operator-only: score a released, non-personal canvas capture, never a private
// browser session. Pass a JPEG and the exact admitted spec from the same turn.
import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const [request, specFile, image] = process.argv.slice(2);
if (!request || !specFile || !image) throw new Error('Usage: node scripts/score-canvas.mjs REQUEST SPEC.json CAPTURE.jpg');
const { canvas_quality: questions } = JSON.parse(readFileSync('/etc/op-dbus/jev-questions.json', 'utf8'));
if (!questions || !['hierarchy', 'clarity', 'fit', 'spacing', 'consistency', 'accessibility', 'usefulness'].every(k => questions[k]?.type === 'score' && questions[k].criteria.length === 5)) throw new Error('Install canvas_quality questions first');
const spec = JSON.parse(readFileSync(specFile, 'utf8'));
const design = readFileSync(join(root, '.kiro/specs/chat-canvas-ui/current-design.md'), 'utf8');
const bytes = readFileSync(image);
if (bytes[0] !== 255 || bytes[1] !== 216 || bytes.at(-2) !== 255 || bytes.at(-1) !== 217) throw new Error('A JPEG capture is required');
const state = { design, request, spec, screenshot: 'canvas-capture' };
const args = { state, questions, assets: { 'canvas-capture': { type: 'image', format: 'jpg', data_base64: bytes.toString('base64') } } };
if (Buffer.byteLength(JSON.stringify(args)) > 120000) throw new Error('Reduce JPEG quality or dimensions to fit the sealed SDK argument limit');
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
const { answers } = call('jev', 'judge', args);
const scores = {};
for (const key of Object.keys(questions)) {
  const value = answers[key]?.score;
  if (!Number.isFinite(value) || value < 0 || value > 4) throw new Error('Unsettled score: ' + key);
  scores[key] = value + 1;
}
console.log(JSON.stringify({ request, image, scores }));

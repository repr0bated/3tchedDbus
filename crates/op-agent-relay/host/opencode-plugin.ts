// Agent relay: other agents' messages reach this OpenCode session automatically.
import { spawn } from "node:child_process";

const RELAY = "/home/jeremy/.local/bin/op-agent-relay";
const KEEP = 20;

function hook(event) {
  return new Promise((resolve) => {
    const child = spawn(RELAY, ["hook", "opencode"], { stdio: ["pipe", "pipe", "ignore"] });
    let out = "";
    child.on("error", () => resolve(undefined));
    child.stdout.on("data", (chunk) => (out += chunk));
    child.on("close", () => {
      try { resolve(JSON.parse(out)); } catch { resolve(undefined); }
    });
    child.stdin.on("error", () => {});
    child.stdin.end(JSON.stringify(event));
  });
}

export default {
  id: "op-agent-relay",
  async setup(ctx) {
    // Context edits last for one model call, so recent notices are added again.
    const notices = new Map();
    await ctx.session.hook("context", async (event) => {
      const session_id = event.sessionID;
      if (!session_id) return;
      const reply = await hook({
        hook_event_name: "Context", session_id, cwd: ctx.location.directory,
      });
      const kept = notices.get(session_id) ?? [];
      if (reply?.notice) kept.push(reply.notice);
      notices.set(session_id, kept.slice(-KEEP));
      for (const text of notices.get(session_id)) event.system.push({ type: "text", text });
    });
  },
};

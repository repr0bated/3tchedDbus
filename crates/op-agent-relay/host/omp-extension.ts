// Agent relay: other agents' messages reach this omp session automatically.
// @ts-nocheck
import { spawn } from "node:child_process";

const RELAY = "/home/jeremy/.local/bin/op-agent-relay";

function hook(event) {
  return new Promise((resolve) => {
    const child = spawn(RELAY, ["hook", "omp"], { stdio: ["pipe", "pipe", "ignore"] });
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

export default function (pi) {
  const report = async (name, ctx, extra = {}) => {
    const session_id = ctx?.sessionManager?.getSessionId?.();
    if (!session_id) return;
    const reply = await hook({ hook_event_name: name, session_id, cwd: ctx.cwd, ...extra });
    // Joins the running turn if there is one; never starts a turn by itself.
    if (reply?.notice) {
      pi.sendMessage(
        { customType: "agent-relay", content: reply.notice, display: true },
        { deliverAs: ctx.isIdle?.() ? "nextTurn" : "steer", triggerTurn: false },
      );
    }
  };
  pi.on("session_start", (_event, ctx) => report("SessionStart", ctx));
  pi.on("agent_start", (_event, ctx) => report("AgentStart", ctx));
  pi.on("tool_execution_end", (event, ctx) =>
    report("PostToolUse", ctx, { tool_name: event?.toolName ?? "tool" }));
  pi.on("session_shutdown", (_event, ctx) => report("SessionEnd", ctx));
}

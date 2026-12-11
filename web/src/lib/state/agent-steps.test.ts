import test from "node:test";
import assert from "node:assert/strict";
import { applyAgentEvent, applyAgentMeta, emptyMeta, stepsFromTrace, type AgentEvent, type AgentStep } from "./agent-steps.ts";

const run = (evs: AgentEvent[]): AgentStep[] => evs.reduce<AgentStep[]>(applyAgentEvent, []);

test("a normal call goes call -> verdict -> result", () => {
  const s = run([
    { event: "tool_call", call_id: "c1", tool: "code_scan", arguments: { code: "x" } },
    { event: "tool_verdict", call_id: "c1", verdict: "allow", score: 0.2, reason: "read" },
    { event: "tool_result", call_id: "c1", ok: true, preview: "{}", size: 2 },
  ]);
  assert.equal(s.length, 1);
  assert.equal(s[0].verdict, "allow");
  assert.deepEqual(s[0].result, { ok: true, preview: "{}", withheld: undefined, declined: undefined, filtered: undefined, size: 2, truncated: undefined });
});

test("a confirmation request marks the step as waiting until a result arrives", () => {
  let s = run([
    { event: "tool_call", call_id: "c1", tool: "web_fetch", arguments: { url: "https://x" } },
    { event: "tool_verdict", call_id: "c1", verdict: "confirm", card: { held_because: ["not in your request"] } },
    { event: "tool_confirm", call_id: "c1", run_id: "r1", card: { held_because: ["not in your request"] } },
  ]);
  assert.equal(s[0].awaiting, true);
  assert.equal(s[0].runId, "r1");
  s = applyAgentEvent(s, { event: "tool_result", call_id: "c1", ok: false, declined: true, preview: "You declined" });
  assert.equal(s[0].awaiting, false);
  assert.equal(s[0].result?.declined, true);
});

test("events for other calls do not touch a step", () => {
  const s = run([
    { event: "tool_call", call_id: "a", tool: "t", arguments: {} },
    { event: "tool_call", call_id: "b", tool: "t", arguments: {} },
    { event: "tool_verdict", call_id: "b", verdict: "block", reason: "bad" },
  ]);
  assert.equal(s[0].verdict, undefined);
  assert.equal(s[1].verdict, "block");
});

test("a duplicate tool_call frame does not add a second step; unknown events are ignored", () => {
  const ev: AgentEvent = { event: "tool_call", call_id: "a", tool: "t", arguments: {} };
  assert.equal(run([ev, ev]).length, 1);
  assert.equal(run([{ event: "agent_step", step: 1 }, { event: "agent_start", run_id: "r" }]).length, 0);
});

test("a call refused before L4 shows its reason", () => {
  const s = run([{ event: "tool_call", call_id: "a", tool: "rm", arguments: {}, verdict: "unknown_tool" }]);
  assert.equal(s[0].verdict, "unknown_tool");
});

test("a stored trace rebuilds steps with their outcomes", () => {
  const s = stepsFromTrace([
    { call_id: "1", tool: "a", verdict: "allow", ok: true, size: 10 },
    { call_id: "2", tool: "b", verdict: "allow", injection: true },
    { call_id: "3", tool: "c", verdict: "confirm", approved: false },
    { call_id: "4", tool: "d", verdict: "allow", error: "boom" },
    { call_id: "5", tool: "e", verdict: "block" },
  ]);
  assert.equal(s[0].result?.ok, true);
  assert.equal(s[1].result?.withheld, true);
  assert.equal(s[2].result?.declined, true);
  assert.equal(s[3].result?.preview, "boom");
  assert.equal(s[4].result, undefined);
  assert.deepEqual(stepsFromTrace(undefined), []);
});

test("autonomous meta: phases, plan, checks and notes", () => {
  const evs: AgentEvent[] = [
    { event: "phase", phase: "planning" },
    { event: "plan", plan: { objective: "o", steps: [{ id: 1, goal: "g", tool: "code_scan", rationale: "r" }] } },
    { event: "phase", phase: "verifying" },
    { event: "verify", supported: true, severity: "high" },
    { event: "verify", supported: false, severity: "low" },
    { event: "plan_failed" },
  ];
  const m = evs.reduce(applyAgentMeta, emptyMeta());
  assert.equal(m.phase, "verifying");
  assert.equal(m.plan?.steps[0].tool, "code_scan");
  assert.deepEqual(m.checks, [{ supported: true, severity: "high" }, { supported: false, severity: "low" }]);
  assert.equal(m.notes.length, 1);
});

test("meta ignores tool events and does not mutate", () => {
  const a = emptyMeta();
  assert.equal(applyAgentMeta(a, { event: "tool_call", call_id: "x" }), a);
  applyAgentMeta(a, { event: "phase", phase: "x" });
  assert.deepEqual(a, emptyMeta());
  assert.equal(applyAgentMeta(a, { event: "plan" }), a);
});

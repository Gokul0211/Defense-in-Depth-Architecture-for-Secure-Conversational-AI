/** Folds the agent's event frames into a list of steps the chat can show (pure, unit-tested). */
export interface AgentResult { ok: boolean; preview: string; withheld?: boolean; declined?: boolean; filtered?: boolean; size?: number; truncated?: boolean }
export interface AgentStep {
  callId: string;
  tool: string;
  step?: number;
  arguments: Record<string, unknown>;
  /** What L4 decided (allow / confirm / block), or why the call never got that far. */
  verdict?: "allow" | "confirm" | "block" | "unknown_tool" | "invalid_arguments" | "gate_refused";
  score?: number | null;
  reason?: string;
  threatClass?: string | null;
  card?: { tool?: string; arguments?: Record<string, unknown>; held_because?: string[]; remember_host?: string } | null;
  /** Waiting for the person's yes or no. */
  awaiting?: boolean;
  runId?: string;
  result?: AgentResult;
}
export interface PlanData { objective: string; steps: { id: number; goal: string; tool: string | null; rationale: string }[] }
/** What autonomous mode adds around the tool calls: which phase it is in, its plan, and the cross-check results. */
export interface AgentMeta { phase: string | null; plan: PlanData | null; checks: { supported: boolean; severity: string }[]; notes: string[] }
export const emptyMeta = (): AgentMeta => ({ phase: null, plan: null, checks: [], notes: [] });

export interface AgentEvent {
  event: "agent_start" | "agent_step" | "tool_call" | "tool_verdict" | "tool_confirm" | "tool_result"
    | "phase" | "plan" | "plan_failed" | "plan_rejected" | "report_failed" | "verify";
  phase?: string; plan?: PlanData; supported?: boolean; severity?: string; index?: number;
  run_id?: string; step?: number; call_id?: string; tool?: string; tools?: string[];
  arguments?: Record<string, unknown>; verdict?: string; detail?: string; score?: number | null; reason?: string; threat_class?: string | null;
  card?: AgentStep["card"]; ok?: boolean; preview?: string; withheld?: boolean; declined?: boolean; filtered?: boolean; size?: number; truncated?: boolean;
}

const patch = (steps: AgentStep[], callId: string | undefined, f: (s: AgentStep) => AgentStep): AgentStep[] =>
  steps.map((s) => (s.callId === callId ? f(s) : s));

export function applyAgentEvent(steps: AgentStep[], ev: AgentEvent): AgentStep[] {
  switch (ev.event) {
    case "tool_call":
      if (!ev.call_id || steps.some((s) => s.callId === ev.call_id)) return steps;
      return [...steps, { callId: ev.call_id, tool: ev.tool ?? "?", step: ev.step, arguments: ev.arguments ?? {},
        ...(ev.verdict && ev.verdict !== "allow" ? { verdict: ev.verdict as AgentStep["verdict"], reason: ev.detail } : {}) }];
    case "tool_verdict":
      return patch(steps, ev.call_id, (s) => ({ ...s, verdict: ev.verdict as AgentStep["verdict"], score: ev.score, reason: ev.reason, threatClass: ev.threat_class, card: ev.card ?? s.card }));
    case "tool_confirm":
      return patch(steps, ev.call_id, (s) => ({ ...s, awaiting: true, runId: ev.run_id, card: ev.card ?? s.card }));
    case "tool_result":
      return patch(steps, ev.call_id, (s) => ({ ...s, awaiting: false, result: {
        ok: Boolean(ev.ok), preview: ev.preview ?? "", withheld: ev.withheld, declined: ev.declined, filtered: ev.filtered, size: ev.size, truncated: ev.truncated } }));
    default:
      return steps;
  }
}

/** The steps of a stored answer, rebuilt from the compact trace saved with it (previews are not stored). */
export function stepsFromTrace(trace: Array<Record<string, unknown>> | undefined): AgentStep[] {
  return (trace ?? []).map((t) => ({
    callId: String(t.call_id ?? Math.random()), tool: String(t.tool ?? "?"), step: typeof t.step === "number" ? t.step : undefined,
    arguments: (t.arguments as Record<string, unknown>) ?? {}, verdict: t.verdict as AgentStep["verdict"], score: typeof t.score === "number" ? t.score : null,
    reason: typeof t.reason === "string" ? t.reason : undefined, threatClass: (t.threat_class as string) ?? null,
    result: t.ok === true ? { ok: true, preview: "", size: typeof t.size === "number" ? t.size : undefined, truncated: Boolean(t.truncated), filtered: Boolean(t.filtered) }
      : t.injection ? { ok: false, preview: "Withheld by DIDA.", withheld: true } : t.approved === false ? { ok: false, preview: "Declined.", declined: true }
      : t.error ? { ok: false, preview: String(t.error) } : undefined,
  }));
}

export function applyAgentMeta(meta: AgentMeta, ev: AgentEvent): AgentMeta {
  switch (ev.event) {
    case "phase": return { ...meta, phase: ev.phase ?? null };
    case "plan": return ev.plan ? { ...meta, plan: ev.plan } : meta;
    case "plan_failed": return { ...meta, notes: [...meta.notes, "No plan was produced; continuing without one."] };
    case "plan_rejected": return { ...meta, notes: [...meta.notes, "The plan looked steered, so nothing was run."] };
    case "report_failed": return { ...meta, notes: [...meta.notes, "The structured report failed; showing the plain answer."] };
    case "verify": return { ...meta, checks: [...meta.checks, { supported: Boolean(ev.supported), severity: ev.severity ?? "" }] };
    default: return meta;
  }
}

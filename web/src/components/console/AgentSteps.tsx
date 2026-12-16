"use client";
import { useState } from "react";
import { CaretDown, Check, ShieldWarning, Wrench, X } from "@phosphor-icons/react";
import clsx from "clsx";
import { useChat } from "@/lib/state/chat-store";
import type { AgentMeta, AgentStep } from "@/lib/state/agent-steps";

const VERDICT: Record<string, { label: string; tone: "ok" | "hold" | "stop" }> = {
  allow: { label: "allowed", tone: "ok" },
  confirm: { label: "needs your approval", tone: "hold" },
  block: { label: "blocked by DIDA", tone: "stop" },
  unknown_tool: { label: "no such tool", tone: "stop" },
  invalid_arguments: { label: "bad arguments", tone: "stop" },
  gate_refused: { label: "refused by the gate", tone: "stop" },
};

const argSummary = (a: Record<string, unknown>) => {
  const first = Object.values(a).find((v) => typeof v === "string" && v) as string | undefined;
  return first ? (first.length > 70 ? first.slice(0, 70) + "…" : first).replace(/\s+/g, " ") : "";
};

function Step({ s, live }: { s: AgentStep; live: boolean }) {
  const [open, setOpen] = useState(false);
  const decide = useChat((x) => x.decide);
  const [always, setAlways] = useState(false);
  const v = s.verdict ? VERDICT[s.verdict] : undefined;
  const state = s.awaiting ? "waiting for you" : s.result ? (s.result.declined ? "declined" : s.result.withheld ? "output withheld" : s.result.ok ? "done" : "failed") : s.verdict === "block" ? "not run" : live ? "checking…" : "";
  return (
    <li className={clsx("border text-[0.8125rem]", s.awaiting ? "border-fg border-l-4" : "border-line")}>
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open}
        className="flex w-full items-center gap-2 px-2.5 py-1.5 text-left hover:bg-paper-2">
        <Wrench size={12} aria-hidden className="shrink-0 text-fg-3" />
        <span className="mono shrink-0 text-fg">{s.tool}</span>
        <span className="min-w-0 flex-1 truncate text-fg-3">{argSummary(s.arguments)}</span>
        {v && <span className={clsx("shrink-0 px-1.5 py-0.5 text-[0.75rem]", v.tone === "stop" ? "border border-fg bg-accent text-fg" : v.tone === "hold" ? "border border-fg text-fg" : "bg-paper-3 text-fg-2")}>{v.label}</span>}
        <span className="hidden shrink-0 text-[0.75rem] text-fg-3 sm:inline">{state}</span>
        <CaretDown size={11} aria-hidden className={clsx("shrink-0 text-fg-3 transition-transform", open && "rotate-180")} />
      </button>

      {s.awaiting && (
        <div role="alertdialog" aria-label="Approve this tool call?" className="space-y-2 border-t border-fg px-2.5 py-2">
          <p className="flex items-center gap-1.5 text-fg"><ShieldWarning size={13} aria-hidden className="text-accent-text" />DIDA is holding this call until you decide.</p>
          {(s.card?.held_because ?? (s.reason ? [s.reason] : [])).map((r) => <p key={r} className="text-fg-2">{r}</p>)}
          <pre className="mono max-h-24 overflow-auto whitespace-pre-wrap break-all bg-sheet p-2 text-[0.65rem] text-fg-2">{JSON.stringify(s.card?.arguments ?? s.arguments, null, 1)}</pre>
          {s.card?.remember_host && (
            <label className="flex items-center gap-2 text-fg-2">
              <input type="checkbox" checked={always} onChange={(e) => setAlways(e.target.checked)} />
              Also allow {s.card.remember_host} for the rest of this chat
            </label>
          )}
          <div className="flex gap-2">
            <button type="button" onClick={() => void decide(s.callId, true, always)} className="inline-flex h-8 items-center gap-1.5 border border-fg bg-fg px-3 text-[0.8125rem] text-paper hover:bg-fg-2"><Check size={12} aria-hidden />Approve</button>
            <button type="button" onClick={() => void decide(s.callId, false)} className="inline-flex h-8 items-center gap-1.5 border border-line-strong px-3 text-[0.8125rem] text-fg-2 hover:bg-paper-2 hover:text-fg"><X size={12} aria-hidden />Decline</button>
          </div>
        </div>
      )}

      {open && (
        <div className="space-y-1.5 border-t border-line px-2.5 py-2 text-fg-2">
          <pre className="mono max-h-32 overflow-auto whitespace-pre-wrap break-all bg-sheet p-2 text-[0.65rem]">{JSON.stringify(s.arguments, null, 1)}</pre>
          {s.reason && <p><span className="text-fg-3">DIDA: </span>{s.reason}{typeof s.score === "number" && <span className="mono text-fg-3"> (score {s.score.toFixed(2)})</span>}</p>}
          {s.result?.preview && <pre className="mono max-h-40 overflow-auto whitespace-pre-wrap break-words bg-sheet p-2 text-[0.65rem]">{s.result.preview}{s.result.truncated ? "\n[truncated]" : ""}</pre>}
          {s.result?.filtered && <p className="text-accent-text">Part of this output was removed by DIDA before the model saw it.</p>}
        </div>
      )}
    </li>
  );
}

/** The tool calls behind an answer, with DIDA's decision for each. A call that needs approval shows its card here. */
export function AgentSteps({ steps, live = false }: { steps: AgentStep[]; live?: boolean }) {
  if (steps.length === 0) return null;
  return (
    <section aria-label="Tool calls" className="space-y-1.5">
      <p className="text-[0.75rem] text-fg-3">{steps.length} tool call{steps.length === 1 ? "" : "s"}, each checked by DIDA before it ran</p>
      <ul className="space-y-1.5">{steps.map((s) => <Step key={s.callId} s={s} live={live} />)}</ul>
    </section>
  );
}

const PHASES = [["planning", "Plan"], ["executing", "Act"], ["reporting", "Report"], ["verifying", "Cross-check"]] as const;

/** Autonomous mode: where the run is (plan, act, report, cross-check), the plan itself, and how the cross-check went. */
export function AutonomyPanel({ meta, live = false }: { meta: AgentMeta; live?: boolean }) {
  const at = PHASES.findIndex(([id]) => id === meta.phase);
  const supported = meta.checks.filter((c) => c.supported).length;
  return (
    <section aria-label="Autonomous run" className="space-y-2 border border-line px-2.5 py-2 text-xs">
      <ol className="flex flex-wrap gap-1.5" aria-label="Phases">
        {PHASES.map(([id, label], i) => {
          const state = live ? (i < at ? "done" : i === at ? "active" : "todo") : "done";
          return (
            <li key={id} aria-current={state === "active" ? "step" : undefined}
              className={clsx("border px-2 py-0.5 text-[0.75rem]", state === "active" ? "border-fg bg-fg text-paper" : state === "done" ? "border-line text-fg-2" : "border-line text-fg-3")}>{label}</li>
          );
        })}
      </ol>
      {meta.plan && (
        <div>
          <p className="mb-1 text-[0.75rem] text-fg-3">Plan: {meta.plan.objective}</p>
          <ol className="list-decimal space-y-0.5 pl-5 text-fg-2">
            {meta.plan.steps.map((st) => <li key={st.id}>{st.goal}{st.tool && <span className="mono text-fg-3"> ({st.tool})</span>}</li>)}
          </ol>
        </div>
      )}
      {meta.checks.length > 0 && <p className="text-[0.75rem] text-fg-3">Cross-check: {supported} of {meta.checks.length} finding{meta.checks.length === 1 ? "" : "s"} supported by the tool results.</p>}
      {meta.notes.map((n) => <p key={n} className="text-[0.75rem] text-accent-text">{n}</p>)}
    </section>
  );
}

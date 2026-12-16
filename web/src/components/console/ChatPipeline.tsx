"use client";
import { useEffect, useRef, useState } from "react";
import clsx from "clsx";
import { motion, prefersReducedMotion } from "@/lib/animations/core";
import type { ChatResult, ChatStage } from "@/lib/api/types";
import { cursorOf, type LiveState } from "@/lib/state/chat-live";
import type { ChatPhase } from "@/lib/state/chat-store";

const NODES = [
  { id: "L1", label: "Input" }, { id: "L2", label: "Docs" }, { id: "L3", label: "Convo" }, { id: "LLM", label: "Model" }, { id: "L5", label: "Output" },
] as const;
const STEP_MS = 170;

/** " at L1 (0.34)": which layer warned and its score, so a warning on a harmless run can be traced. */
function warnedAt(stages: ChatStage[]): string {
  const w = stages.find((s) => s.status === "WARNED");
  return w ? ` at ${w.layer}${w.score != null ? ` (score ${w.score.toFixed(2)})` : ""}` : "";
}

/** Whole seconds since `on` became true; 0 while it is off. Ticks once a second. */
function useElapsed(on: boolean): number {
  const [s, setS] = useState(0);
  useEffect(() => {
    if (!on) { setS(0); return; }
    const t0 = Date.now();
    const id = setInterval(() => setS(Math.floor((Date.now() - t0) / 1000)), 1000);
    return () => clearInterval(id);
  }, [on]);
  return s;
}

/**
 * The path one message takes through DIDA. While the request is in flight a pulse travels the nodes;
 * when the verdicts arrive each stage settles in order: passed, warned, or blocked (with a shockwave),
 * and stages the message never reached stay dark.
 */
export function ChatPipeline({ phase, stages, last, live }: { phase: ChatPhase; stages: ChatStage[] | null; last: ChatResult | null; live?: LiveState }) {
  const [cursor, setCursor] = useState(-1);
  const [revealed, setRevealed] = useState(-1);
  const ring = useRef<HTMLSpanElement>(null);

  // A message that is stopped never travels further, even though the backend scored every input layer for the record.
  const raw = (id: string) => stages?.find((s) => s.layer === id);
  // A cross-layer rule that fires after the model replied has no single failing score; show it on the last stage reached.
  const blockedId = stages?.find((s) => s.status === "BLOCKED")?.layer ?? (last?.stopped_at === "TIB" && stages?.length ? "L5" : null);
  const blockedIdx = NODES.findIndex((n) => n.id === blockedId);
  const by = (id: string): ChatStage | undefined => {
    const st = raw(id);
    return st && blockedIdx >= 0 && NODES.findIndex((n) => n.id === id) > blockedIdx ? { ...st, status: "SKIPPED", score: null } : st;
  };

  // Once the stream has reported anything, the pulse sits where the request really is; before that it cycles.
  const liveSeen = Boolean(live && (live.active || Object.keys(live.done).length));
  const liveCursor = live && liveSeen ? cursorOf(live, NODES.map((n) => n.id)) : -1;
  useEffect(() => {
    if (phase === "running") {
      setRevealed(-1);
      if (liveSeen) { setCursor(liveCursor); return; }
      setCursor(0);
      if (prefersReducedMotion()) return;
      const id = setInterval(() => setCursor((c) => (c + 1) % NODES.length), 360);
      return () => clearInterval(id);
    }
    setCursor(-1);
    if (phase === "idle") { setRevealed(-1); return; }
    if (prefersReducedMotion()) { setRevealed(NODES.length - 1); return; }
    const timers = NODES.map((_, i) => setTimeout(() => setRevealed(i), i * STEP_MS));
    return () => timers.forEach(clearTimeout);
  }, [phase, stages, liveSeen, liveCursor]);

  // shockwave on the node that stopped the message, the moment it is revealed
  useEffect(() => {
    if (phase !== "done" || blockedIdx < 0 || revealed !== blockedIdx || !ring.current || prefersReducedMotion()) return;
    const t = motion.fromTo(ring.current, { scale: 1, opacity: 0.8 }, { scale: 3.2, opacity: 0, duration: 0.8, ease: "expo.out" });
    return () => { t.kill(); };
  }, [phase, revealed, blockedIdx]);

  const reachedIdx = phase === "done" && stages
    ? Math.max(-1, ...NODES.map((n, i) => (by(n.id) && by(n.id)!.status !== "SKIPPED" && i <= revealed ? i : -1)))
    : -1;
  const fillIdx = phase === "running" ? cursor : reachedIdx;
  const pct = fillIdx < 0 ? 0 : (fillIdx / (NODES.length - 1)) * 100;
  const stoppedStage = blockedId ? by(blockedId) : undefined;
  const stoppedName = blockedId ? NODES.find((n) => n.id === blockedId)?.label : null;
  const hot = Boolean(blockedId) && phase === "done";
  const waited = useElapsed(phase === "running");

  return (
    <div className="border-b border-line px-4 pb-3 pt-4" role="group" aria-label="Message path through the layers">
      <div className="relative grid grid-cols-5">
        <div aria-hidden className="absolute left-[10%] right-[10%] top-[13px] h-px bg-line-strong" />
        <div aria-hidden className={clsx("absolute left-[10%] top-[12px] h-0.5", hot ? "bg-accent" : "bg-fg")}
          style={{ width: `${pct * 0.8}%`, transition: `width ${phase === "running" ? 360 : STEP_MS}ms var(--ease-out)` }} />
        {NODES.map((n, i) => {
          const st = phase === "done" && i <= revealed ? by(n.id) : undefined;
          const liveStatus = phase === "running" ? live?.done[n.id] : undefined;
          const status = st?.status ?? liveStatus;
          const active = phase === "running" && i === cursor && !liveStatus;
          const passedByPulse = phase === "running" && i < cursor && !liveStatus && !liveSeen;
          return (
            <div key={n.id} className="relative flex flex-col items-center gap-1.5 text-center">
              <span className="relative grid size-[26px] place-items-center">
                {n.id === blockedId && <span ref={ring} aria-hidden className="absolute inset-0 border-2 border-accent opacity-0" />}
                <span aria-hidden className={clsx(
                  "size-[18px] border-2 transition-[background-color,border-color,transform,opacity] duration-200",
                  !status && !active && !passedByPulse && "border-fg-3 bg-transparent",
                  active && "scale-125 border-fg bg-fg",
                  passedByPulse && "border-fg-2 bg-fg-2/40",
                  status === "PASSED" && "border-fg bg-fg",
                  status === "WARNED" && "border-accent-text bg-accent-wash",
                  status === "BLOCKED" && "scale-125 border-fg bg-accent",
                  status === "SKIPPED" && "border-line-strong bg-transparent opacity-50",
                )} />
              </span>
              <span className={clsx("mono text-[0.75rem]", status === "BLOCKED" ? "text-accent-text" : status === "SKIPPED" ? "text-fg-3" : "text-fg")}>{n.id}</span>
              <span className="mono text-[0.65rem] leading-none text-fg-3">{status && st?.score != null ? st.score.toFixed(2) : n.label}</span>
            </div>
          );
        })}
      </div>
      <p className={clsx("mt-3 min-h-5 text-[0.8125rem]", hot ? "font-medium text-accent-text" : "text-fg-2")} aria-live="polite">
        {phase === "idle" && "Every message passes input, document, conversation, model and output checks."}
        {phase === "running" && (live?.active === "LLM" ? (live.chars > 0 ? `The model is answering (${live.chars} characters so far)...` : "Waiting for the model...")
          : live?.active === "L5" ? "Scanning the answer before it is shown..." : "Checking...")}
        {phase === "running" && waited >= 3 && <span aria-hidden className="mono ml-2 text-fg-3">{waited} s</span>}
        {phase === "done" && (blockedId
          ? last?.stopped_at === "TIB"
            ? `Stopped by cross-layer rule ${(last.rule ?? []).join(", ") || "on the evidence bus"}`
            : `Blocked at ${stoppedName} (${blockedId})${stoppedStage?.score != null ? `, score ${stoppedStage.score.toFixed(2)}` : ""}`
          : last?.stopped_at === "TIB" ? "Session terminated by an earlier rule."
            : stages?.some((s) => s.status === "WARNED") ? `Passed with a warning${warnedAt(stages)}.` : "Passed every layer.")}
      </p>
    </div>
  );
}

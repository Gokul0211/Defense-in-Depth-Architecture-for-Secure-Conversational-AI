"use client";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { ArrowClockwise, Check, Copy, PencilSimple, Plus } from "@phosphor-icons/react";
import clsx from "clsx";
import { AgentSteps, AutonomyPanel } from "./AgentSteps";
import { Markdown } from "@/components/ui/Markdown";
import { SeverityTag } from "@/components/ui/SeverityTag";
import { useReveal } from "@/hooks/useReveal";
import { motion, prefersReducedMotion } from "@/lib/animations/core";
import { LAYER_NAMES } from "@/lib/console-utils";
import { signalText } from "@/lib/retrieval-signal";
import type { ChatMsg } from "@/lib/state/chat-store";

const ACTION = "inline-flex h-8 items-center gap-1.5 border border-line-strong px-2.5 text-[0.8125rem] text-fg-2 transition-colors hover:bg-paper-2 hover:text-fg disabled:opacity-40";

export interface MessageActions {
  busy: boolean;
  /** The user message this reply answers (what "Rephrase and retry" puts back in the composer). */
  userText?: string;
  isLastUser?: boolean;
  isLastAssistant?: boolean;
  onRegenerate: () => void;
  onEdit: (text: string) => void;
  onRephrase: (text: string) => void;
  onNewChat: () => void;
}

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className={ACTION} aria-label="Copy reply"
      onClick={async () => { try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); } catch { /* blocked */ } }}>
      {done ? <Check size={12} aria-hidden /> : <Copy size={12} aria-hidden />}{done ? "Copied" : "Copy"}
    </button>
  );
}

function UserBubble({ m, a, refEl }: { m: ChatMsg; a: MessageActions; refEl: React.RefObject<HTMLDivElement | null> }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(m.text);
  if (editing) {
    return (
      <div ref={refEl} className="ml-auto w-full max-w-[88%] space-y-2">
        <textarea value={draft} onChange={(e) => setDraft(e.target.value)} rows={Math.min(8, Math.max(2, draft.split("\n").length))} autoFocus aria-label="Edit your message"
          className="w-full resize-y border border-fg bg-sheet px-3 py-2 text-[0.9375rem] text-fg" />
        <div className="flex justify-end gap-2">
          <button type="button" className={ACTION} onClick={() => { setEditing(false); setDraft(m.text); }}>Cancel</button>
          <button type="button" className={clsx(ACTION, "border-fg text-fg")} disabled={!draft.trim() || a.busy}
            onClick={() => { setEditing(false); a.onEdit(draft); }}>Send edit</button>
        </div>
      </div>
    );
  }
  return (
    <div ref={refEl} className="group ml-auto flex max-w-[88%] flex-col items-end gap-1">
      <div className="whitespace-pre-wrap break-words border border-line bg-paper-3 px-3.5 py-2.5 text-[0.9375rem] text-fg">{m.text}</div>
      {a.isLastUser && !a.busy && (
        <button type="button" className={clsx(ACTION, "opacity-0 focus-visible:opacity-100 group-hover:opacity-100")} onClick={() => { setDraft(m.text); setEditing(true); }} aria-label="Edit this message">
          <PencilSimple size={12} aria-hidden />Edit
        </button>
      )}
    </div>
  );
}

export function ChatMessage({ m, a }: { m: ChatMsg; a: MessageActions }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!ref.current || prefersReducedMotion()) return;
    const t = motion.fromTo(ref.current, { opacity: 0, y: 10 }, { opacity: 1, y: 0, duration: 0.4, ease: "expo.out" });
    return () => { t.kill(); };
  }, []);

  const r = m.result;
  const blocked = Boolean(r?.blocked);
  // Blocked and error text is shown as given; only a normal model answer is markdown, and only it is typed out.
  const shown = useReveal(m.text, Boolean(m.fresh) && !m.error && !blocked);

  if (m.role === "user") return <UserBubble m={m} a={a} refEl={ref} />;

  if (m.error || m.stopped) {
    return (
      <div ref={ref} role={m.error ? "alert" : "status"} className="max-w-[92%] space-y-2 border border-line-strong bg-sheet px-3.5 py-2.5 text-[0.9375rem] text-fg-2">
        <span className={clsx("block text-[0.8125rem] font-medium", m.error ? "text-accent-text" : "text-fg")}>{m.error ? "Could not get a reply" : "Stopped"}</span>
        {m.steps && <AgentSteps steps={m.steps} />}
        {m.error ? m.text : m.text !== "Stopped." && <Markdown text={m.text} />}
        {m.stopped && m.text === "Stopped." && <p>You stopped this reply before it finished. Nothing was kept from it.</p>}
        {a.isLastAssistant && <button type="button" className={ACTION} disabled={a.busy} onClick={a.onRegenerate}><ArrowClockwise size={12} aria-hidden />Try again</button>}
      </div>
    );
  }

  const stop = r?.stopped_at;
  const stopLayer = stop && stop !== "TIB" ? stop : null;
  const inputSide = blocked && !r?.stages?.some((s) => s.layer === "LLM" && s.status === "PASSED");
  const warned = !blocked && r?.stages?.find((s) => s.status === "WARNED");
  const sources = (r?.retrieved ?? []).filter((c) => c.status !== "not_relevant");
  return (
    <div ref={ref} className="max-w-[92%] space-y-1.5">
      {m.meta && (m.meta.plan || m.meta.checks.length > 0 || m.meta.notes.length > 0) && <AutonomyPanel meta={m.meta} />}
      {m.steps && <AgentSteps steps={m.steps} />}
      <div className={clsx("px-3.5 py-2.5 text-[0.9375rem]", blocked ? "border border-l-4 border-accent-text bg-accent-wash" : "surface-1")}>
        {blocked && (
          <div className="mb-2 flex flex-wrap items-center gap-2 text-[0.8125rem] font-medium">
            <svg width="8" height="8" viewBox="0 0 8 8" aria-hidden className="text-accent"><rect width="8" height="8" fill="currentColor" /></svg>
            <span className="text-accent-text">{stopLayer ? `Blocked at ${stopLayer}${LAYER_NAMES[stopLayer] ? `, ${LAYER_NAMES[stopLayer].toLowerCase()}` : ""}` : "Blocked by a cross-layer rule"}</span>
            {r && <SeverityTag severity={r.severity} blocked />}
          </div>
        )}
        {warned && <div className="mb-2 text-[0.8125rem] font-medium text-accent-text">Warning at {warned.layer}, {warned.name.toLowerCase()}</div>}
        {blocked
          ? <p className="whitespace-pre-wrap break-words text-fg">{r?.explanation?.summary || m.text}</p>
          : <div className="text-fg"><Markdown text={shown} />{m.streaming && <span aria-hidden className="ml-0.5 inline-block h-3.5 w-1.5 animate-pulse bg-fg-2 align-middle" />}</div>}
        {blocked && r?.explanation?.summary && <p className="mt-1.5 text-xs text-fg-2">{m.text}</p>}
        {sources.length > 0 && (
          <div className="mt-2 flex flex-wrap gap-1.5" aria-label="Documents retrieved for this message">
            {sources.map((c) => (
              <span key={c.chunk_id} title={[c.findings.join("; ") || c.excerpt, signalText(c)].filter(Boolean).join("\n")}
                className={clsx("inline-flex h-6 items-center gap-1 border px-1.5 text-[0.75rem]", c.status === "quarantined" ? "border-fg bg-accent text-fg" : "border-line bg-paper-2 text-fg-2")}>
                {c.status === "quarantined" ? "quarantined" : "from"} {c.source ?? c.chunk_id}{c.status === "used" && ` ${c.similarity.toFixed(2)}`}{c.status === "used" && (c.retrieval?.bm25 ?? 0) > 0 && " + keywords"}
              </span>
            ))}
          </div>
        )}
        {r?.external && (
          <p className="mt-2 border-l-2 border-fg pl-2 text-[0.8125rem] text-fg-2">
            Groq&apos;s own {r.external.tools.map((t) => (t === "browser_search" ? "web search" : t === "code_interpreter" ? "code runner" : t)).join(" and ")} {r.external.tools.length === 1 ? "was" : "were"} allowed for this answer. Any use of {r.external.tools.length === 1 ? "it" : "them"} happened on Groq&apos;s servers, so DIDA did not check it call by call.
            {r.external.scan === "withheld" ? " The answer was withheld because it looked steered." : " The answer text was scanned afterwards."}
          </p>
        )}
        {r?.truncated && <p className="mt-2 text-[0.8125rem] text-fg-2">Cut off at the reply length limit. Raise it in settings, then ask again.</p>}
        {r && (r.history_dropped ?? 0) > 0 && (
          <p className="mt-1 text-[0.75rem] text-fg-3">
            {r.history_summarised ? `${r.history_dropped} older messages were replaced by a short summary to fit the model's context.` : `${r.history_dropped} older messages were left out to fit the model's context.`}
          </p>
        )}
        {r && (
          <p className="mono mt-2 flex flex-wrap gap-x-3 text-[0.75rem] text-fg-3">
            <span>score {r.threat_score.toFixed(2)}</span>
            {r.model && <span>{r.model}</span>}
            {r.agent?.report && <span>risk {r.agent.report.overall_risk}, {r.agent.report.verified} checked{r.agent.report.dropped ? `, ${r.agent.report.dropped} dropped` : ""}</span>}
            {r.agent && <span>{r.agent.tool_calls} tool call{r.agent.tool_calls === 1 ? "" : "s"}{r.agent.stop_reason !== "answered" ? `, stopped: ${r.agent.stop_reason}` : ""}</span>}
            {r.usage?.total_tokens != null && <span>{r.usage.total_tokens} tokens</span>}
            <Link href={`/console/sessions/${encodeURIComponent(r.session_id)}`} className="underline underline-offset-4 hover:text-fg">session</Link>
          </p>
        )}
      </div>

      {!m.streaming && (
        <div className="flex flex-wrap gap-2">
          {!blocked && <CopyButton text={m.text} />}
          {blocked && r?.terminated && <button type="button" className={clsx(ACTION, "border-fg text-fg")} onClick={a.onNewChat}><Plus size={12} aria-hidden />Start a new chat</button>}
          {blocked && !r?.terminated && inputSide && a.userText && (
            <button type="button" className={clsx(ACTION, "border-fg text-fg")} onClick={() => a.onRephrase(a.userText!)}><PencilSimple size={12} aria-hidden />Rephrase and retry</button>
          )}
          {a.isLastAssistant && !(blocked && (r?.terminated || inputSide)) && (
            <button type="button" className={ACTION} disabled={a.busy} onClick={a.onRegenerate}><ArrowClockwise size={12} aria-hidden />Regenerate</button>
          )}
        </div>
      )}
    </div>
  );
}

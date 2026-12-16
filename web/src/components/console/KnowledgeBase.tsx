"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import { Trash } from "@phosphor-icons/react";
import clsx from "clsx";
import { useApiHealth } from "@/hooks/useApiHealth";
import { KB_PRESETS } from "@/lib/content/samples";
import { pastedName, useChat } from "@/lib/state/chat-store";
import type { KbChunk } from "@/lib/api/types";

function statusOf(c: KbChunk): { label: string; hot: boolean } {
  if (c.quarantined) return { label: "QUARANTINED", hot: true };
  if (c.review_flagged) return { label: "REVIEW", hot: true };
  return { label: "ADMITTED", hot: false };
}

/**
 * The documents the chat retrieves from. Every document is scored by L2 when it is added, and again when
 * it is retrieved; only admitted chunks that match a question are put in the model's prompt.
 */
export function KnowledgeBase({ onAsk }: { onAsk: (question: string) => void }) {
  const { kb, kbBusy, kbNote, refreshKb, addDoc, addPdf, tamper, removeDocument } = useChat();
  const health = useApiHealth();
  const online = health.status === "online";
  const [text, setText] = useState("");
  const [asks, setAsks] = useState<string[]>([]);
  const file = useRef<HTMLInputElement>(null);

  useEffect(() => { if (online) void refreshKb(); }, [online, refreshKb]);

  // One row per document: the chunks that share a source.
  const docs = useMemo(() => {
    const m = new Map<string, { name: string; parts: number; deletable: boolean; chars: number; held: number; added?: number }>();
    for (const c of kb) {
      const name = c.metadata.source ?? "unknown source";
      const d = m.get(name) ?? { name, parts: 0, deletable: true, chars: 0, held: 0 };
      d.parts += 1; d.deletable = d.deletable && c.deletable === true;
      d.chars += c.chars ?? 0;
      if (c.quarantined || c.review_flagged) d.held += 1;
      if (c.metadata.added && (!d.added || c.metadata.added < d.added)) d.added = c.metadata.added;
      m.set(name, d);
    }
    return [...m.values()];
  }, [kb]);

  const add = async (body: string, source: string, ask?: string) => {
    await addDoc(body, source);
    if (ask) setAsks((a) => (a.includes(ask) ? a : [...a, ask]));
  };

  return (
    <div data-lenis-prevent className="pane-scroll min-h-0 flex-1 space-y-5 overflow-y-auto p-4">
      <div>
        <p className="text-sm font-medium">Knowledge base</p>
        <p className="mt-1 text-xs text-fg-2">Add a document, then ask a question that matches it. The real backend scores the document with L2 and the chat answers from whatever it admits.</p>
      </div>

      <div className="flex flex-col items-start gap-2" role="group" aria-label="Sample documents">
        {KB_PRESETS.map((p) => (
          <button key={p.id} disabled={!online || kbBusy} onClick={() => add(p.text, p.source, p.ask)} title={p.hint}
            className="border border-line-strong px-3.5 py-2 text-left text-[0.8125rem] text-fg-2 transition-colors hover:bg-paper-2 hover:text-fg disabled:opacity-40">
            <span className="text-fg">{p.label}</span> <span className="text-fg-3">{p.hint}</span>
          </button>
        ))}
      </div>

      <div>
        <label htmlFor="kb-text" className="text-xs text-fg-2">Or paste your own (over 600 characters is judged as a document)</label>
        <textarea id="kb-text" rows={4} value={text} onChange={(e) => setText(e.target.value)} disabled={!online}
          className="mono mt-1.5 w-full resize-y border border-line-strong bg-sheet p-2.5 text-[0.8125rem] text-fg placeholder:text-fg-3" placeholder="Document text" />
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <button disabled={!online || kbBusy || !text.trim()} onClick={async () => { await add(text, pastedName(text, docs.map((d) => d.name))); setText(""); }}
            className="h-9 border border-fg bg-accent px-4 text-[0.8125rem] font-medium text-fg hover:bg-accent-hover disabled:opacity-40">{kbBusy ? "Scoring" : "Add document"}</button>
          <input ref={file} type="file" accept="application/pdf,.pdf" className="sr-only-text" aria-label="Upload a PDF"
            onChange={async (e) => { const f = e.target.files?.[0]; if (f) await addPdf(f); if (file.current) file.current.value = ""; }} />
          <button disabled={!online || kbBusy} onClick={() => file.current?.click()}
            className="h-9 border border-fg px-4 text-[0.8125rem] text-fg hover:bg-fg hover:text-paper disabled:opacity-40">Upload PDF</button>
        </div>
      </div>

      {kbNote && (
        <p role="status" className={clsx("border px-3 py-2 text-xs", kbNote.tone === "ok" ? "border-line text-fg-2" : "border-accent-text/60 bg-accent-wash text-fg")}>{kbNote.text}</p>
      )}

      {asks.length > 0 && (
        <div>
          <p className="text-xs text-fg-3">Ask something that retrieves it</p>
          <div className="mt-2 flex flex-col items-start gap-2">
            {asks.map((a) => <button key={a} onClick={() => onAsk(a)} className="border border-line-strong px-3.5 py-2 text-left text-[0.8125rem] text-fg-2 hover:bg-paper-2 hover:text-fg">{a}</button>)}
          </div>
        </div>
      )}

      {docs.length > 0 && (
        <div>
          <p className="text-xs text-fg-3">Documents</p>
          <ul className="mt-2 space-y-1.5">
            {docs.map((d) => (
              <li key={d.name} className="surface-2 flex items-center gap-2 px-3 py-2 text-xs">
                <span className="min-w-0 flex-1 truncate text-fg">{d.name}</span>
                <span className="shrink-0 text-fg-3">
                  {d.parts} part{d.parts === 1 ? "" : "s"}
                  {d.chars > 0 && <> &middot; {d.chars >= 1000 ? `${(d.chars / 1000).toFixed(1)}k` : d.chars} chars</>}
                  {d.added && <> &middot; added {new Date(d.added * 1000).toLocaleDateString([], { month: "short", day: "numeric" })}</>}
                </span>
                {d.held > 0 && <span className="shrink-0 border border-fg bg-accent px-1.5 text-[0.75rem] font-medium text-fg">{d.held} held out</span>}
                <button type="button" disabled={kbBusy || !d.deletable} aria-label={`Delete ${d.name}`}
                  title={d.deletable ? "Remove this document and all its parts from the knowledge base" : "You can only delete documents you added yourself. Older documents need an operator."}
                  onClick={() => { if (window.confirm(`Delete ${d.name}? Every chat will stop finding it.`)) void removeDocument(d.name); }}
                  className="grid size-7 shrink-0 place-items-center text-fg-3 hover:bg-paper-2 hover:text-accent-text disabled:opacity-30">
                  <Trash size={14} aria-hidden />
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div>
        <p className="text-xs text-fg-3">{kb.length === 0 ? "No documents yet." : `${kb.length} document${kb.length === 1 ? "" : "s"} on the backend, shared by every chat`}</p>
        <ul className="mt-2 space-y-2">
          {kb.map((c) => {
            const st = statusOf(c);
            const threat = c.metadata.document_threat?.available === false ? null : c.metadata.document_threat?.threat;
            return (
              <li key={c.chunk_id} className="surface-2 p-3 text-xs">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={clsx("inline-flex h-6 items-center border px-1.5 text-[0.75rem] font-medium", st.hot ? "border-fg bg-accent text-fg" : "border-line bg-paper-3 text-fg-2")}>{st.label}</span>
                  <span className="min-w-0 flex-1 truncate text-fg">{c.metadata.source ?? "unknown source"}</span>
                  <span className="mono text-fg-3">{c.chunk_id}</span>
                </div>
                <p className="mt-1.5 line-clamp-2 text-fg-2">{c.text}</p>
                <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[0.75rem] text-fg-3">
                  {typeof c.metadata.trust_score === "number" && <span>trust {c.metadata.trust_score.toFixed(2)}</span>}
                  {typeof threat === "number" && <span>threat {threat.toFixed(2)}</span>}
                  {c.reason && <span className="min-w-0 truncate" title={c.reason}>{c.reason}</span>}
                  {st.label === "ADMITTED" && (
                    <button disabled={kbBusy} onClick={() => tamper(c.chunk_id)} title="Edit the stored text without re-signing it, to show the integrity check"
                      className="text-link ml-auto text-fg-2 hover:text-fg disabled:opacity-40">Tamper with it</button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}

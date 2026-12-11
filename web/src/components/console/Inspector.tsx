"use client";
import { useConsole } from "@/lib/state/console-store";
import { StatusGlyph, StatusMark, type Verdict } from "@/components/drawing/Status";
import { SectionStrip } from "./SectionStrip";
import {
  actingLayer, busNotes, decisionBand, findings, fmtScore, headline, isScripted, NAME, rangeRows, reasonOf, STAGE,
  VERDICT_WORD, verdictOf, wallsRead, layerKey, type Band,
} from "@/lib/console/model";
import { redactJson } from "@/lib/console/redact";
import type { ThreatEvent, Thresholds } from "@/lib/api/types";

const pct = (v: number) => `${Math.max(0, Math.min(1, v)) * 100}%`;

/** A reference range, as on a lab report: the normal range shaded, warn a thin tick, block a thick one, the score a status glyph. */
function RangeBar({ score, band, flag }: { score: number; band: Band | null; flag: Verdict | null }) {
  return (
    <div className="relative h-5 min-w-24" aria-hidden>
      <div className="absolute inset-x-0 top-1/2 h-px -translate-y-1/2 bg-line-strong" />
      {band && (
        <>
          <div className="absolute inset-y-1 left-0 bg-paper-3" style={{ width: pct(band.warn) }} />
          <div className="absolute inset-y-0 w-px bg-fg-2" style={{ left: pct(band.warn) }} />
          <div className="absolute inset-y-0 w-0.5 -translate-x-1/2 bg-fg" style={{ left: pct(band.block) }} />
        </>
      )}
      <span className="absolute top-1/2 grid -translate-x-1/2 -translate-y-1/2 place-items-center bg-sheet text-fg" style={{ left: pct(score) }}>
        {flag ? <StatusGlyph kind={flag} size={12} /> : <span className="block h-3.5 w-0.5 bg-fg" />}
      </span>
    </div>
  );
}

const FLAG_WORD: Record<Verdict, string> = { allowed: "Pass", warned: "Warn", blocked: "Block" };

export function Inspector({ ev, thresholds, scripted, onClose, recent = [], onPick }: {
  ev: ThreatEvent | undefined; thresholds: Thresholds | null; scripted: Set<string>; onClose?: () => void;
  /** With nothing selected: the latest decisions that were not allowed, one click away. */
  recent?: ThreatEvent[]; onPick?: (id: string) => void;
}) {
  const setFilters = useConsole((s) => s.setFilters);
  if (!ev) {
    return (
      <div className="grid h-full place-items-center p-8">
        <div className="w-full max-w-[36ch]">
          <p className="text-center font-semibold">Nothing selected</p>
          <p className="mt-2 text-center text-[0.9375rem] text-fg-2">Select an event to see which layer acted, its score against its threshold, and the reason.</p>
          {recent.length > 0 && onPick && (
            <div className="mt-8 border-t border-line pt-4">
              <p className="text-[0.8125rem] font-medium text-fg-3">Latest decisions that were not allowed</p>
              <ul className="mt-2">
                {recent.map((e) => (
                  <li key={e.event_id}>
                    <button type="button" onClick={() => onPick(e.event_id)} className="flex w-full items-center gap-2.5 border-b border-line py-2.5 text-left text-[0.9375rem] hover:bg-paper-2 active:bg-paper-3">
                      <StatusGlyph kind={verdictOf(e.action)} size={12} /><span className="min-w-0 flex-1 truncate">{headline(e)}</span><span className="mono text-[0.8125rem] text-fg-3">{e.timestamp}</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </div>
    );
  }
  const v = verdictOf(ev.action);
  const acting = actingLayer(ev);
  const band = decisionBand(ev, thresholds);
  const rows = rangeRows(ev, thresholds);
  const bus = busNotes(ev);
  const found = findings(ev);
  const reason = reasonOf(ev);
  const own = layerKey(ev.layer);

  return (
    <article aria-labelledby="insp-title" className="flex min-w-0 flex-col gap-6 p-5">
      <header>
        <div className="flex items-start justify-between gap-3">
          <h2 id="insp-title" className="flex items-center gap-2.5 text-[1.375rem] font-semibold leading-tight">
            <StatusGlyph kind={v} size={16} />{headline(ev)}
          </h2>
          {onClose && <button type="button" onClick={onClose} className="-mr-2 -mt-1 grid size-10 shrink-0 place-items-center text-fg-2 hover:text-fg active:bg-paper-2" aria-label="Close the inspector">
            <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden><path d="M3 3l10 10M13 3L3 13" stroke="currentColor" strokeWidth="1.6" /></svg>
          </button>}
        </div>
        <p className="mono mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[0.8125rem] text-fg-2">
          <span>{ev.timestamp}</span>
          <span>{STAGE[own] ?? ev.threat_type}</span>
          <button type="button" className="text-link min-w-0 text-left [overflow-wrap:anywhere]" onClick={() => setFilters({ session: ev.session_id })} title="Show only this session's events">{ev.session_id}</button>
          {isScripted(ev.session_id, scripted) && <span className="border border-line px-1.5 text-fg-2">Scripted scenario</span>}
        </p>
      </header>

      <section aria-label="Path through the layers">
        <SectionStrip key={ev.event_id} read={wallsRead(ev)} acting={acting} verdict={v} />
        <p className="mt-1 text-[0.8125rem] text-fg-3">Solid walls read this request; dashed ones did not. {v === "blocked" ? `${acting} ${NAME[acting] ?? ""} stopped it.` : v === "warned" ? `${acting} warned and let it through.` : "Nothing stopped it."}</p>
      </section>

      <section aria-labelledby="insp-decision">
        <h3 id="insp-decision" className="text-[0.875rem] font-semibold">Decision</h3>
        <div className="mt-2 grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-4 gap-y-1">
          <p className="mono text-[1.75rem] leading-none">{fmtScore(ev.threat_score)}</p>
          <RangeBar score={ev.threat_score} band={band} flag={v} />
          <p className="col-span-2 text-[0.8125rem] text-fg-2">
            {band ? `${own === "L4" ? "On L4's own scale" : "On the shared axis"}: warn at ${band.warn.toFixed(2)}, block at ${band.block.toFixed(2)}. ${VERDICT_WORD[v]}.`
              : "Thresholds come from the running backend and are not available now."}
          </p>
        </div>
      </section>

      <section aria-labelledby="insp-ranges">
        <h3 id="insp-ranges" className="text-[0.875rem] font-semibold">Each layer that scored it</h3>
        <table className="mt-2 w-full border-collapse text-left text-[0.875rem]">
          <caption className="sr-only-text">Score of each layer against its own warn and block thresholds</caption>
          <thead>
            <tr className="border-b border-fg text-[0.75rem] text-fg-3">
              <th scope="col" className="py-1.5 pr-2 font-medium">Layer</th>
              <th scope="col" className="py-1.5 pr-3 text-right font-medium">Score</th>
              <th scope="col" className="w-full py-1.5 pr-3 font-medium">Range</th>
              <th scope="col" className="py-1.5 font-medium">Flag</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.key} className="border-b border-line last:border-b-0">
                <th scope="row" className="whitespace-nowrap py-2 pr-2 font-normal">{r.label}</th>
                <td className="mono py-2 pr-3 text-right">{fmtScore(r.score)}</td>
                <td className="py-2 pr-3"><RangeBar score={r.score} band={r.band} flag={r.flag} /></td>
                <td className="whitespace-nowrap py-2">{r.flag ? <StatusMark kind={r.flag} className="text-[0.8125rem]">{FLAG_WORD[r.flag]}</StatusMark> : <span className="text-[0.8125rem] text-fg-3">Not recorded</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="mt-2 text-[0.8125rem] text-fg-3">Each layer on its own scale against the backend&apos;s live thresholds: thin tick warn, thick tick block.</p>
      </section>

      <section aria-labelledby="insp-reason">
        <h3 id="insp-reason" className="text-[0.875rem] font-semibold">Reason</h3>
        <p className="mt-2 max-w-[60ch] break-words">{reason || "The backend recorded no reason for this event."}</p>
        {found.length > 0 && (
          <ol className="mt-3 flex flex-col gap-2 border-l border-line pl-3 text-[0.875rem] text-fg-2">
            {found.map((f, i) => (
              <li key={i}><span className="mono mr-2 text-fg">{f.layer}</span>{f.flag && <span className="mr-2 text-fg">{FLAG_WORD[f.flag]}</span>}<span className="break-words">{f.text}</span></li>
            ))}
          </ol>
        )}
        {(reason || found.length > 0) && <p className="mt-2 text-[0.75rem] text-fg-3">Links, e-mail addresses and account numbers are removed from what the console shows.</p>}
      </section>

      <section aria-labelledby="insp-bus">
        <h3 id="insp-bus" className="text-[0.875rem] font-semibold">Evidence bus</h3>
        {bus.length ? <ul className="mt-2 flex flex-col gap-1.5 text-[0.875rem] text-fg-2">{bus.map((b, i) => <li key={i} className="break-words">{b}</li>)}</ul>
          : <p className="mt-2 text-[0.875rem] text-fg-2">No cross-layer rule fired on this request.</p>}
      </section>

      <details className="group border-t border-line pt-3">
        <summary className="cursor-pointer text-[0.875rem] font-semibold text-fg-2 hover:text-fg">Raw event (JSON)</summary>
        <pre className="mono pane-scroll mt-3 max-h-80 overflow-auto bg-code p-3 text-[0.75rem] text-code-fg">{redactJson(ev)}</pre>
      </details>
    </article>
  );
}

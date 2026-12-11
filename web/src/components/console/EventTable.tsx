"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import clsx from "clsx";
import { useConsole, type SortKey } from "@/lib/state/console-store";
import { StatusGlyph, StatusMark } from "@/components/drawing/Status";
import { decisionBand, fmtScore, layerKey, LAYER_KEYS, NAME, reasonOf, STAGE, VERDICT_RANK, VERDICT_WORD, verdictOf } from "@/lib/console/model";
import type { ThreatEvent, Thresholds } from "@/lib/api/types";

const VERDICTS = [["", "All"], ["ALLOWED", "Allowed"], ["WARNED", "Warned"], ["BLOCKED", "Blocked"]] as const;
const COLS = "grid-cols-[5.75rem_7.5rem_6rem_9.5rem_6.75rem_8.5rem_minmax(0,1fr)]";
/** The backend's threat type as words; nothing for a clean request. */
const typeWord = (t: string) => (!t || /^(NONE|CLEAN)$/i.test(t) ? "" : t.charAt(0) + t.slice(1).toLowerCase().replace(/_/g, " "));
const isTyping = (t: EventTarget | null) => t instanceof HTMLElement && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));

/** Filtered (search, verdict, layer, session, replay time) and sorted rows. */
export function useRows(events: ThreatEvent[]) {
  const f = useConsole((s) => s.filters);
  const sort = useConsole((s) => s.sort);
  const replayTs = useConsole((s) => s.replayTs);
  return useMemo(() => {
    const q = f.q.trim().toLowerCase();
    const out = events.filter((e) =>
      (replayTs === null || e.ts <= replayTs) && (!f.verdict || e.action === f.verdict) && (!f.layer || layerKey(e.layer) === f.layer) &&
      (!f.session || e.session_id === f.session) &&
      (!q || `${e.session_id} ${e.layer} ${NAME[layerKey(e.layer)] ?? ""} ${e.threat_type} ${reasonOf(e)}`.toLowerCase().includes(q)));
    if (sort.key === "time" && sort.dir === "desc") return out; // the ring buffer is already newest first
    const k: Record<SortKey, (e: ThreatEvent) => number | string> = {
      time: (e) => e.ts, layer: (e) => layerKey(e.layer), verdict: (e) => VERDICT_RANK[verdictOf(e.action)], score: (e) => e.threat_score,
    };
    const key = k[sort.key], dir = sort.dir === "asc" ? 1 : -1;
    return [...out].sort((a, b) => (key(a) < key(b) ? -dir : key(a) > key(b) ? dir : b.ts - a.ts));
  }, [events, f, sort, replayTs]);
}

/** Column labels; the sortable ones are buttons. Rows are listbox options that carry their own full label. */
function Head({ label, k }: { label: string; k?: SortKey }) {
  const sort = useConsole((s) => s.sort);
  const setSort = useConsole((s) => s.setSort);
  if (!k) return <span aria-hidden className="px-3 py-2">{label}</span>;
  const on = sort.key === k;
  const dir = sort.dir === "asc" ? "ascending" : "descending";
  return (
    <button type="button" onClick={() => setSort(k)} aria-label={`Sort by ${label.toLowerCase()}${on ? `, now ${dir}` : ""}`}
      className={clsx("flex w-full items-center gap-1 px-3 py-2 text-left hover:text-fg", on && "text-fg")}>
      {label}<span aria-hidden className="mono text-[0.6875rem]">{on ? (sort.dir === "asc" ? "▲" : "▼") : ""}</span>
    </button>
  );
}

export function EventTable({ events, thresholds, narrow, openOnClick, onOpen, emptyNote }: {
  events: ThreatEvent[]; thresholds: Thresholds | null; narrow: boolean; openOnClick: boolean; onOpen: (id: string) => void; emptyNote: React.ReactNode;
}) {
  const f = useConsole((s) => s.filters);
  const setFilters = useConsole((s) => s.setFilters);
  const clearFilters = useConsole((s) => s.clearFilters);
  const sort = useConsole((s) => s.sort);
  const selected = useConsole((s) => s.selectedEventId);
  const select = useConsole((s) => s.selectEvent);
  const density = useConsole((s) => s.density);
  const rows = useRows(events);

  const ROW = narrow ? 60 : density === "compact" ? 32 : 40;
  const box = useRef<HTMLDivElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const [top, setTop] = useState(0);
  const [h, setH] = useState(480);
  const [over, setOver] = useState(false);
  const [anchor, setAnchor] = useState<string | null>(null);
  const liveSince = useRef(Date.now() / 1000);
  const seen = useRef(new Set<string>());

  // Rows never move under the pointer or while the list is scrolled: newer rows wait behind a bar.
  const canQueue = sort.key === "time" && sort.dir === "desc";
  const hold = canQueue && (over || top > 0);
  useEffect(() => { setAnchor(hold ? (a) => a ?? rows[0]?.event_id ?? null : null); }, [hold, rows]);
  const cut = anchor ? rows.findIndex((r) => r.event_id === anchor) : 0;
  const shown = cut > 0 ? rows.slice(cut) : rows;
  const queued = cut > 0 ? cut : 0;
  const release = () => { setAnchor(null); setOver(false); box.current?.scrollTo({ top: 0 }); };

  useEffect(() => {
    const el = box.current; if (!el) return;
    const ro = new ResizeObserver(() => setH(el.clientHeight)); ro.observe(el); setH(el.clientHeight);
    return () => ro.disconnect();
  }, []);

  // j / k move the selection, Enter opens it, / jumps to the search field
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey || document.querySelector("dialog[open]")) return;
      if (e.key === "/" && !isTyping(e.target)) { e.preventDefault(); search.current?.focus(); return; }
      if (isTyping(e.target)) return;
      if (e.key === "Enter" && selected && shown.some((r) => r.event_id === selected)) { onOpen(selected); return; }
      if (e.key !== "j" && e.key !== "k") return;
      e.preventDefault();
      const cur = shown.findIndex((r) => r.event_id === selected);
      const n = Math.min(shown.length - 1, Math.max(0, cur < 0 ? 0 : e.key === "j" ? cur + 1 : cur - 1));
      const r = shown[n]; if (!r) return;
      select(r.event_id);
      const el = box.current;
      if (el && (n * ROW < el.scrollTop || (n + 1) * ROW > el.scrollTop + el.clientHeight)) el.scrollTop = Math.max(0, n * ROW - el.clientHeight / 2);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [shown, selected, select, onOpen, ROW]);

  const start = Math.max(0, Math.floor(top / ROW) - 6);
  const end = Math.min(shown.length, Math.ceil((top + h) / ROW) + 6);
  // rows that arrived live fade in once; recorded after commit so a double render cannot swallow it
  const window_ = shown.slice(start, end);
  useEffect(() => { window_.forEach((e) => seen.current.add(e.event_id)); });
  const filtered = f.q || f.verdict || f.layer || f.session;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2.5" role="search" aria-label="Filter events">
        <label className="relative min-w-0 flex-1 basis-56">
          <span className="sr-only-text">Search events</span>
          <input ref={search} type="search" value={f.q} onChange={(e) => setFilters({ q: e.target.value })}
            onKeyDown={(e) => { if (e.key === "Escape") { if (f.q) setFilters({ q: "" }); else e.currentTarget.blur(); } }}
            placeholder="Search session, layer, type or reason" className="h-9 w-full border border-line bg-sheet pl-3 pr-8 text-[0.875rem] placeholder:text-fg-3 focus:border-fg" />
          <kbd className="mono pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 border border-line px-1 text-[0.6875rem] text-fg-3">/</kbd>
        </label>
        <div role="radiogroup" aria-label="Verdict" className="flex h-9 border border-line">
          {VERDICTS.map(([val, label]) => (
            <button key={val} type="button" role="radio" aria-checked={f.verdict === val} onClick={() => setFilters({ verdict: val })}
              className={clsx("flex items-center gap-1.5 border-r border-line px-2.5 text-[0.8125rem] last:border-r-0", f.verdict === val ? "bg-fg text-paper" : "text-fg-2 hover:bg-paper-2 hover:text-fg")}>
              {val && <StatusGlyph kind={verdictOf(val)} size={10} />}{label}
            </button>
          ))}
        </div>
        {/* on phones the layer strip above is the layer filter */}
        <label className="flex items-center gap-2 max-md:hidden">
          <span className="sr-only-text">Layer</span>
          <select value={f.layer} onChange={(e) => setFilters({ layer: e.target.value })} className="h-9 border border-line bg-sheet px-2 text-[0.8125rem]">
            <option value="">All layers</option>
            {LAYER_KEYS.map((k) => <option key={k} value={k}>{k} {NAME[k]}</option>)}
          </select>
        </label>
        {f.session && (
          <span className="mono flex h-9 items-center gap-1 border border-fg pl-2 text-[0.8125rem]">
            {f.session}
            <button type="button" onClick={() => setFilters({ session: "" })} className="grid size-8 place-items-center hover:bg-paper-2" aria-label={`Stop filtering to session ${f.session}`}>
              <svg width="10" height="10" viewBox="0 0 10 10" aria-hidden><path d="M1 1l8 8M9 1L1 9" stroke="currentColor" strokeWidth="1.4" /></svg>
            </button>
          </span>
        )}
        {filtered && <button type="button" onClick={clearFilters} className="text-link h-9 px-1 text-[0.8125rem] text-fg-2">Clear filters</button>}
        <p className="mono ml-auto text-[0.75rem] text-fg-3" aria-live="polite">{shown.length} of {events.length}</p>
      </div>

      {/* hidden by CSS, not by the narrow flag, so a phone never paints it before hydration */}
      <div role="toolbar" aria-label="Sort events" className={clsx("grid border-b border-fg text-[0.75rem] font-medium text-fg-3 max-md:hidden", COLS)}>
        <Head label="Time" k="time" /><Head label="Session" /><Head label="Stage" /><Head label="Layer" k="layer" />
        <Head label="Verdict" k="verdict" /><Head label="Score / limit" k="score" /><Head label="Reason" />
      </div>

      <div className="relative min-h-0 flex-1">
        {queued > 0 && (
          <button type="button" onClick={release} className="absolute inset-x-0 top-0 z-[1] flex h-9 items-center justify-center gap-2 border-b border-fg bg-fg text-[0.8125rem] text-paper">
            {queued} new {queued === 1 ? "event" : "events"}. Show {queued === 1 ? "it" : "them"}
          </button>
        )}
        <div ref={box} onScroll={(e) => setTop(e.currentTarget.scrollTop)} onPointerEnter={() => setOver(true)} onPointerLeave={() => setOver(false)}
          role="listbox" aria-label="Events, newest first" tabIndex={shown.length ? 0 : -1} aria-activedescendant={selected ? `row-${selected}` : undefined}
          className="pane-scroll absolute inset-0 overflow-y-auto overscroll-contain">
          {shown.length === 0 ? (
            <div className="grid h-full place-items-center p-8 text-center text-[0.9375rem] text-fg-2">{filtered && events.length ? <p>No events match these filters. <button type="button" className="text-link" onClick={clearFilters}>Clear filters</button></p> : emptyNote}</div>
          ) : (
            <div style={{ height: shown.length * ROW, position: "relative" }}>
              {window_.map((e, i) => {
                const idx = start + i;
                const v = verdictOf(e.action);
                const k = layerKey(e.layer);
                const band = decisionBand(e, thresholds);
                const limit = band ? (v === "blocked" ? band.block : band.warn) : null;
                const fresh = !seen.current.has(e.event_id) && e.ts > liveSince.current - 2;
                const reason = reasonOf(e);
                const label = `${e.timestamp}, ${k} ${NAME[k] ?? ""}, ${VERDICT_WORD[v]}, score ${fmtScore(e.threat_score)}${reason ? `, ${reason}` : ""}`;
                return (
                  <div key={e.event_id} id={`row-${e.event_id}`} role="option" aria-selected={selected === e.event_id} aria-label={label}
                    onClick={() => { select(e.event_id); if (openOnClick) onOpen(e.event_id); }} onDoubleClick={() => onOpen(e.event_id)}
                    className={clsx("absolute inset-x-0 cursor-default border-b border-line text-[0.875rem]", fresh && "row-in",
                      selected === e.event_id ? "bg-paper-3 shadow-[inset_3px_0_0_var(--fg)]" : "hover:bg-paper-2 active:bg-paper-3",
                      narrow ? "flex flex-col justify-center gap-1 px-4" : clsx("grid items-center", COLS))}
                    style={{ top: idx * ROW, height: ROW }}>
                    {narrow ? (
                      <>
                        <span className="flex items-center gap-3"><StatusMark kind={v} className="text-[0.875rem]" /><span className="mono text-fg-2">{k}</span><span className="text-fg-2">{NAME[k]}</span><span className="mono ml-auto text-[0.8125rem] text-fg-3">{e.timestamp}</span></span>
                        <span className="truncate text-[0.8125rem] text-fg-2">{reason || typeWord(e.threat_type) || <span className="mono text-fg-3">{e.session_id} · {STAGE[k] ?? k}</span>}</span>
                      </>
                    ) : (
                      <>
                        <span className="mono whitespace-nowrap px-3 text-fg-2">{e.timestamp}</span>
                        <span className="mono truncate px-3 text-fg-2" title={e.session_id}>{e.session_id}</span>
                        <span className="truncate px-3 text-fg-2">{STAGE[k] ?? "–"}</span>
                        <span className="truncate px-3"><span className="mono mr-1.5">{k}</span><span className="text-fg-2">{NAME[k]}</span></span>
                        <span className="px-3"><StatusMark kind={v} /></span>
                        <span className="mono whitespace-nowrap px-3" title={band ? `warn ${band.warn.toFixed(2)}, block ${band.block.toFixed(2)}` : undefined}>{fmtScore(e.threat_score)}{limit !== null && <span className="text-fg-3"> / {limit.toFixed(2)}</span>}</span>
                        <span className="truncate px-3 text-fg-2" title={reason || undefined}>{reason || typeWord(e.threat_type)}</span>
                      </>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

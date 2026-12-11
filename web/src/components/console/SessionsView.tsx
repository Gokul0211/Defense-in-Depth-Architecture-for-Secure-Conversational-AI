"use client";
import { useMemo } from "react";
import { useConsole } from "@/lib/state/console-store";
import { StatusMark } from "@/components/drawing/Status";
import { isScripted, SEVERITY_RANK, VERDICT_RANK, verdictOf } from "@/lib/console/model";
import type { ThreatEvent } from "@/lib/api/types";

const clock = (ts: number | null) => (ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }) : "–");
const sevWord = (s: string) => s.charAt(0) + s.slice(1).toLowerCase();

interface Row { id: string; started: number | null; last: number | null; count: number; sev: string; lastVerdict: ThreatEvent["action"] | null; blocked: boolean; terminated: boolean; top: ThreatEvent | null }

/** Every session the console knows, from its events and the backend's session summaries. Opening one filters Monitor to it. */
export function SessionsView({ events, scripted, emptyNote }: { events: ThreatEvent[]; scripted: Set<string>; emptyNote: React.ReactNode }) {
  const sessions = useConsole((s) => s.sessions);
  const setFilters = useConsole((s) => s.setFilters);
  const setView = useConsole((s) => s.setView);
  const select = useConsole((s) => s.selectEvent);

  const rows = useMemo<Row[]>(() => {
    const by = new Map<string, Row>();
    for (const e of [...events].reverse()) { // oldest first
      const r = by.get(e.session_id) ?? { id: e.session_id, started: e.ts, last: e.ts, count: 0, sev: "CLEAN", lastVerdict: null, blocked: false, terminated: false, top: null };
      r.count++; r.last = e.ts; r.lastVerdict = e.action;
      if ((SEVERITY_RANK[e.severity] ?? 0) > (SEVERITY_RANK[r.sev] ?? 0)) r.sev = e.severity;
      if (e.action === "BLOCKED") r.blocked = true;
      const rank = (x: ThreatEvent) => VERDICT_RANK[verdictOf(x.action)] * 10 + x.threat_score;
      if (!r.top || rank(e) > rank(r.top)) r.top = e;
      by.set(e.session_id, r);
    }
    for (const s of Object.values(sessions)) {
      const r = by.get(s.session_id) ?? { id: s.session_id, started: null, last: s.last_event_ts, count: s.event_count, sev: "CLEAN", lastVerdict: null, blocked: false, terminated: false, top: null };
      r.count = Math.max(r.count, s.event_count); r.terminated = s.terminated;
      if ((SEVERITY_RANK[s.risk] ?? 0) > (SEVERITY_RANK[r.sev] ?? 0)) r.sev = s.risk;
      by.set(s.session_id, r);
    }
    return [...by.values()].sort((a, b) => (b.last ?? 0) - (a.last ?? 0));
  }, [events, sessions]);

  if (!rows.length) return <div className="grid h-full place-items-center p-8 text-center text-[0.9375rem] text-fg-2">{emptyNote}</div>;

  const open = (r: Row) => { setFilters({ session: r.id }); if (r.top) select(r.top.event_id); setView("monitor"); };

  return (
    <div className="pane-scroll h-full overflow-auto">
      <table className="w-full border-collapse text-left text-[0.875rem]">
        <caption className="sr-only-text">Sessions, most recent first. Opening one shows its events in Monitor.</caption>
        <thead className="sticky top-0 bg-sheet">
          <tr className="border-b border-fg text-[0.75rem] text-fg-3">
            {["Session", "Started", "Last event", "Events", "Highest severity", "Last verdict", "Blocked"].map((h) => <th key={h} scope="col" className="whitespace-nowrap px-4 py-2 font-medium">{h}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id} className="border-b border-line hover:bg-paper-2">
              <th scope="row" className="px-4 py-2.5 font-normal">
                <button type="button" onClick={() => open(r)} className="text-link mono text-left">{r.id}</button>
                {isScripted(r.id, scripted) && <span className="ml-2 border border-line px-1.5 text-[0.75rem] text-fg-2">Scripted</span>}
              </th>
              <td className="mono px-4 py-2.5 text-fg-2">{clock(r.started)}</td>
              <td className="mono px-4 py-2.5 text-fg-2">{clock(r.last)}</td>
              <td className="mono px-4 py-2.5">{r.count}</td>
              <td className="px-4 py-2.5 text-fg-2">{sevWord(r.sev)}</td>
              <td className="px-4 py-2.5">{r.lastVerdict ? <StatusMark kind={verdictOf(r.lastVerdict)} /> : <span className="text-fg-3">–</span>}</td>
              <td className="px-4 py-2.5">{r.blocked || r.terminated ? <span className="font-semibold">Yes{r.terminated ? ", session ended" : ""}</span> : <span className="text-fg-2">No</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

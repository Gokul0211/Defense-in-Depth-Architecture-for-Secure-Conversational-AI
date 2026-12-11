import { create } from "zustand";
import type { ConnectionState, SessionState, SessionSummary, Stats, ThreatEvent, WsMessage } from "@/lib/api/types";
import { VERDICT_RANK, verdictOf } from "@/lib/console/model";

const RING = 1000;
const EMPTY: Stats = { active_sessions: 0, blocked: 0, counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }, layer_scores: { L1: 0, L2: 0, L3: 0, L4: 0, L5: 0 } };

export type View = "monitor" | "sessions" | "chat";
export type SortKey = "time" | "layer" | "verdict" | "score";
export interface Filters { q: string; verdict: "" | "ALLOWED" | "WARNED" | "BLOCKED"; layer: string; session: string }
const NO_FILTERS: Filters = { q: "", verdict: "", layer: "", session: "" };

type Store = {
  events: ThreatEvent[];            // newest first, ring buffer of 1,000
  sessions: Record<string, SessionSummary>;
  stats: Stats;
  connection: ConnectionState;
  retryAt: number | null;
  /** When the last connection attempt failed; null once live. Keeps "offline" steady while the socket retries. */
  lastFail: number | null;
  /** "recording" while a recorded real run plays; the console says "not live" the whole time. */
  source: "live" | "recording";
  recordedAt: string | null;
  view: View;
  selectedEventId: string | null;
  /** A scenario session the inspector follows (its most decisive event) until the presenter picks a row. */
  follow: string | null;
  filters: Filters;
  sort: { key: SortKey; dir: "asc" | "desc" };
  replayTs: number | null;          // seconds; null means "now"
  density: "comfortable" | "compact";
  setView: (v: View) => void;
  selectEvent: (id: string | null, manual?: boolean) => void;
  followSession: (sessionId: string | null) => void;
  setFilters: (f: Partial<Filters>) => void;
  clearFilters: () => void;
  setSort: (key: SortKey) => void;
  setReplayTs: (t: number | null) => void;
  setDensity: (d: "comfortable" | "compact") => void;
  ingest: (m: WsMessage) => void;
  hydrate: (events: ThreatEvent[], sessions: SessionSummary[]) => void;
  setConnection: (c: ConnectionState, retryInMs?: number) => void;
  startRecording: (recordedAt: string) => void;
  stopRecording: () => void;
};

const summarize = (s: SessionState): SessionSummary => ({
  session_id: s.session_id, risk: s.risk, overall: s.overall, turn_count: s.turn_count,
  event_count: s.events.length, last_event_ts: s.events.at(-1)?.ts ?? null,
  terminated: s.terminated, termination_reason: s.termination_reason,
});

const cleared = { events: [], sessions: {}, stats: EMPTY, selectedEventId: null, follow: null, replayTs: null };

/** Is b a more decisive pick than a for the followed session? Blocked over warned over allowed, then the higher score. */
const moreDecisive = (a: ThreatEvent | undefined, b: ThreatEvent) =>
  !a || VERDICT_RANK[verdictOf(b.action)] > VERDICT_RANK[verdictOf(a.action)] ||
  (VERDICT_RANK[verdictOf(b.action)] === VERDICT_RANK[verdictOf(a.action)] && b.threat_score > a.threat_score);

export const useConsole = create<Store>((set) => ({
  events: [], sessions: {}, stats: EMPTY, connection: "connecting", retryAt: null, lastFail: null,
  source: "live", recordedAt: null, view: "monitor",
  selectedEventId: null, follow: null, filters: NO_FILTERS, sort: { key: "time", dir: "desc" },
  replayTs: null, density: "comfortable",
  setView: (view) => set({ view }),
  selectEvent: (id, manual = true) => set((st) => ({ selectedEventId: id, follow: manual ? null : st.follow })),
  // the scenario may have finished before its POST returned, so pick from what has already arrived too
  followSession: (follow) => set((st) => ({
    follow,
    selectedEventId: follow ? (st.events.filter((e) => e.session_id === follow).reduce<ThreatEvent | undefined>((a, b) => (moreDecisive(a, b) ? b : a), undefined)?.event_id ?? null) : st.selectedEventId,
  })),
  setFilters: (f) => set((st) => ({ filters: { ...st.filters, ...f } })),
  clearFilters: () => set({ filters: NO_FILTERS }),
  setSort: (key) => set((st) => ({ sort: { key, dir: st.sort.key === key && st.sort.dir === "desc" ? "asc" : "desc" } })),
  setReplayTs: (replayTs) => set({ replayTs }),
  setDensity: (density) => { try { localStorage.setItem("dida.density", density); } catch { /* storage unavailable */ } set({ density }); },
  ingest: (m) => set((st) => {
    switch (m.type) {
      case "THREAT_EVENT": {
        const ev = m.payload;
        if (st.events.some((e) => e.event_id === ev.event_id)) return st;
        const events = [ev, ...st.events].slice(0, RING);
        if (st.follow !== ev.session_id) return { events };
        const cur = st.events.find((e) => e.event_id === st.selectedEventId && e.session_id === st.follow);
        return moreDecisive(cur, ev) ? { events, selectedEventId: ev.event_id } : { events };
      }
      case "SESSION_UPDATE": return { sessions: { ...st.sessions, [m.payload.session_id]: summarize(m.payload) } };
      case "STATS_UPDATE": return { stats: m.payload };
      case "RESET": return { ...cleared, stats: m.payload ?? EMPTY };
      default: return st;
    }
  }),
  hydrate: (events, sessions) => set((st) => {
    const known = new Set(st.events.map((e) => e.event_id));
    const merged = [...st.events, ...events.filter((e) => !known.has(e.event_id))].sort((a, b) => b.ts - a.ts).slice(0, RING);
    return { events: merged, sessions: { ...Object.fromEntries(sessions.map((s) => [s.session_id, s])), ...st.sessions } };
  }),
  setConnection: (connection, retryInMs) => set((st) => ({
    connection, retryAt: retryInMs ? Date.now() + retryInMs : null,
    lastFail: connection === "disconnected" ? Date.now() : connection === "live" ? null : st.lastFail,
  })),
  startRecording: (recordedAt) => set({ ...cleared, source: "recording", recordedAt, filters: NO_FILTERS }),
  stopRecording: () => set({ ...cleared, source: "live", recordedAt: null, filters: NO_FILTERS }),
}));

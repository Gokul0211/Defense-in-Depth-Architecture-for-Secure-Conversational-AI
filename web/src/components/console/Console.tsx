"use client";
import { Component, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import clsx from "clsx";
import { TopBar } from "./TopBar";
import { LayerStrip } from "./LayerStrip";
import { EventTable } from "./EventTable";
import { Inspector } from "./Inspector";
import { ReplayBar } from "./ReplayBar";
import { SessionsView } from "./SessionsView";
import { OfflinePanel } from "./OfflinePanel";
import { HelpSheet } from "./HelpSheet";
import { ChatPanel } from "./ChatPanel";
import { useMedia } from "@/hooks/useMedia";
import { useThresholds } from "@/hooks/useThresholds";
import { connectEvents } from "@/lib/api/socket";
import { api, API_URL } from "@/lib/api/client";
import { useConsole } from "@/lib/state/console-store";
import { headline } from "@/lib/console/model";
import { findRecording, loadRecording, playRecording } from "@/lib/console/recording";

const HOST = API_URL.replace(/^https?:\/\//, "");
const clock = (ms: number) => new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const isTyping = (t: EventTarget | null) => t instanceof HTMLElement && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
const dateLabel = (iso: string) => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" }); };

/** Keeps a failure inside the chat view from taking the monitor down with it. */
class ViewBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert" className="grid flex-1 place-items-center p-8 text-center">
        <div className="max-w-[42ch]">
          <p className="font-semibold">The chat view stopped working</p>
          <p className="mt-2 text-fg-2">Monitor and Sessions still work. Try the chat again, or reload the page.</p>
          <button type="button" onClick={() => this.setState({ failed: false })} className="text-link mt-4">Try again</button>
        </div>
      </div>
    );
  }
}

/** Loads the last 300 events and the session list, unless a recording took over in the meantime. */
function hydrateLive() {
  Promise.all([api.events(300), api.sessions()])
    .then(([e, ss]) => { const st = useConsole.getState(); if (st.source === "live") st.hydrate(e, ss); })
    .catch(() => { /* the socket's state already says what is wrong */ });
}

/**
 * The console: what DIDA decided, as it happens. Monitor (events and the inspector), Sessions and Chat. Every number on
 * it comes from the backend's events or its live thresholds; with no backend it says so, and a recorded real run plays
 * only under a "not live" bar.
 */
export function Console({ initialSession }: { initialSession?: string }) {
  const conn = useConsole((s) => s.connection);
  const lastFail = useConsole((s) => s.lastFail);
  const source = useConsole((s) => s.source);
  const recordedAt = useConsole((s) => s.recordedAt);
  const events = useConsole((s) => s.events);
  const view = useConsole((s) => s.view);
  const setView = useConsole((s) => s.setView);
  const selectedId = useConsole((s) => s.selectedEventId);
  const follow = useConsole((s) => s.follow);
  const session = useConsole((s) => s.filters.session);
  const replayTs = useConsole((s) => s.replayTs);

  const wide = useMedia("(min-width: 1280px)");
  const narrow = !useMedia("(min-width: 768px)");
  const live = conn === "live" && source === "live";
  const offline = source === "live" && conn !== "live" && lastFail !== null;
  const connecting = source === "live" && conn !== "live" && lastFail === null;
  const thresholds = useThresholds(live);

  const [scripted, setScripted] = useState<Set<string>>(() => new Set());
  const [announce, setAnnounce] = useState("");
  const [scenarioSignal, setScenarioSignal] = useState(0);
  const [rec, setRec] = useState<{ url: string; label: string } | null>(null);
  const [recState, setRecState] = useState<"idle" | "loading" | "playing" | "ended">("idle");
  const [recError, setRecError] = useState<string | null>(null);
  const stopRec = useRef<(() => void) | null>(null);
  const drawer = useRef<HTMLDialogElement>(null);
  const help = useRef<HTMLDialogElement>(null);
  const aside = useRef<HTMLElement>(null);

  // one socket per tab; while a recording plays, live frames are dropped so the two never mix
  useEffect(() => connectEvents({
    onMessage: (m) => { const st = useConsole.getState(); if (st.source === "live") st.ingest(m); },
    onState: (s, retry) => { useConsole.getState().setConnection(s, retry); if (s === "live") hydrateLive(); },
  }), []);

  useEffect(() => {
    const st = useConsole.getState();
    try { const d = localStorage.getItem("dida.density"); if (d === "compact" || d === "comfortable") st.setDensity(d); } catch { /* storage unavailable */ }
    if (initialSession) { st.setFilters({ session: initialSession }); st.setView("monitor"); }
    else if (window.location.hash === "#chat") st.setView("chat"); // deep link from the chat guide
    let alive = true;
    findRecording().then((url) => { if (alive && url) setRec({ url, label: url.replace(/^.*\//, "").replace(/\.jsonl$/, "") }); });
    return () => { alive = false; stopRec.current?.(); };
  }, [initialSession]);

  // screen readers hear new blocks, at most one every 5 s; history loaded on connect is not news
  useEffect(() => {
    let last = 0;
    return useConsole.subscribe((st, prev) => {
      const top = st.events[0];
      if (!top || top === prev.events[0] || top.action !== "BLOCKED" || prev.events.some((e) => e.event_id === top.event_id)) return;
      if (st.source === "live" && top.ts < Date.now() / 1000 - 30) return;
      if (Date.now() - last < 5000) return;
      last = Date.now();
      setAnnounce(`${headline(top)}, session ${top.session_id}`);
    });
  }, []);

  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      if (e.key !== "?" || e.metaKey || e.ctrlKey || e.altKey || isTyping(e.target) || document.querySelector("dialog[open]")) return;
      e.preventDefault();
      help.current?.showModal();
    };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);

  // below 1280 px the inspector is a drawer: it opens on a followed scenario's decision, and closes if the window widens
  useEffect(() => {
    const d = drawer.current;
    if (wide) { d?.close(); return; }
    if (follow && selectedId && d && !d.open) d.showModal();
  }, [wide, follow, selectedId]);

  const open = useCallback((id: string) => {
    useConsole.getState().selectEvent(id);
    if (wide) { aside.current?.scrollTo({ top: 0 }); aside.current?.focus({ preventScroll: true }); return; }
    const d = drawer.current;
    if (d && !d.open) d.showModal();
  }, [wide]);

  const onScenario = useCallback((sid: string, name: string) => {
    setScripted((s) => new Set(s).add(sid));
    const st = useConsole.getState();
    st.clearFilters(); st.setReplayTs(null); st.setView("monitor"); st.followSession(sid);
    setAnnounce(`Scenario started: ${name}`);
  }, []);
  const onHelp = useCallback(() => help.current?.showModal(), []);

  const play = async () => {
    if (!rec) return;
    setRecError(null); setRecState("loading");
    try {
      const r = await loadRecording(rec.url);
      stopRec.current?.();
      useConsole.getState().startRecording(dateLabel(r.manifest.recordedAt));
      setRecState("playing");
      stopRec.current = playRecording(r, (m) => { const st = useConsole.getState(); if (st.source === "recording") st.ingest(m); }, () => setRecState("ended"));
    } catch (e) {
      setRecState("idle");
      setRecError(e instanceof Error ? e.message : "The recording could not be played.");
    }
  };
  const leaveRecording = () => {
    stopRec.current?.(); stopRec.current = null; setRecState("idle");
    const st = useConsole.getState();
    st.stopRecording();
    if (st.connection === "live") hydrateLive();
  };

  // the session in focus: the filter, else the picked event's. During a replay the inspector shows the moment.
  const picked = useMemo(() => events.find((e) => e.event_id === selectedId), [events, selectedId]);
  const focus = session || picked?.session_id || null;
  const shown = replayTs === null || (picked && picked.ts <= replayTs) ? picked : events.find((e) => e.ts <= replayTs && (!focus || e.session_id === focus));
  const recent = useMemo(() => events.filter((e) => e.action !== "ALLOWED").slice(0, 3), [events]);
  const scope = useMemo(() => events.filter((e) => (replayTs === null || e.ts <= replayTs) && (!session || e.session_id === session)), [events, replayTs, session]);

  const emptyNote = connecting ? <p className="mono text-[0.875rem]">Connecting to {HOST}</p>
    : source === "recording" ? <p>The recorded run starts in a moment.</p>
    : (
      <div className="max-w-[40ch]">
        <p className="font-semibold text-fg">No events yet</p>
        <p className="mt-2">Run a scenario, or send a message in Chat, and each decision appears here as it is made.</p>
        {live && (
          <div className="mt-5 flex flex-wrap justify-center gap-3">
            <button type="button" onClick={() => setScenarioSignal((n) => n + 1)} className="h-10 border border-fg bg-fg px-4 text-[0.9375rem] font-medium text-paper active:scale-[0.98]">Run a scenario</button>
            <button type="button" onClick={() => setView("chat")} className="h-10 border border-fg px-4 text-[0.9375rem] font-medium active:bg-paper-2">Open Chat</button>
          </div>
        )}
      </div>
    );

  const monitor = (
    <>
      <LayerStrip events={scope} idle={connecting ? `Connecting to ${HOST}` : null} />
      <p className="border-b border-line px-4 py-2 text-[0.8125rem] text-fg-2 md:hidden">Made for a laptop screen. Tap an event to see its decision.</p>
      <div aria-busy={connecting || undefined} className={clsx("grid min-h-0 flex-1 xl:grid-cols-[minmax(0,1fr)_440px]", connecting && "opacity-60")}>
        <section aria-label="Events" className="min-h-0">
          <EventTable events={events} thresholds={thresholds} narrow={narrow} openOnClick={!wide} onOpen={open} emptyNote={emptyNote} />
        </section>
        <aside ref={aside} tabIndex={-1} aria-label="Inspector" className="pane-scroll hidden min-h-0 overflow-y-auto overscroll-contain border-l border-fg bg-sheet outline-none xl:block">
          {wide && <Inspector ev={shown} thresholds={thresholds} scripted={scripted} recent={recent} onPick={open} />}
        </aside>
      </div>
      {events.length > 0 && <ReplayBar events={events} sessionId={focus} collapsed={narrow} />}
    </>
  );

  const chatOff = (
    <div className="grid flex-1 place-items-center p-8 text-center">
      <div className="max-w-[42ch]">
        <p className="font-semibold">Chat needs the live backend</p>
        <p className="mt-2 text-fg-2">{source === "recording" ? "A recorded run cannot answer new messages. Leave the recording to chat." : `Waiting for ${HOST}.`}</p>
      </div>
    </div>
  );

  const body = offline && events.length === 0
    ? (
      <>
        <LayerStrip events={[]} idle="Not connected" />
        <OfflinePanel lastCheck={lastFail} recording={rec ? { label: recState === "loading" ? `${rec.label}, loading` : rec.label } : null} onPlay={play} playError={recError} />
      </>
    )
    : view === "sessions" ? <SessionsView events={events} scripted={scripted} emptyNote={emptyNote} />
    : view === "chat" ? (live ? <ViewBoundary><ChatPanel /></ViewBoundary> : chatOff)
    : monitor;

  return (
    <div className="flex h-dvh min-h-0 flex-col bg-paper text-fg">
      <TopBar onScenario={onScenario} onHelp={onHelp} scenarioSignal={scenarioSignal} />

      {source === "recording" && (
        <div role="region" aria-label="Recorded run" className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-fg bg-accent-wash px-4 py-2 text-[0.875rem]">
          <p><span className="font-semibold">Recorded run</span> · {recordedAt} · not live. {recState === "ended" ? "The recording has ended." : "Playing at its recorded pace."}</p>
          <div className="ml-auto flex items-center gap-3">
            {recState === "ended" && <button type="button" onClick={play} className="text-link">Play again</button>}
            <button type="button" onClick={leaveRecording} className="h-9 border border-fg bg-paper px-3 font-medium active:bg-paper-2">{conn === "live" ? "Back to live" : "Stop the recording"}</button>
          </div>
        </div>
      )}
      {offline && lastFail !== null && events.length > 0 && (
        <p className="border-b border-fg bg-paper-2 px-4 py-2 text-[0.875rem]">
          <span className="font-semibold">Offline.</span> The backend stopped answering; these are the events it sent before. The console reconnects by itself.{" "}
          <span className="mono text-[0.8125rem] text-fg-3">Last check {clock(lastFail)}.</span>
        </p>
      )}

      <main id="main" tabIndex={-1} className="flex min-h-0 flex-1 flex-col outline-none">
        <div role="tabpanel" id={`panel-${view}`} aria-labelledby={`tab-${view}`} className="flex min-h-0 flex-1 flex-col">{body}</div>
      </main>

      <dialog ref={drawer} aria-label="Inspector" onClose={() => useConsole.setState({ follow: null })} onClick={(e) => { if (e.target === e.currentTarget) e.currentTarget.close(); }}
        className="drawer m-0 h-dvh max-h-none w-full max-w-none bg-sheet p-0 text-fg md:ml-auto md:w-[440px] md:border-l md:border-fg">
        <div className="pane-scroll h-full overflow-y-auto overscroll-contain">
          {!wide && <Inspector ev={shown} thresholds={thresholds} scripted={scripted} onClose={() => drawer.current?.close()} />}
        </div>
      </dialog>
      <HelpSheet ref={help} />
      <p className="sr-only-text" role="status" aria-live="polite">{announce}</p>
    </div>
  );
}

"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import clsx from "clsx";
import { useConsole } from "@/lib/state/console-store";
import { LAYER_KEYS, layerKey, verdictOf } from "@/lib/console/model";
import type { ThreatEvent } from "@/lib/api/types";

const W = 1000, H = 84, LEFT = 0; // lane labels sit in HTML beside the SVG, which stretches to the width
const clock = (ts: number) => new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

/**
 * The focused session (the filter, else the selected event's session, else everything in view) on one time axis, one
 * lane per layer. Scrubbing sets the console's replay time; the table and inspector show that moment.
 */
export function ReplayBar({ events, sessionId, collapsed = false }: { events: ThreatEvent[]; sessionId: string | null; collapsed?: boolean }) {
  const replayTs = useConsole((s) => s.replayTs);
  const setReplay = useConsole((s) => s.setReplayTs);
  const [open, setOpen] = useState(!collapsed);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState<1 | 4>(1);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef(false);

  const list = useMemo(() => (sessionId ? events.filter((e) => e.session_id === sessionId) : events).slice().sort((a, b) => a.ts - b.ts), [events, sessionId]);
  const t0 = list[0]?.ts ?? 0, t1 = list.at(-1)?.ts ?? 0;
  const span = Math.max(4, t1 - t0);
  const a = t0 - span * 0.03, b = t1 + span * 0.03;
  const x = (t: number) => LEFT + ((t - a) / (b - a)) * (W - LEFT - 6);
  const at = replayTs === null ? b : Math.min(b, Math.max(a, replayTs));

  // play: walk the replay time from here to the end, then return to now
  useEffect(() => {
    if (!playing) return;
    let raf = 0, last = performance.now();
    let t = replayTs === null || replayTs >= t1 ? a : replayTs;
    const step = (now: number) => {
      t += ((now - last) / 1000) * speed; last = now;
      if (t >= t1) { setReplay(null); setPlaying(false); return; }
      setReplay(t);
      raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playing, speed, t1]);

  if (!list.length) return null;

  const scrub = (clientX: number) => {
    const r = svg.current?.getBoundingClientRect(); if (!r) return;
    const t = a + ((((clientX - r.left) / r.width) * W - LEFT) / (W - LEFT - 6)) * (b - a);
    setReplay(t >= t1 ? null : Math.max(a, t));
  };
  const times = list.map((e) => e.ts);
  const onKey = (e: React.KeyboardEvent) => {
    const cur = replayTs ?? Infinity;
    if (e.key === "ArrowLeft") { e.preventDefault(); const p = [...times].reverse().find((t) => t < cur - 1e-6); setReplay(p ?? a); }
    else if (e.key === "ArrowRight") { e.preventDefault(); const n = times.find((t) => t > cur + 1e-6); setReplay(n === undefined || n >= t1 ? null : n); }
    else if (e.key === "Home") { e.preventDefault(); setReplay(a); }
    else if (e.key === "End" || e.key === "Escape") { e.preventDefault(); setReplay(null); }
    else if (e.key === " ") { e.preventDefault(); setPlaying((p) => !p); }
  };

  const lane = (k: string) => LAYER_KEYS.indexOf(layerKey(k) as (typeof LAYER_KEYS)[number]);
  const laneH = (H - 6) / LAYER_KEYS.length;

  return (
    <section aria-label="Replay" className="border-t border-line bg-sheet">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2 text-[0.8125rem]">
        <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} className="text-link py-1 font-semibold">
          {open ? "Hide the timeline" : "Show the timeline"}
        </button>
        <span className="mono min-w-0 text-fg-2 [overflow-wrap:anywhere]">{sessionId ? `Session ${sessionId}` : "All events in view"} · {list.length} {list.length === 1 ? "event" : "events"} · {clock(t0)} to {clock(t1)}</span>
        {(open || replayTs !== null) && <span className="ml-auto flex items-center gap-2">
          {replayTs !== null && <span className="mono text-fg">At {clock(at)}</span>}
          <button type="button" onClick={() => setPlaying((p) => !p)} className="h-8 border border-fg px-3 hover:bg-fg hover:text-paper active:scale-[0.98]">{playing ? "Pause" : "Play"}</button>
          <div role="radiogroup" aria-label="Replay speed" className="flex h-8 border border-line">
            {([1, 4] as const).map((s) => <button key={s} type="button" role="radio" aria-checked={speed === s} onClick={() => setSpeed(s)}
              className={clsx("mono px-2.5", speed === s ? "bg-fg text-paper" : "text-fg-2 hover:bg-paper-2")}>{s}x</button>)}
          </div>
          <button type="button" onClick={() => { setPlaying(false); setReplay(null); }} disabled={replayTs === null} className="h-8 px-2 text-fg-2 hover:text-fg disabled:opacity-40">Back to now</button>
        </span>}
      </div>
      {open && (
        <div className="flex">
        {/* one label per lane, each exactly a lane tall so it sits on its line */}
        <ul aria-hidden className="mono h-[84px] w-11 shrink-0 overflow-hidden py-[3px] pl-4 text-[0.6875rem] leading-none text-fg-3">
          {LAYER_KEYS.map((k) => <li key={k} className="flex h-[13px] items-center">{k}</li>)}
        </ul>
        <svg ref={svg} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="block h-[84px] min-w-0 flex-1 cursor-ew-resize touch-none select-none focus-visible:outline-offset-[-2px]"
          role="slider" tabIndex={0} aria-label="Replay time" aria-valuemin={0} aria-valuemax={Math.round(b - a)} aria-valuenow={Math.round(at - a)}
          aria-valuetext={replayTs === null ? "Now, every event shown" : `${clock(at)}, events up to then shown`}
          onPointerDown={(e) => { drag.current = true; setPlaying(false); e.currentTarget.setPointerCapture(e.pointerId); scrub(e.clientX); }}
          onPointerMove={(e) => { if (drag.current) scrub(e.clientX); }}
          onPointerUp={() => { drag.current = false; }} onKeyDown={onKey}>
          {LAYER_KEYS.map((k, i) => {
            const y = 3 + i * laneH + laneH / 2;
            return <line key={k} x1={LEFT} x2={W - 6} y1={y} y2={y} stroke="var(--line)" vectorEffect="non-scaling-stroke" />;
          })}
          {list.map((e) => {
            const i = lane(e.layer); if (i < 0) return null;
            const y = 3 + i * laneH + laneH / 2, v = verdictOf(e.action);
            const hh = v === "allowed" ? 3.5 : 6.5;
            return <rect key={e.event_id} x={x(e.ts) - 2} y={y - hh} width={4} height={hh * 2} fill={v === "blocked" ? "var(--accent)" : "var(--fg)"} opacity={replayTs !== null && e.ts > replayTs ? 0.2 : v === "allowed" ? 0.55 : 1} />;
          })}
          <line x1={x(at)} x2={x(at)} y1={0} y2={H} stroke="var(--fg)" strokeWidth={2} vectorEffect="non-scaling-stroke" strokeDasharray={replayTs === null ? "3 3" : undefined} />
        </svg>
        </div>
      )}
    </section>
  );
}

"use client";
import { useEffect, useRef, useState } from "react";
import { Play } from "@phosphor-icons/react";
import { Button } from "@/components/ui/Button";
import { api, ApiError } from "@/lib/api/client";
import { LAYER_KEYS } from "@/lib/console/model";
import type { DemoScenario } from "@/lib/api/types";

/** Run scenario: the backend's scripted scenarios, one row each with what to watch. `openSignal` increments to open it. */
export function ScenarioMenu({ online, onStarted, openSignal = 0, disabledReason }: { online: boolean; onStarted: (sessionId: string, name: string) => void; openSignal?: number; disabledReason?: string }) {
  const dlg = useRef<HTMLDialogElement>(null);
  const [list, setList] = useState<DemoScenario[]>([]);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [cool, setCool] = useState(5);
  const [until, setUntil] = useState(0);
  const [now, setNow] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = () => { setLoadErr(null); api.demos().then((d) => { setList(d.scenarios); setCool(d.cooldown_seconds); }).catch(() => setLoadErr("The scenario list did not load.")); };
  useEffect(() => { if (online && !list.length) load(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [online]);
  useEffect(() => { if (until <= Date.now()) return; setNow(Date.now()); const id = setInterval(() => setNow(Date.now()), 250); return () => clearInterval(id); }, [until]);

  const show = () => { setErr(null); if (!list.length) load(); if (!dlg.current?.open) dlg.current?.showModal(); };
  const hide = () => dlg.current?.close();
  useEffect(() => { if (openSignal > 0 && online) show(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [openSignal]);
  const left = Math.max(0, Math.ceil((until - now) / 1000));

  const run = async (s: DemoScenario) => {
    setErr(null); setBusy(s.id);
    try { const r = await api.runDemo(s.id); onStarted(r.session_id, r.name ?? s.name); setUntil(Date.now() + cool * 1000); setNow(Date.now()); hide(); }
    catch (e) {
      setErr(e instanceof ApiError ? e.message : "The scenario did not start. Check that the backend is still running.");
      if (e instanceof ApiError && e.status === 429) { setUntil(Date.now() + cool * 1000); setNow(Date.now()); }
    } finally { setBusy(null); }
  };

  return (
    <>
      <span title={!online ? disabledReason : undefined}>
        <Button size="sm" variant="secondary" onClick={show} disabled={!online}>
          <Play size={14} weight="fill" aria-hidden />Run scenario{left > 0 && <span className="mono text-fg-3">{left}s</span>}
        </Button>
      </span>
      <dialog ref={dlg} onClick={(e) => { if (e.target === dlg.current) hide(); }} aria-labelledby="scn-title"
        className="m-auto w-[min(46rem,94vw)] border border-fg bg-paper p-0 text-fg backdrop:bg-fg/25">
        <div className="flex items-start justify-between gap-4 border-b border-line px-6 py-5">
          <div>
            <h2 id="scn-title" className="text-[1.25rem] font-semibold">Run a scenario</h2>
            <p className="mt-1 max-w-[56ch] text-[0.9375rem] text-fg-2">Each sends prepared traffic through the running backend. Its events are marked as scripted, and the inspector opens on its decision.</p>
          </div>
          <button type="button" onClick={hide} aria-label="Close" className="-mr-2 grid size-10 shrink-0 place-items-center text-fg-2 hover:text-fg active:bg-paper-2">
            <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden><path d="M3 3l10 10M13 3L3 13" stroke="currentColor" strokeWidth="1.6" /></svg>
          </button>
        </div>
        {(err || loadErr) && <p role="alert" className="border-b border-line px-6 py-3 text-[0.9375rem] font-semibold">{err ?? loadErr} {loadErr && <button type="button" className="text-link font-normal" onClick={load}>Retry</button>}</p>}
        <ul className="pane-scroll max-h-[70dvh] overflow-auto">
          {list.map((s) => {
            const layers = (s.layers ?? []).filter((l) => (LAYER_KEYS as readonly string[]).includes(l));
            const disabled = left > 0 || busy !== null;
            return (
              <li key={s.id} className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-line px-6 py-4 last:border-b-0">
                <div className="min-w-0 flex-1 basis-72">
                  <h3 className="font-semibold">{s.name}</h3>
                  <p className="mt-1 max-w-[60ch] text-[0.9375rem] text-fg-2">{s.desc ?? s.description}</p>
                  <p className="mono mt-1.5 text-[0.75rem] text-fg-3">
                    {layers.length ? `Layers: ${layers.join(", ")}` : ""}{s.source ? `${layers.length ? " · " : ""}Replays a real item from ${s.source}` : ""}
                  </p>
                </div>
                <Button size="sm" onClick={() => run(s)} disabled={disabled} aria-label={`Run ${s.name}`}>
                  {busy === s.id ? "Starting" : left > 0 ? `Ready in ${left}s` : "Run"}
                </Button>
              </li>
            );
          })}
          {!list.length && !loadErr && <li className="px-6 py-8 text-center text-[0.9375rem] text-fg-2">Loading the scenarios</li>}
        </ul>
      </dialog>
    </>
  );
}

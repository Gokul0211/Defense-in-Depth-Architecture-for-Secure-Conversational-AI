"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import { MagnifyingGlass } from "@phosphor-icons/react";
import clsx from "clsx";
import { api } from "@/lib/api/client";
import { useConsole } from "@/lib/state/console-store";
import { LAYER_KEYS, NAME } from "@/lib/console/model";
import type { DemoScenario } from "@/lib/api/types";

interface Cmd { id: string; label: string; hint: string; run: () => void | Promise<void> }

/** Ctrl K: run a scenario, filter, switch view, change density, go back to now, reset. */
export function CommandPalette({ live, onScenario, onReset, onHelp }: { live: boolean; onScenario: (sid: string, name: string) => void; onReset: () => void; onHelp: () => void }) {
  const dlg = useRef<HTMLDialogElement>(null);
  const inp = useRef<HTMLInputElement>(null);
  const [q, setQ] = useState("");
  const [i, setI] = useState(0);
  const [scenarios, setScenarios] = useState<DemoScenario[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const setFilters = useConsole((s) => s.setFilters);
  const clearFilters = useConsole((s) => s.clearFilters);
  const setReplay = useConsole((s) => s.setReplayTs);
  const setView = useConsole((s) => s.setView);
  const density = useConsole((s) => s.density);
  const setDensity = useConsole((s) => s.setDensity);

  const close = () => dlg.current?.close();
  const open = () => {
    setQ(""); setI(0); setMsg(null);
    if (!dlg.current?.open) dlg.current?.showModal();
    setTimeout(() => inp.current?.focus(), 0);
    if (!scenarios.length && live) api.demos().then((d) => setScenarios(d.scenarios)).catch(() => {});
  };

  useEffect(() => {
    const k = (e: KeyboardEvent) => { if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); if (dlg.current?.open) close(); else open(); } };
    window.addEventListener("keydown", k); return () => window.removeEventListener("keydown", k);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scenarios.length, live]);

  const cmds = useMemo<Cmd[]>(() => [
    ...(live ? scenarios.map<Cmd>((s) => ({ id: `run-${s.id}`, label: `Run scenario: ${s.name}`, hint: (s.layers ?? []).join(" "), run: async () => {
      try { const r = await api.runDemo(s.id); onScenario(r.session_id, s.name); close(); } catch (e) { setMsg(e instanceof Error ? e.message : "The scenario did not start."); }
    } })) : []),
    { id: "v-monitor", label: "Show Monitor", hint: "view", run: () => { setView("monitor"); close(); } },
    { id: "v-sessions", label: "Show Sessions", hint: "view", run: () => { setView("sessions"); close(); } },
    { id: "v-chat", label: "Show Chat", hint: "view", run: () => { setView("chat"); close(); } },
    { id: "f-blocked", label: "Show only blocked events", hint: "filter", run: () => { setFilters({ verdict: "BLOCKED" }); setView("monitor"); close(); } },
    { id: "f-warned", label: "Show only warned events", hint: "filter", run: () => { setFilters({ verdict: "WARNED" }); setView("monitor"); close(); } },
    ...LAYER_KEYS.map<Cmd>((l) => ({ id: `f-${l}`, label: `Show only ${l} ${NAME[l]}`, hint: "filter", run: () => { setFilters({ layer: l }); setView("monitor"); close(); } })),
    { id: "f-clear", label: "Clear filters", hint: "filter", run: () => { clearFilters(); close(); } },
    { id: "now", label: "Back to now (leave the replay)", hint: "replay", run: () => { setReplay(null); close(); } },
    { id: "density", label: density === "compact" ? "Use comfortable rows" : "Use compact rows", hint: "rows", run: () => { setDensity(density === "compact" ? "comfortable" : "compact"); close(); } },
    { id: "help", label: "Keyboard shortcuts and glossary", hint: "?", run: () => { close(); onHelp(); } },
    ...(live ? [{ id: "reset", label: "Reset the console", hint: "clears the backend", run: () => { close(); onReset(); } } as Cmd] : []),
  ], [live, scenarios, onScenario, onReset, onHelp, setFilters, clearFilters, setReplay, setView, density, setDensity]);

  const shown = cmds.filter((c) => (c.label + " " + c.hint).toLowerCase().includes(q.trim().toLowerCase()));
  useEffect(() => setI(0), [q]);

  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") { e.preventDefault(); setI((x) => Math.min(shown.length - 1, x + 1)); }
    else if (e.key === "ArrowUp") { e.preventDefault(); setI((x) => Math.max(0, x - 1)); }
    else if (e.key === "Enter") { e.preventDefault(); shown[i]?.run(); }
  };

  return (
    <>
      <button type="button" onClick={open} className="hidden h-10 items-center gap-2 border border-line px-3 text-[0.875rem] text-fg-2 hover:border-fg hover:text-fg active:bg-paper-2 xl:flex" aria-label="Commands (Ctrl K)">
        <MagnifyingGlass size={15} aria-hidden />Commands<kbd className="mono border border-line bg-sheet px-1 text-[0.6875rem] text-fg-3">Ctrl K</kbd>
      </button>
      <dialog ref={dlg} onClick={(e) => { if (e.target === dlg.current) close(); }} aria-label="Commands"
        className="m-auto mt-[12vh] w-[min(34rem,94vw)] border border-fg bg-paper p-0 text-fg backdrop:bg-fg/25">
        <div className="flex items-center gap-3 border-b border-line px-4">
          <MagnifyingGlass size={16} className="text-fg-3" aria-hidden />
          <input ref={inp} value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={onKey} placeholder="Type a command" aria-label="Command"
            role="combobox" aria-expanded="true" aria-controls="cmd-list" aria-activedescendant={shown[i] ? `cmd-${shown[i].id}` : undefined}
            className="h-12 flex-1 bg-transparent text-[0.9375rem] outline-none placeholder:text-fg-3" />
        </div>
        {msg && <p role="alert" className="border-b border-line px-4 py-2 text-[0.875rem] font-semibold">{msg}</p>}
        <ul id="cmd-list" className="pane-scroll max-h-80 overflow-auto py-1" role="listbox" aria-label="Commands">
          {shown.length === 0 && <li className="px-4 py-4 text-[0.875rem] text-fg-2">No command matches.</li>}
          {shown.map((c, n) => (
            <li key={c.id} id={`cmd-${c.id}`} role="option" aria-selected={n === i} onClick={() => c.run()} onPointerEnter={() => setI(n)}
              className={clsx("flex cursor-default items-center justify-between gap-3 px-4 py-2.5 text-[0.9375rem]", n === i ? "bg-fg text-paper" : "text-fg")}>
              <span>{c.label}</span><span className={clsx("mono text-[0.75rem]", n === i ? "text-paper" : "text-fg-3")}>{c.hint}</span>
            </li>
          ))}
        </ul>
      </dialog>
    </>
  );
}

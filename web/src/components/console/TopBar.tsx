"use client";
import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import clsx from "clsx";
import { DotsThree, Question } from "@phosphor-icons/react";
import { LabyrinthMark } from "@/components/brand/LabyrinthMark";
import { ScenarioMenu } from "./ScenarioMenu";
import { CommandPalette } from "./CommandPalette";
import { useConsole, type View } from "@/lib/state/console-store";
import { api, API_URL } from "@/lib/api/client";

const HOST = API_URL.replace(/^https?:\/\//, "");
const VIEWS: [View, string][] = [["monitor", "Monitor"], ["sessions", "Sessions"], ["chat", "Chat"]];

function Connection() {
  const conn = useConsole((s) => s.connection);
  const source = useConsole((s) => s.source);
  const recordedAt = useConsole((s) => s.recordedAt);
  const failed = useConsole((s) => s.lastFail !== null);
  // the socket says "connecting" on every retry; once a check has failed the words stay "Offline" until it is live
  const text = source === "recording" ? `Recorded run · ${recordedAt ?? ""} · not live`
    : conn === "live" ? `Live · ${HOST}` : failed ? "Offline" : `Connecting to ${HOST}`;
  return (
    <p role="status" className="mono flex min-w-0 items-center gap-2 text-[0.8125rem]">
      <span aria-hidden className={clsx("inline-block size-2.5 shrink-0 border border-fg", conn === "live" && source === "live" ? "bg-fg" : "bg-transparent")} />
      <span className="truncate">{text}</span>
    </p>
  );
}

/** A small menu: density and reset. Esc and a click outside close it; arrow keys move between its items. */
function Overflow({ live, onReset }: { live: boolean; onReset: () => void }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const density = useConsole((s) => s.density);
  const setDensity = useConsole((s) => s.setDensity);
  useEffect(() => {
    if (!open) return;
    box.current?.querySelector<HTMLElement>("[role^=menuitem]")?.focus();
    const out = (e: PointerEvent) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    window.addEventListener("pointerdown", out);
    return () => window.removeEventListener("pointerdown", out);
  }, [open]);
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") { setOpen(false); box.current?.querySelector<HTMLElement>("button")?.focus(); return; }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const items = [...(box.current?.querySelectorAll<HTMLElement>("[role^=menuitem]:not([disabled])") ?? [])];
    const i = items.indexOf(document.activeElement as HTMLElement);
    items[(i + (e.key === "ArrowDown" ? 1 : items.length - 1)) % items.length]?.focus();
  };
  const item = "flex h-10 w-full items-center gap-2 px-3 text-left text-[0.875rem] hover:bg-paper-2 focus-visible:bg-paper-2 disabled:text-fg-3";
  return (
    <div ref={box} className="relative" onKeyDown={onKey}>
      <button type="button" aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen((o) => !o)} aria-label="More"
        className="grid size-10 place-items-center text-fg-2 hover:text-fg active:bg-paper-2"><DotsThree size={22} weight="bold" aria-hidden /></button>
      {open && (
        <div role="menu" aria-label="More" className="absolute right-0 top-11 w-56 border border-fg bg-sheet py-1" style={{ zIndex: "var(--z-overlay)" }}>
          <button type="button" role="menuitemcheckbox" aria-checked={density === "compact"} className={item}
            onClick={() => { setDensity(density === "compact" ? "comfortable" : "compact"); setOpen(false); }}>
            <span aria-hidden className={clsx("size-3 border border-fg", density === "compact" && "bg-fg")} />Compact rows
          </button>
          <button type="button" role="menuitem" className={item} disabled={!live} title={live ? undefined : "Available when the backend is live"}
            onClick={() => { setOpen(false); onReset(); }}>Reset the console…</button>
        </div>
      )}
    </div>
  );
}

export function TopBar({ onScenario, onHelp, scenarioSignal }: { onScenario: (sid: string, name: string) => void; onHelp: () => void; scenarioSignal: number }) {
  const conn = useConsole((s) => s.connection);
  const source = useConsole((s) => s.source);
  const view = useConsole((s) => s.view);
  const setView = useConsole((s) => s.setView);
  const live = conn === "live" && source === "live";
  const dlg = useRef<HTMLDialogElement>(null);
  const [resetErr, setResetErr] = useState<string | null>(null);
  const askReset = () => { setResetErr(null); dlg.current?.showModal(); };

  const onTabKey = (e: React.KeyboardEvent, i: number) => {
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    const n = (i + (e.key === "ArrowRight" ? 1 : VIEWS.length - 1)) % VIEWS.length;
    setView(VIEWS[n][0]);
    document.getElementById(`tab-${VIEWS[n][0]}`)?.focus();
  };

  return (
    <header className="flex flex-wrap items-center gap-x-4 border-b border-fg bg-paper px-4 md:h-14 md:flex-nowrap">
      <div className="flex h-14 items-center gap-2.5">
        <Link href="/" aria-label="DIDA, home" className="-m-1 p-1"><LabyrinthMark className="size-6" decorative /></Link>
        <h1 className="text-[1.0625rem] font-semibold max-sm:sr-only">Console</h1>
      </div>
      <div role="tablist" aria-label="Console view" className="order-last -mx-4 flex w-[calc(100%+2rem)] border-t border-line md:order-none md:mx-0 md:ml-4 md:h-14 md:w-auto md:border-t-0">
        {VIEWS.map(([id, label], i) => (
          <button key={id} id={`tab-${id}`} type="button" role="tab" aria-selected={view === id} aria-controls={view === id ? `panel-${id}` : undefined} tabIndex={view === id ? 0 : -1}
            onClick={() => setView(id)} onKeyDown={(e) => onTabKey(e, i)}
            className={clsx("relative h-11 flex-1 px-4 text-[0.9375rem] md:h-14 md:flex-none", view === id ? "font-semibold text-fg" : "text-fg-2 hover:text-fg")}>
            {label}{view === id && <span aria-hidden className="absolute inset-x-3 bottom-0 h-0.5 bg-fg" />}
          </button>
        ))}
      </div>
      <div className="ml-auto flex h-14 min-w-0 items-center gap-2 md:gap-3">
        <div className="hidden min-w-0 sm:block"><Connection /></div>
        <ScenarioMenu online={live} onStarted={onScenario} openSignal={scenarioSignal} disabledReason={source === "recording" ? "Not available during a recorded run" : "Available when the backend is live"} />
        <CommandPalette live={live} onScenario={onScenario} onReset={askReset} onHelp={onHelp} />
        <button type="button" onClick={onHelp} aria-label="Help (?)" className="grid size-10 place-items-center text-fg-2 hover:text-fg active:bg-paper-2"><Question size={20} aria-hidden /></button>
        <Overflow live={live} onReset={askReset} />
      </div>
      <div className="w-full pb-2 sm:hidden"><Connection /></div>

      <dialog ref={dlg} aria-labelledby="reset-t" className="m-auto w-[min(26rem,92vw)] border border-fg bg-paper p-6 text-fg backdrop:bg-fg/25">
        <h2 id="reset-t" className="text-[1.125rem] font-semibold">Reset the console?</h2>
        <p className="mt-2 text-[0.9375rem] text-fg-2">This clears every event and session on the backend, for every open console. It cannot be undone.</p>
        {resetErr && <p role="alert" className="mt-3 text-[0.875rem] font-semibold">{resetErr}</p>}
        <div className="mt-6 flex justify-end gap-2">
          <button type="button" className="h-10 px-4 text-fg-2 hover:text-fg" onClick={() => dlg.current?.close()} autoFocus>Cancel</button>
          <button type="button" className="h-10 border border-fg bg-fg px-4 font-medium text-paper active:scale-[0.98]"
            onClick={async () => { try { await api.reset(); dlg.current?.close(); } catch { setResetErr("The reset did not reach the backend. Nothing was cleared."); } }}>
            Reset everything
          </button>
        </div>
      </dialog>
    </header>
  );
}

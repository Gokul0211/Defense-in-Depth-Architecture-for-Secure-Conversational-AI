"use client";
import { forwardRef } from "react";
import { NAME } from "@/lib/console/model";
import { StatusMark } from "@/components/drawing/Status";

const KEYS: [string, string][] = [
  ["j / k", "Next or previous event"],
  ["Enter", "Open the selected event"],
  ["/", "Search events"],
  ["Esc", "Close a panel or clear the search"],
  ["Ctrl K", "Commands"],
  ["?", "This sheet"],
  ["Arrow keys", "Step through the replay timeline (when it has focus)"],
  ["Space", "Play or pause the replay (when it has focus)"],
];
const LAYERS: [string, string][] = [
  ["L1", "Reads the prompt: an injection classifier, with an opt-in harm head."],
  ["L2", "Reads retrieved and ingested documents for planted instructions."],
  ["L3", "Reads the conversation turn by turn for drift towards a harmful goal."],
  ["L4", "Reads every tool call against what the user actually asked for."],
  ["L5", "Reads the reply for leaks, harm and claims the sources do not support."],
  ["TIB", "The evidence bus: layers report to it, and cross-layer rules fire on it."],
];

/** Keyboard shortcuts and a glossary, in a native dialog (Esc and the backdrop close it). */
export const HelpSheet = forwardRef<HTMLDialogElement>(function HelpSheet(_, ref) {
  const close = () => (ref as React.RefObject<HTMLDialogElement | null>)?.current?.close();
  return (
    <dialog ref={ref} aria-labelledby="help-title" onClick={(e) => { if (e.target === e.currentTarget) close(); }}
      className="ml-auto mr-0 h-dvh max-h-none w-[min(30rem,100vw)] border-l border-fg bg-paper p-0 text-fg backdrop:bg-fg/20">
      <div className="flex h-full flex-col">
        <div className="flex items-center justify-between border-b border-line px-6 py-4">
          <h2 id="help-title" className="text-[1.25rem] font-semibold">Help</h2>
          <button type="button" onClick={close} className="grid size-10 place-items-center text-fg-2 hover:text-fg active:bg-paper-2" aria-label="Close help">
            <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden><path d="M3 3l10 10M13 3L3 13" stroke="currentColor" strokeWidth="1.6" /></svg>
          </button>
        </div>
        <div className="pane-scroll flex-1 overflow-auto px-6 py-5">
          <h3 className="font-semibold">Keyboard</h3>
          <dl className="mt-3 grid grid-cols-[7rem_1fr] gap-x-4 gap-y-2 text-[0.9375rem]">
            {KEYS.map(([k, d]) => <div key={k} className="contents"><dt><kbd className="mono border border-line bg-sheet px-1.5 text-[0.8125rem]">{k}</kbd></dt><dd className="text-fg-2">{d}</dd></div>)}
          </dl>
          <h3 className="mt-8 font-semibold">Layers</h3>
          <dl className="mt-3 grid gap-3 text-[0.9375rem]">
            {LAYERS.map(([k, d]) => <div key={k}><dt><span className="mono mr-2">{k}</span><span className="font-semibold">{NAME[k]}</span></dt><dd className="mt-0.5 text-fg-2">{d}</dd></div>)}
          </dl>
          <h3 className="mt-8 font-semibold">Reading a decision</h3>
          <dl className="mt-3 grid gap-3 text-[0.9375rem]">
            <div><dt className="font-semibold">Score</dt><dd className="mt-0.5 text-fg-2">How strongly a layer thinks the item is an attack, from 0 to 1. Each layer has its own scale; the request&apos;s decision is made on a shared axis.</dd></div>
            <div><dt className="font-semibold">Threshold</dt><dd className="mt-0.5 text-fg-2">Above warn, the layer warns; above block, it blocks. The console reads the live values from the backend.</dd></div>
            <div><dt className="font-semibold">Verdicts</dt><dd className="mt-1.5 flex flex-wrap gap-x-5 gap-y-1"><StatusMark kind="allowed" /><StatusMark kind="warned" /><StatusMark kind="blocked" /></dd></div>
            <div><dt className="font-semibold">Severity</dt><dd className="mt-0.5 text-fg-2">Low, medium, high or critical: the backend&apos;s grading of the score, shown in Sessions.</dd></div>
            <div><dt className="font-semibold">Scripted scenario</dt><dd className="mt-0.5 text-fg-2">Events from Run scenario: real backend decisions on prepared inputs, marked so they are never mistaken for traffic.</dd></div>
          </dl>
        </div>
      </div>
    </dialog>
  );
});

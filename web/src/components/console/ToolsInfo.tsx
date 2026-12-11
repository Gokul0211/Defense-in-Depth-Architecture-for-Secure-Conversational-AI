"use client";
import { useEffect, useRef, useState } from "react";
import { Info } from "@phosphor-icons/react";
import { api } from "@/lib/api/client";

type ToolList = Awaited<ReturnType<typeof api.chatTools>>;

const CAP: Record<string, string> = {
  EGRESS: "sends a request out; a host you did not write waits for your approval",
  READ: "reads only",
};

/** The tools the model may call when Tools is on, as the backend reports them. Opens on hover, focus or click. */
export function ToolsInfo() {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<ToolList | null>(null);
  const [err, setErr] = useState(false);
  const root = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open || data) return;
    api.chatTools().then(setData, () => setErr(true));
  }, [open, data]);

  useEffect(() => {
    if (!open) return;
    const away = (e: PointerEvent) => { if (root.current && !root.current.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("pointerdown", away); document.removeEventListener("keydown", esc); };
  }, [open]);

  return (
    <div ref={root} className="relative" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button type="button" onClick={() => setOpen(true)} onFocus={() => setOpen(true)} aria-expanded={open} aria-controls="tools-info"
        aria-label="Which tools the model can use" className="grid size-8 place-items-center border border-line-strong text-fg-2 hover:bg-paper-2 hover:text-fg">
        <Info size={14} aria-hidden />
      </button>
      {open && (
        <div id="tools-info" role="dialog" aria-label="Available tools" data-lenis-prevent
          className="absolute bottom-full right-0 z-20 w-80 border border-fg bg-sheet p-4 text-[0.8125rem] max-sm:fixed max-sm:inset-x-0 max-sm:bottom-0 max-sm:z-50 max-sm:w-auto max-sm:pb-[calc(1rem+env(safe-area-inset-bottom,0px))]">
          <p className="font-medium">Tools the model can call</p>
          <p className="mt-1 text-[0.75rem] text-fg-2">With Tools on, L4 checks every call before it runs, and every result is scanned before the model reads it.</p>
          {err ? <p className="mt-3 text-accent-text">Could not load the tool list from the backend.</p>
            : !data ? <p className="mt-3 text-fg-3">Loading...</p> : (
              <>
                <ul className="mt-3 space-y-2.5">
                  {data.tools.map((t) => (
                    <li key={t.name}>
                      <p><span className="mono text-fg">{t.name}</span> <span className="mono text-[0.6875rem] text-fg-3">{t.capability}</span></p>
                      <p className="text-[0.75rem] text-fg-2">{t.description}</p>
                      {CAP[t.capability] && <p className="text-[0.6875rem] text-fg-3">{CAP[t.capability]}</p>}
                    </li>
                  ))}
                </ul>
                {data.budget && <p className="mono mt-3 border-t border-line pt-2 text-[0.6875rem] text-fg-3">
                  Budget per answer: {data.budget.steps} steps, {data.budget.tool_calls} calls, {data.budget.seconds} s</p>}
              </>
            )}
        </div>
      )}
    </div>
  );
}

"use client";
import { useMemo } from "react";
import clsx from "clsx";
import { useConsole } from "@/lib/state/console-store";
import { actingLayer, LAYER_KEYS, NAME, verdictOf, wallsRead } from "@/lib/console/model";
import type { ThreatEvent } from "@/lib/api/types";

/**
 * One cell per layer and the evidence bus: how many of the events in view each one read, warned on and blocked.
 * Counted from those events, nothing else. A cell filters the table to its layer.
 */
export function LayerStrip({ events, idle }: { events: ThreatEvent[]; idle: string | null }) {
  const layer = useConsole((s) => s.filters.layer);
  const setFilters = useConsole((s) => s.setFilters);
  const counts = useMemo(() => {
    const c = Object.fromEntries(LAYER_KEYS.map((k) => [k, { read: 0, warned: 0, blocked: 0 }]));
    for (const e of events) {
      const r = wallsRead(e);
      for (const k of r) c[k].read++;
      c.TIB.read++; // every decision reports to the bus
      const v = verdictOf(e.action);
      if (v !== "allowed") { const a = actingLayer(e); if (c[a]) c[a][v]++; }
    }
    return c;
  }, [events]);

  return (
    <div className="border-b border-line bg-sheet">
      <ul className="pane-scroll grid snap-x auto-cols-[minmax(9.5rem,1fr)] grid-flow-col overflow-x-auto md:grid-flow-row md:grid-cols-6" aria-label="Layers">
        {LAYER_KEYS.map((k) => {
          const n = counts[k];
          const on = layer === k;
          return (
            <li key={k} className="snap-start border-r border-line last:border-r-0">
              <button type="button" aria-pressed={on} onClick={() => setFilters({ layer: on ? "" : k })}
                title={on ? `Show every layer again` : `Show only ${k} ${NAME[k]} events`}
                className={clsx("flex h-full min-h-16 w-full flex-col justify-center gap-1 px-4 py-2.5 text-left", on ? "bg-fg text-paper" : "hover:bg-paper-2 active:bg-paper-3")}>
                <span className="flex items-baseline gap-2"><span className="mono text-[0.8125rem]">{k}</span><span className="text-[0.9375rem] font-semibold">{NAME[k]}</span></span>
                {/* each count keeps its word; the line breaks between counts, never inside one */}
                <span className={clsx("flex flex-wrap gap-x-3 text-[0.8125rem]", on ? "text-paper" : "text-fg-2")}>
                  {(["read", "warned", "blocked"] as const).map((w) => (
                    <span key={w} className={clsx("whitespace-nowrap", w === "blocked" && !idle && n.blocked > 0 && !on && "font-semibold text-fg")}>
                      <span className="mono">{idle ? "–" : n[w]}</span> {w}
                    </span>
                  ))}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
      {idle && <p className="border-t border-line px-4 py-1.5 text-[0.75rem] text-fg-3">{idle}</p>}
    </div>
  );
}

"use client";
import { useRef, useState, type CSSProperties } from "react";
import { useRevealOnce } from "@/hooks/useRevealOnce";
import clsx from "clsx";
import { TOOLS, type Tool } from "@/lib/content/record";

export type DotRow = { id: string; name: string; note?: string; values: Record<Tool, number | null> };

/** Formats live here: a server component cannot hand functions to this client chart. */
const FORMATS = {
  rate: { value: (v: number) => v.toFixed(3), tick: (v: number) => String(v) },
  percent: {
    value: (v: number) => `${(v * 100).toFixed(v > 0 && v < 0.001 ? 2 : 1).replace(/\.0$/, "")} %`,
    tick: (v: number) => `${Math.round(v * 100)} %`,
  },
} as const;

/** Identity by shape and colour together: DIDA the painted square, the other guards ink shapes in a fixed order. */
export function ToolShape({ tool, size = 12 }: { tool: Tool; size?: number }) {
  const s = size;
  return (
    <svg width={s} height={s} viewBox="0 0 12 12" aria-hidden className="shrink-0 overflow-visible">
      {tool === "DIDA" && <rect x="0.5" y="0.5" width="11" height="11" fill="var(--accent)" stroke="var(--fg)" />}
      {tool === "ProtectAI v2" && <circle cx="6" cy="6" r="5.5" fill="var(--fg)" />}
      {tool === "PIGuard" && <path d="M6 0.4 L11.6 11.2 H0.4 Z" fill="none" stroke="var(--fg)" strokeWidth="1.4" strokeLinejoin="miter" />}
      {tool === "Llama Guard 3-1B" && <path d="M6 0.3 L11.7 6 L6 11.7 L0.3 6 Z" fill="var(--fg-2)" />}
    </svg>
  );
}

export function ToolLegend({ className }: { className?: string }) {
  return (
    <ul className={clsx("flex flex-wrap gap-x-6 gap-y-2 text-[0.9375rem]", className)} aria-label="Tools">
      {TOOLS.map((t) => (
        <li key={t} className={clsx("inline-flex items-center gap-2", t === "DIDA" ? "font-semibold text-fg" : "text-fg-2")}>
          <ToolShape tool={t} />{t}
        </li>
      ))}
    </ul>
  );
}

/**
 * A dot plot with one lane per tool in every row, so close values never hide each other. One axis, one measure. DIDA's
 * value is labelled; every mark shows its value on hover, and the table next to the chart carries every number.
 */
export function DotPlot({ title, better, rows, max, ticks, unit, summary }: {
  title: string; better: "higher" | "lower"; rows: readonly DotRow[]; max: number; ticks: readonly number[];
  unit: keyof typeof FORMATS; summary: string;
}) {
  const format = FORMATS[unit].value, tickFormat = FORMATS[unit].tick;
  const [hover, setHover] = useState<{ row: string; tool: Tool } | null>(null);
  const fig = useRef<HTMLElement>(null);
  useRevealOnce(fig); // plots once: gridlines rise, then each row's marks, then DIDA's value
  const at = (ms: number) => ({ "--d": `${ms}ms` }) as CSSProperties;
  const x = (v: number) => `${Math.min(100, (v / max) * 100)}%`;
  return (
    <figure ref={fig} data-reveal="wait">
      <figcaption className="flex items-baseline justify-between gap-4 border-b border-rule pb-2">
        <span className="text-[1.0625rem] font-semibold">{title}</span>
        <span className="text-[0.875rem] text-fg-3">{better === "higher" ? "Higher is better" : "Lower is better"}</span>
      </figcaption>
      <div role="img" aria-label={summary}>
        {rows.map((r, ri) => (
          <div key={r.id} className="grid grid-cols-[8.5rem_1fr] items-center gap-4 border-b border-line py-2.5 md:grid-cols-[10.5rem_1fr]">
            <p className="text-[0.9375rem] leading-tight" aria-hidden>{r.name}{r.note && <span className="text-fg-3"> *</span>}</p>
            <div className="relative h-14" aria-hidden>
              {ticks.map((t, k) => <span key={t} className="rv-rise absolute inset-y-0 w-px bg-line" style={{ left: x(t), ...at(k * 30) }} />)}
              {TOOLS.map((tool, lane) => {
                const v = r.values[tool];
                if (v === null) return null;
                const on = hover?.row === r.id && hover.tool === tool;
                return (
                  <span key={tool} className="rv-pop absolute -translate-x-1/2 -translate-y-1/2" style={{ left: x(v), top: `${10 + lane * 12}px`, ...at(400 + ri * 60 + lane * 15) }}
                    onPointerEnter={() => setHover({ row: r.id, tool })} onPointerLeave={() => setHover(null)}>
                    <span className="absolute -inset-2" />
                    <ToolShape tool={tool} size={tool === "DIDA" ? 12 : 10} />
                    {tool === "DIDA" && (
                      <span className={clsx("rv-fade mono absolute top-1/2 -translate-y-1/2 whitespace-nowrap bg-paper px-1 text-[0.875rem] text-fg", v / max > 0.8 ? "right-full mr-1" : "left-full ml-1")} style={at(650 + ri * 60)}>
                        {format(v)}
                      </span>
                    )}
                    {on && (
                      <span className="absolute bottom-full left-1/2 z-10 mb-2 w-max -translate-x-1/2 border border-rule bg-sheet px-2 py-1 text-[0.8125rem] leading-snug text-fg">
                        {tool}: {format(v)}
                      </span>
                    )}
                  </span>
                );
              })}
            </div>
          </div>
        ))}
        <div className="mono relative ml-[calc(8.5rem+1rem)] mt-1.5 h-5 text-[0.875rem] text-fg-3 md:ml-[calc(10.5rem+1rem)]" aria-hidden>
          {ticks.map((t, k) => (
            // end labels align inward, so the last one never hangs past a phone's edge
            <span key={t} className={clsx("absolute whitespace-nowrap", k === 0 ? "" : k === ticks.length - 1 ? "-translate-x-full" : "-translate-x-1/2")} style={{ left: x(t) }}>{tickFormat(t)}</span>
          ))}
        </div>
      </div>
    </figure>
  );
}

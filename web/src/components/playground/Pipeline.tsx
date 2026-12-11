"use client";
import { useEffect, useRef } from "react";
import clsx from "clsx";
import { motion, prefersReducedMotion } from "@/lib/animations/core";
import { LAYER_NAMES } from "@/lib/console-utils";

const NODES = ["L1", "L2", "L3", "L4", "L5"];
export type PipeState = "idle" | "running" | "done";

/** The request travels the layers this tool uses: each layer it reaches fills ink, the layer that stops it fills orange. */
export function Pipeline({ used, stopLayer, state }: { used: string[]; stopLayer: string | null; state: PipeState }) {
  const bar = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = bar.current; if (!el) return;
    // the bar runs from L1's centre to L5's, so node i sits at i / 4 of it
    const to = state === "idle" ? 0 : state === "done" && stopLayer ? NODES.indexOf(stopLayer) / (NODES.length - 1) : 1;
    if (state === "idle" || prefersReducedMotion()) { motion.set(el, { scaleX: to }); return; }
    const t = motion.to(el, { scaleX: to, duration: state === "running" ? 2.4 : 0.8, ease: "power2.inOut" });
    return () => { t.kill(); };
  }, [stopLayer, state]);

  let k = 0;
  return (
    <div className="surface-1 p-5" role="group" aria-label="Layers this request passes through">
      <div className="relative grid grid-cols-5">
        <div aria-hidden className="absolute left-[10%] right-[10%] top-[11px] h-px bg-line-strong" />
        <div ref={bar} aria-hidden className="absolute left-[10%] right-[10%] top-[10px] h-[3px] origin-left bg-fg" style={{ transform: "scaleX(0)" }} />
        {NODES.map((n) => {
          const on = used.includes(n);
          const lit = on && state !== "idle";
          const d = on ? 150 + k++ * 180 : 0;
          return (
            <div key={n} className="relative flex flex-col items-center gap-2 text-center">
              <span aria-hidden style={{ "--d": `${d}ms` } as React.CSSProperties}
                className={clsx("size-6 border-2 motion-safe:transition-colors motion-safe:duration-200 motion-safe:delay-(--d)",
                  on ? "border-fg" : "border-line-strong",
                  lit ? (state === "done" && n === stopLayer ? "bg-accent" : "bg-fg") : "bg-sheet")} />
              <span className={clsx("mono text-[0.8125rem]", on ? "text-fg" : "text-fg-3")}>{n}</span>
              <span className={clsx("hidden text-[0.8125rem] sm:block", on ? "text-fg-2" : "text-fg-3")}>{LAYER_NAMES[n]}</span>
              <span className="sr-only-text">{on ? (state === "done" && n === stopLayer ? "stopped here" : "used") : "not used"}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

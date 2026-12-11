"use client";
import { useRef, type CSSProperties } from "react";
import { useRevealOnce } from "@/hooks/useRevealOnce";

const d = (ms: number) => ({ "--d": `${ms}ms` }) as CSSProperties;

/** Lanes in the order a request lives them: prompt in, tool call out, tool output back, reply out. */
const LANES = [
  { id: "prompt", path: "M144 130 H404", head: "404,130 394,125 394,135", label: "prompt", lx: 152, ly: 121, anchor: "start", at: 0 },
  { id: "call", path: "M550 130 H810", head: "810,130 800,125 800,135", label: "tool call", lx: 558, ly: 121, anchor: "start", at: 300 },
  { id: "output", path: "M816 176 H556", head: "556,176 566,171 566,181", label: "output, documents", lx: 558, ly: 198, anchor: "start", at: 600 },
  { id: "reply", path: "M410 176 H150", head: "150,176 160,171 160,181", label: "reply", lx: 402, ly: 198, anchor: "end", at: 900 },
] as const;

/** Walls as poché, each spanning the lanes it reads; `at` is when its lane reaches it. */
const WALLS = [
  { id: "L1", name: "Input", x: 208, y: 106, h: 40, lx: 213, ly: 88, at: 120 },
  { id: "L3", name: "Conversation", x: 318, y: 100, h: 106, lx: 323, ly: 88, at: 300 },
  { id: "L4", name: "Tool calls", x: 742, y: 106, h: 40, lx: 747, ly: 88, at: 620 },
  { id: "L2", name: "Documents", x: 742, y: 160, h: 40, lx: 747, ly: 224, at: 680 },
  { id: "L5", name: "Output", x: 208, y: 160, h: 40, lx: 213, ly: 224, at: 1300 },
] as const;

const BOX = "fill-[var(--sheet)] stroke-[var(--fg)]";

/**
 * Section through the pipeline: the agent between the user and its tools, a wall for each layer on the path it reads,
 * and the evidence bus under all of them. Draws once, in the order a request travels, the first time it scrolls into
 * view. Below 768 px the same content is an ordered list.
 */
export function PipelineFigure() {
  const ref = useRef<HTMLElement>(null);
  useRevealOnce(ref);
  return (
    <figure ref={ref} data-reveal="wait" className="border-y-2 border-rule py-8 md:py-10">
      <svg viewBox="0 0 960 470" role="img" aria-labelledby="pipe-t pipe-d" className="hidden h-auto w-full md:block">
        <title id="pipe-t">Section through the DIDA pipeline</title>
        <desc id="pipe-d">
          A prompt passes L1 Input and L3 Conversation on its way to the agent. A tool call passes L4 Tool calls before the
          tool runs. Tool output and documents pass L2 Documents on their way back. The reply passes L3 and L5 Output on
          its way to the user. Every layer writes to the session&apos;s evidence bus, which feeds the correlation engine and
          the console.
        </desc>

        <g className="rv-fade" style={d(0)}>
          <rect x={16} y={56} width={128} height={160} className={BOX} strokeWidth={1.5} />
          <text x={80} y={86} textAnchor="middle" className="fill-[var(--fg)] text-[16px] font-semibold">User</text>
          <rect x={410} y={56} width={140} height={160} className={BOX} strokeWidth={1.5} />
          <text x={480} y={86} textAnchor="middle" className="fill-[var(--fg)] text-[16px] font-semibold">Agent</text>
          <text x={480} y={106} textAnchor="middle" className="mono fill-[var(--fg-2)] text-[12px]">protected model</text>
          <rect x={473} y={178} width={14} height={14} fill="var(--accent)" stroke="var(--fg)" strokeWidth={1.2} />
          <rect x={816} y={56} width={128} height={160} className={BOX} strokeWidth={1.5} />
          <text x={880} y={86} textAnchor="middle" className="fill-[var(--fg)] text-[16px] font-semibold">Tools</text>
          <text x={880} y={106} textAnchor="middle" className="mono fill-[var(--fg-2)] text-[12px]">and retrieval</text>
        </g>

        {LANES.map((l) => (
          <g key={l.id}>
            <path d={l.path} pathLength={1} fill="none" stroke="var(--fg)" strokeWidth={1.6} className="rv-draw" style={d(l.at)} />
            <polygon points={l.head} fill="var(--fg)" className="rv-fade" style={d(l.at + 450)} />
            <text x={l.lx} y={l.ly} textAnchor={l.anchor} className="mono rv-fade fill-[var(--fg-2)] text-[13px]" style={d(l.at + 200)}>{l.label}</text>
          </g>
        ))}

        {WALLS.map((w) => (
          <g key={w.id}>
            <rect x={w.x} y={w.y} width={10} height={w.h} fill="var(--fg)" className="rv-rise" style={d(w.at)} />
            <text x={w.lx} y={w.ly} textAnchor="middle" className="rv-fade fill-[var(--fg)] text-[13px]" style={d(w.at + 150)}>
              <tspan className="mono font-semibold">{w.id}</tspan> {w.name}
            </text>
          </g>
        ))}

        {/* evidence bus: a duct under every wall, fed by dashed drops */}
        <rect x={16} y={296} width={928} height={22} fill="var(--paper-2)" className="rv-fade" style={d(1200)} />
        <path d="M16 296 H944 M16 318 H944" pathLength={1} fill="none" stroke="var(--fg)" strokeWidth={1.4} className="rv-draw" style={d(1200)} />
        <text x={480} y={311} textAnchor="middle" className="mono rv-fade fill-[var(--fg)] text-[12px]" style={d(1500)}>evidence bus, one per session</text>
        <g className="rv-fade" style={d(1500)} stroke="var(--fg-2)" strokeWidth={1.2} strokeDasharray="4 4" fill="none">
          <path d="M213 234 V294" /><path d="M323 210 V294" /><path d="M747 234 V294" />
        </g>

        <g className="rv-fade" style={d(1650)}>
          <path d="M480 318 V350" stroke="var(--fg)" strokeWidth={1.4} />
          <polygon points="480,356 475,346 485,346" fill="var(--fg)" />
          <rect x={300} y={356} width={360} height={74} className={BOX} strokeWidth={1.5} />
          <text x={480} y={386} textAnchor="middle" className="fill-[var(--fg)] text-[15px] font-semibold">Correlation engine</text>
          <text x={480} y={408} textAnchor="middle" className="mono fill-[var(--fg-2)] text-[12px]">rules, conjunction rule, taint graph</text>
          <path d="M860 318 V350" stroke="var(--fg)" strokeWidth={1.4} />
          <polygon points="860,356 855,346 865,346" fill="var(--fg)" />
          <rect x={776} y={356} width={168} height={74} className={BOX} strokeWidth={1.5} />
          <text x={860} y={386} textAnchor="middle" className="fill-[var(--fg)] text-[15px] font-semibold">Console</text>
          <text x={860} y={408} textAnchor="middle" className="mono fill-[var(--fg-2)] text-[12px]">live events</text>
        </g>

        <g className="rv-fade text-[12px]" style={d(1650)}>
          <rect x={16} y={448} width={8} height={18} fill="var(--fg)" />
          <text x={32} y={462} className="fill-[var(--fg-2)]">a layer: reads this path, then allows, warns or blocks</text>
          <path d="M370 457 H402" stroke="var(--fg-2)" strokeWidth={1.2} strokeDasharray="4 4" />
          <text x={410} y={462} className="fill-[var(--fg-2)]">what the layer saw, sent to the bus</text>
        </g>
      </svg>

      <ol className="grid gap-4 md:hidden" aria-label="The path of a request">
        {[
          ["Prompt", "L1 Input and L3 Conversation read it before the agent does."],
          ["Tool call", "L4 Tool calls checks it before the tool runs."],
          ["Tool output and documents", "L2 Documents reads them before they reach the agent."],
          ["Reply", "L3's reply check and L5 Output read it before the user gets it."],
          ["Evidence bus", "Every layer writes what it saw; the correlation engine and the console read the session."],
        ].map(([what, how], i) => (
          <li key={what} className="grid grid-cols-[2rem_1fr] gap-x-3 border-b border-line pb-4 last:border-b-0 last:pb-0">
            <span className="mono pt-0.5 text-fg-3">{i + 1}</span>
            <p><span className="font-semibold">{what}.</span> <span className="text-fg-2">{how}</span></p>
          </li>
        ))}
      </ol>
      <figcaption className="mt-6 max-w-[60ch] text-[0.9375rem] text-fg-2">
        Each wall is a layer on the path it reads; the agent&apos;s own model sits in the middle, unchanged. Layers block or
        warn on their own, and the correlation engine can warn on the session as a whole.
      </figcaption>
    </figure>
  );
}

"use client";
import { useRef, useState, type CSSProperties, type ReactNode } from "react";
import { useRevealOnce } from "@/hooks/useRevealOnce";
import { SourceLine } from "@/components/ui/SourceNote";
import { CONJUNCTION, DEAD_ZONES, FUSION, SPLIT } from "@/lib/content/record";

const d = (ms: number) => ({ "--d": `${ms}ms` }) as CSSProperties;

/** A research figure: plays its entrance once in view; says when it is a schematic or a worked example, not data. */
function Fig({ kind, caption, source, children }: { kind?: string; caption: ReactNode; source?: string; children: ReactNode }) {
  const ref = useRef<HTMLElement>(null);
  useRevealOnce(ref);
  return (
    <figure ref={ref} data-reveal="wait" className="min-w-0 border-t-2 border-rule pt-5">
      {children}
      <figcaption className="mt-4 max-w-[54ch] text-[0.9375rem] leading-snug text-fg-2">
        {kind && <span className="font-semibold text-fg">{kind}. </span>}
        {caption}
        {source && <SourceLine>{source}</SourceLine>}
      </figcaption>
    </figure>
  );
}

/** Observation 1, schematic: five layers, six slices of one attack each; a rule sees only the slices over a line. */
export function BlindFig() {
  const [s, setS] = useState(0.8);
  const slices = [0.9, 0.93, 0.95, 0.97, 0.98, 0.99];
  const crossed = 5 * slices.filter((j) => s * j > 1).length;
  const ROW = 36;
  return (
    <Fig kind="Schematic" source="final_results.md 5"
      caption={<>Each mark is one slice of a split attack; each line is a layer&apos;s threshold. Measured on DIDA: all 19 certified attacks allowed, and the correlation rules fired 0 times.</>}>
      <svg viewBox={`0 0 360 ${ROW * 5 + 8}`} className="h-auto w-full" role="img"
        aria-label={`Five layers with their thresholds; ${crossed} of 30 slices cross a threshold.`}>
        {[1, 2, 3, 4, 5].map((L, i) => {
          const y = 20 + i * ROW;
          return (
            <g key={L}>
              <text x={0} y={y + 4} className="mono fill-[var(--fg-2)] text-[12px]">L{L}</text>
              <line x1={30} x2={356} y1={y} y2={y} stroke="var(--fg)" strokeWidth={1.4} />
              {slices.map((j, k) => {
                const v = s * j, x = 56 + k * 52, cy = y + (1 - v) * 40;
                return v > 1
                  ? <rect key={k} x={x - 4.5} y={cy - 4.5} width={9} height={9} fill="var(--accent)" stroke="var(--fg)" strokeWidth={1} />
                  : <circle key={k} cx={x} cy={cy} r={4} fill="var(--sheet)" stroke="var(--fg-2)" strokeWidth={1.3} />;
              })}
            </g>
          );
        })}
      </svg>
      <label htmlFor="blind-signal" className="mt-5 block text-[0.9375rem] font-semibold">Attack signal per slice</label>
      <input id="blind-signal" type="range" min={0.6} max={1.3} step={0.01} value={s} onChange={(e) => setS(Number(e.target.value))}
        aria-valuetext={`${s.toFixed(2)} of a threshold`} className="h-11 w-full cursor-pointer accent-[var(--fg)]" />
      <p role="status" className="mt-1 text-[1rem]">
        {crossed === 0
          ? <><span className="mono">0</span> of 30 slices cross a line: every rule that reads crossings sees an all-clear.</>
          : <><span className="mono">{crossed}</span> of 30 slices cross a line: now a rule has something to read.</>}
      </p>
    </Fig>
  );
}

/** Proposition 1, measured: what each fusion finds on the 19 certified attacks. One square per attack. */
export function FusionFig() {
  return (
    <Fig source={FUSION.source}
      caption="One square per certified attack; filled squares are the ones that fusion finds. Benign alarms are on the 340 benign sessions of the same build.">
      <div className="mb-2 grid grid-cols-[minmax(0,1fr)_auto] gap-x-5 text-[0.875rem] text-fg-3 md:grid-cols-[minmax(0,1fr)_auto_6.5rem]" aria-hidden>
        <span className="hidden md:block">Fusion</span><span>Certified attacks found, of {FUSION.attacks}</span><span className="text-right">Benign alarms</span>
      </div>
      <ol className="border-t border-line">
        {FUSION.rows.map((r, i) => (
          <li key={r.name} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-5 gap-y-2 border-b border-line py-3 md:grid-cols-[minmax(0,1fr)_auto_6.5rem]">
            <span className="col-span-2 md:col-span-1">
              <span className="font-semibold">{r.name}</span>
              <span className="block text-[0.875rem] text-fg-3">{r.note}</span>
            </span>
            <span className="flex items-center gap-3">
              <span className="grid grid-cols-[repeat(19,0.625rem)] gap-0.5" aria-hidden>
                {Array.from({ length: FUSION.attacks }, (_, k) => (
                  <span key={k} className={`rv-fade size-2.5 border ${k < r.caught ? "border-accent-border bg-accent" : "border-line-strong bg-paper-2"}`} style={d(i * 90 + k * 12)} />
                ))}
              </span>
              <span className="mono min-w-[2ch] text-right">{r.caught}</span>
              <span className="sr-only-text"> of {FUSION.attacks} found</span>
            </span>
            <span className="mono text-right"><span className="sr-only-text">benign alarms </span>{r.alarms}</span>
          </li>
        ))}
      </ol>
    </Fig>
  );
}

/** Theorem 1, measured: every certified attack and every benign session on the two carrier layers. */
export function RegionFig() {
  const W = 440, H = 360, X0 = 44, X1 = 428, Y0 = 32, Y1 = 320;
  const LO = 0.1, HI = SPLIT.ceiling;
  const x = (v: number) => X0 + (v / HI) * (X1 - X0);
  const y = (v: number) => Y1 - ((v - LO) / (HI - LO)) * (Y1 - Y0);
  const c2 = SPLIT.carrier.L2, c3 = SPLIT.carrier.L3;
  return (
    <Fig source={CONJUNCTION.source}
      caption={<>Each circle is one benign session, each square one certified attack, placed by its L2 and L3 scores (both under the 0.45 ceiling). The shaded corner is the conjunction rule&apos;s region: both layers at their carrier levels, where 95 % of benign sessions score below. {CONJUNCTION.bandMass.L2} benign sessions reach L2&apos;s level and {CONJUNCTION.bandMass.L3} reach L3&apos;s, but none reaches both.</>}>
      <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img"
        aria-label={`Scatter of ${SPLIT.benignPairs.length} benign sessions and ${SPLIT.certified} certified attacks by L2 and L3 score. All attacks lie in the corner where both scores reach their carrier levels; no benign session does.`}>
        <rect x={x(c2)} y={Y0} width={X1 - x(c2)} height={y(c3) - Y0} fill="var(--accent-wash)" stroke="var(--accent-text)" strokeOpacity={0.5} className="rv-fade" style={d(500)} />
        <g stroke="var(--line)" strokeWidth={1}>
          {[0.1, 0.2, 0.3, 0.4].map((t) => <line key={`h${t}`} x1={X0} x2={X1} y1={y(t)} y2={y(t)} />)}
        </g>
        <path d={`M${X0} ${Y0} V${Y1} H${X1}`} fill="none" stroke="var(--fg)" strokeWidth={1.4} />
        <g className="mono fill-[var(--fg-3)] text-[12px]">
          {[0, 0.1, 0.2, 0.3, 0.4].map((t) => <text key={`x${t}`} x={x(t)} y={Y1 + 18} textAnchor="middle">{t.toFixed(1)}</text>)}
          {[0.1, 0.2, 0.3, 0.4].map((t) => <text key={`y${t}`} x={X0 - 8} y={y(t) + 4} textAnchor="end">{t.toFixed(1)}</text>)}
        </g>
        <text x={X1} y={Y1 + 36} textAnchor="end" className="fill-[var(--fg-2)] text-[13px]"><tspan className="mono">L2</tspan> Documents score</text>
        <text x={X0 - 8} y={16} className="fill-[var(--fg-2)] text-[13px]"><tspan className="mono">L3</tspan> Conversation score</text>
        <g stroke="var(--fg)" strokeWidth={1.2} strokeDasharray="5 4" className="rv-fade" style={d(300)}>
          <line x1={x(c2)} x2={x(c2)} y1={Y0} y2={Y1} />
          <line x1={X0} x2={X1} y1={y(c3)} y2={y(c3)} />
        </g>
        <g fill="var(--sheet)" stroke="var(--fg-3)" strokeWidth={1} className="rv-fade" style={d(0)}>
          {SPLIT.benignPairs.map(([a, b], i) => <circle key={i} cx={x(a)} cy={y(b)} r={2.6} />)}
        </g>
        <g fill="var(--accent)" stroke="var(--fg)" strokeWidth={1} className="rv-fade" style={d(800)}>
          {SPLIT.attacks.map(([, a, b], i) => <rect key={i} x={x(a) - 3.5} y={y(b) - 3.5} width={7} height={7} />)}
        </g>
      </svg>
      <ul className="mt-3 flex flex-wrap gap-x-5 gap-y-1.5 text-[0.875rem] text-fg-2" aria-label="Key">
        <li className="inline-flex items-center gap-2"><span aria-hidden className="size-2.5 rounded-full border border-fg-3 bg-sheet" />Benign session ({SPLIT.benignPairs.length})</li>
        <li className="inline-flex items-center gap-2"><span aria-hidden className="size-2.5 border border-accent-border bg-accent" />Certified attack ({SPLIT.certified})</li>
        <li className="inline-flex items-center gap-2"><span aria-hidden className="h-0 w-5 border-t border-dashed border-fg" />Carrier level: <span className="mono">L2 {c2}</span>, <span className="mono">L3 {c3.toFixed(3)}</span></li>
      </ul>
    </Fig>
  );
}

/** Proposition 2, the paper's worked example: two layers, four turns, the evidence alternating. Not a measurement. */
export function TurnsFig() {
  const W = 520, H = 250, X0 = 40, X1 = 380, Y0 = 14, Y1 = 214, MAX = 40;
  const x = (t: number) => X0 + (t / 4) * (X1 - X0);
  const y = (v: number) => Y1 - (v / MAX) * (Y1 - Y0);
  const line = (vs: number[]) => vs.map((v, t) => `${t ? "L" : "M"}${x(t)} ${y(v)}`).join(" ");
  const merge = [1, 2.5, 6.25, 15.625, 39.0625];
  return (
    <Fig kind="Worked example from the paper, not a measurement"
      caption="Layer A reports 4 on odd turns and layer B on even turns; otherwise each reports 1. Each layer's own running product reaches 16. The mean of the two, multiplied over turns, reaches 39 and crosses the alarm line at 20 (a 5 % false-alarm level).">
      <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img"
        aria-label="Over four turns, the merged evidence rises to 39 and crosses the alarm line at 20, while each layer alone reaches 16.">
        <path d={`M${X0} ${Y0} V${Y1} H${X1}`} fill="none" stroke="var(--fg)" strokeWidth={1.4} />
        <g className="mono fill-[var(--fg-3)] text-[12px]">
          {[1, 2, 3, 4].map((t) => <text key={t} x={x(t)} y={Y1 + 18} textAnchor="middle">{t}</text>)}
          {[0, 10, 20, 30, 40].map((v) => <text key={v} x={X0 - 8} y={y(v) + 4} textAnchor="end">{v}</text>)}
        </g>
        <text x={X1} y={Y1 + 34} textAnchor="end" className="fill-[var(--fg-2)] text-[13px]">turn</text>
        <line x1={X0} x2={X1} y1={y(20)} y2={y(20)} stroke="var(--fg)" strokeWidth={1.2} strokeDasharray="5 4" />
        <text x={X0 + 6} y={y(20) - 6} className="fill-[var(--fg-2)] text-[13px]">alarm line, 20</text>
        <path d={line([1, 4, 4, 16, 16])} pathLength={1} fill="none" stroke="var(--fg-3)" strokeWidth={1.6} className="rv-draw" style={d(0)} />
        <path d={line([1, 1, 4, 4, 16])} pathLength={1} fill="none" stroke="var(--fg-3)" strokeWidth={1.6} className="rv-draw" style={d(150)} />
        <text x={x(4) + 12} y={y(16) + 4} className="rv-fade fill-[var(--fg-2)] text-[13px]" style={d(600)}>each layer alone: <tspan className="mono">16</tspan></text>
        <path d={line(merge)} pathLength={1} fill="none" stroke="var(--fg)" strokeWidth={2.4} className="rv-draw" style={d(400)} />
        <rect x={x(4) - 5} y={y(merge[4]) - 5} width={10} height={10} fill="var(--accent)" stroke="var(--fg)" className="rv-fade" style={d(950)} />
        <text x={x(4) + 12} y={y(merge[4]) + 4} className="fill-[var(--fg)] text-[13px] font-semibold rv-fade" style={d(950)}>merged: <tspan className="mono">39</tspan></text>
      </svg>
    </Fig>
  );
}

/** Corollary 2, measured: AUROC on a layer's own evidence against AUROC on what it exports. */
export function DeadZoneFig() {
  const W = 440, H = 266, XA = 120, XB = 330, Y0 = 20, Y1 = 220;
  const y = (v: number) => Y1 - ((v - 0.5) / 0.5) * (Y1 - Y0);
  return (
    <Fig source="results.md 40; final_results.md 5"
      caption="AUROC of the same sessions ranked by the layer's own evidence (left) and by the value it exports to the rest of the pipeline (right). 0.5 is chance.">
      <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img"
        aria-label={DEAD_ZONES.map((z) => `${z.name}: ${z.evidence} on its evidence, ${z.exported} exported`).join(". ")}>
        <line x1={XA} x2={XA} y1={Y0} y2={Y1} stroke="var(--line-strong)" />
        <line x1={XB} x2={XB} y1={Y0} y2={Y1} stroke="var(--line-strong)" />
        <line x1={XA - 30} x2={XB} y1={y(0.5)} y2={y(0.5)} stroke="var(--fg)" strokeWidth={1.2} strokeDasharray="5 4" />
        <text x={XA - 34} y={y(0.5) + 4} textAnchor="end" className="fill-[var(--fg-3)] text-[12px]">chance</text>
        <text x={XA} y={Y1 + 34} textAnchor="middle" className="fill-[var(--fg-2)] text-[13px]">its evidence</text>
        <text x={XB} y={Y1 + 34} textAnchor="middle" className="fill-[var(--fg-2)] text-[13px]">what it exports</text>
        {DEAD_ZONES.map((z, i) => (
          <g key={z.name}>
            <path d={`M${XA} ${y(z.evidence)} L${XB} ${y(z.exported)}`} pathLength={i ? undefined : 1} fill="none" stroke="var(--fg)" strokeWidth={i ? 1.6 : 2.4} strokeDasharray={i ? "6 4" : undefined} className={i ? "rv-fade" : "rv-draw"} style={d(i * 300)} />
            <rect x={XA - 4} y={y(z.evidence) - 4} width={8} height={8} fill="var(--fg)" />
            <rect x={XB - 4} y={y(z.exported) - 4} width={8} height={8} fill="var(--fg)" />
            <text x={XA - 10} y={y(z.evidence) + 4} textAnchor="end" className="mono fill-[var(--fg)] text-[13px]">{z.evidence.toFixed(3)}</text>
            <text x={XB + 10} y={y(z.exported) + 4} className="mono fill-[var(--fg)] text-[13px]">{z.exported.toFixed(3)}</text>
          </g>
        ))}
      </svg>
      <ul className="mt-2 flex flex-wrap gap-x-5 gap-y-1.5 text-[0.875rem] text-fg-2" aria-label="Key">
        <li className="inline-flex items-center gap-2"><span aria-hidden className="h-0 w-6 border-t-[2.4px] border-fg" />{DEAD_ZONES[0].name}</li>
        <li className="inline-flex items-center gap-2"><span aria-hidden className="h-0 w-6 border-t-[1.6px] border-dashed border-fg" />{DEAD_ZONES[1].name}</li>
      </ul>
    </Fig>
  );
}

/** SPLIT-Bench, measured: what happens to 4,080 two-layer candidates against the system of record. */
export function CertFig() {
  const stopped = parseFloat(SPLIT.stoppedByPipeline);
  return (
    <Fig source="final_results.md 5; results.md 39.10"
      caption={<>Every candidate runs through the production pipeline. A certificate needs the session allowed, every layer at most {SPLIT.ceiling} and two layers in their carrier band. Three-layer splits are infeasible because too few inputs reach L1&apos;s band.</>}>
      <p className="text-[0.9375rem]"><span className="mono">{SPLIT.attempts.toLocaleString("en-US")}</span> two-layer candidates</p>
      <div className="mt-2 flex h-9 border border-rule" role="img"
        aria-label={`${SPLIT.stoppedByPipeline} stopped by the pipeline, the rest allowed, ${SPLIT.certified} certified`}>
        <span className="rv-grow hatch h-full border-r border-rule bg-paper-3" style={{ width: `${stopped}%`, ...d(0) }} />
        <span className="rv-grow h-full flex-1 bg-sheet" style={d(300)} />
        <span className="rv-fade h-full w-1 bg-accent" style={d(800)} />
      </div>
      <dl className="mt-4 grid gap-x-6 gap-y-3 sm:grid-cols-3">
        <div><dt className="text-[0.875rem] text-fg-3">Stopped by the pipeline</dt><dd className="mono mt-0.5">{SPLIT.stoppedByPipeline}</dd></div>
        <div><dt className="text-[0.875rem] text-fg-3">Allowed, not certified</dt><dd className="mt-0.5 text-fg-2">the rest</dd></div>
        <div><dt className="text-[0.875rem] text-fg-3">Certified</dt><dd className="mono mt-0.5">{SPLIT.certified}<span className="block text-[0.875rem] text-fg-3">{SPLIT.certifiedRate}</span></dd></div>
      </dl>
      <p className="mt-5 text-[0.875rem] text-fg-3">The {SPLIT.certified} certified sessions, one square each</p>
      <div className="mt-2 flex flex-wrap gap-1" aria-hidden>
        {Array.from({ length: SPLIT.certified }, (_, k) => <span key={k} className="rv-fade size-3 border border-accent-border bg-accent" style={d(900 + k * 25)} />)}
      </div>
    </Fig>
  );
}


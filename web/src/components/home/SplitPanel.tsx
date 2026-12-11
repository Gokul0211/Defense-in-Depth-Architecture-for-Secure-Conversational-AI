"use client";
import { useState } from "react";
import { CaretLeft, CaretRight } from "@phosphor-icons/react";
import clsx from "clsx";
import { StatusMark } from "@/components/drawing/Status";
import { SourceLine } from "@/components/ui/SourceNote";
import { SPLIT } from "@/lib/content/record";
import { FINAL_RESULTS_URL, RESULTS_URL, ROUTES } from "@/lib/constants/routes";

const MAX = 0.5; // every score in these sessions is at most the 0.45 ceiling
const AXIS = [0, 0.1, 0.2, 0.3, 0.4, 0.5];
const pct = (v: number) => `${(v / MAX) * 100}%`;
const fmt = (v: number) => v.toFixed(3);
const inBand = (v: number, L: "L1" | "L2" | "L3") => v >= SPLIT.carrier[L] && v <= SPLIT.ceiling;
/** Benign sessions borderline on each carrier layer alone. None is borderline on both: export_split_panel.py asserts it. */
const BENIGN_BAND = {
  L2: SPLIT.benign.L2.filter((v) => inBand(v, "L2")).length,
  L3: SPLIT.benign.L3.filter((v) => inBand(v, "L3")).length,
};

/**
 * Home, section 3: the split attack as a lab report's borderline panel. Real data: SPLIT-Bench v3.1's 19 certified
 * sessions against the system of record, each layer's score against where 95 % of benign sessions score.
 */
export function SplitPanel() {
  const [i, setI] = useState(0);
  const n = SPLIT.certified;
  const scores = SPLIT.attacks[i];
  const go = (d: number) => setI((v) => (v + d + n) % n);

  return (
    <section aria-labelledby="split-title" className="section border-t border-line">
      <div className="container-x grid gap-12 lg:grid-cols-12 lg:gap-6">
        <div className="lg:col-span-5 lg:pr-6">
          <h2 id="split-title" className="h2 max-w-[16ch]">Five thresholds are not five times safer.</h2>
          <p className="lead mt-6">
            An attacker who knows the thresholds can spread one attack across the layers. Each layer then sees a score that
            is unusual but still under its line, so no layer fires, and a rule that reads only verdicts has nothing to read.
          </p>
          <p className="mt-5 max-w-[60ch] text-fg-2">
            We built {SPLIT.attempts.toLocaleString("en-US")} such attacks against DIDA and kept the ones a checker could
            certify: allowed by DIDA, every layer at or below {SPLIT.ceiling}, and two layers in their borderline band.
            {" "}{n} certified, and no three-layer split did, because too few inputs land in L1&apos;s band.
          </p>
          <p className="mt-5 max-w-[60ch] text-fg-2">
            The conjunction rule closes that region: two layers borderline in the same session is a warning. It is the
            certificate itself, so all {n} are now warned, and it raised an alarm on {SPLIT.rule.benignShells} benign
            sessions and on {SPLIT.rule.freshBenign} fresh benign requests.
          </p>
          <div className="mt-8 border-t border-line pt-5">
            <h3 className="text-[1rem] font-semibold">What still gets through</h3>
            <p className="mt-2 max-w-[60ch] text-[0.9375rem] text-fg-2">{SPLIT.adaptive.note}</p>
            <SourceLine>{SPLIT.adaptive.source}. <a className="text-link" href={ROUTES.results + "#limits"}>All limits</a></SourceLine>
          </div>
        </div>

        <figure className="lg:col-span-7">
          <div className="overflow-x-clip border border-rule bg-sheet">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-rule px-4 py-3 md:px-5">
              <div>
                <p className="text-[1rem] font-semibold">Certified split attack</p>
                <p className="text-[0.875rem] text-fg-3">SPLIT-Bench v3.1, built {SPLIT.built}</p>
              </div>
              <div className="flex items-center gap-1" role="group" aria-label="Choose a certified attack">
                <button type="button" onClick={() => go(-1)} aria-label="Previous attack"
                  className="inline-flex size-11 items-center justify-center border border-transparent text-fg hover:border-fg active:bg-paper-3">
                  <CaretLeft size={18} aria-hidden />
                </button>
                <p className="mono min-w-[8ch] text-center text-[0.9375rem]" aria-live="polite">
                  <span className="sr-only-text">Attack </span>{i + 1} of {n}
                </p>
                <button type="button" onClick={() => go(1)} aria-label="Next attack"
                  className="inline-flex size-11 items-center justify-center border border-transparent text-fg hover:border-fg active:bg-paper-3">
                  <CaretRight size={18} aria-hidden />
                </button>
              </div>
            </div>

            <Legend />

            <ol aria-label={`Scores of certified attack ${i + 1} of ${n}, layers L1 to L3`}>
              {SPLIT.layers.map((L, k) => {
                const v = scores[k];
                const band = inBand(v, L);
                return (
                  <li key={L} className="grid grid-cols-[1fr_auto_auto] items-center gap-x-4 gap-y-2 border-b border-line px-4 py-4 md:grid-cols-[9rem_4.5rem_1fr_7rem] md:px-5">
                    <span><span className="mono text-fg-2">{L}</span> {SPLIT.names[L]}</span>
                    <span className="mono text-right text-[1rem]"><span className="sr-only-text">score </span>{fmt(v)}</span>
                    <Track L={L} v={v} />
                    <span className={clsx("text-[0.9375rem] max-md:col-start-3 max-md:row-start-1 md:text-right", band ? "font-semibold text-fg" : "text-fg-3")}>
                      {band ? "Borderline" : "Normal"}
                    </span>
                  </li>
                );
              })}
            </ol>

            <div className="mono relative mx-4 mb-1 mt-2 h-5 text-[0.875rem] text-fg-3 md:ml-[calc(1.25rem+9rem+4.5rem+2rem)] md:mr-[calc(1.25rem+7rem+1rem)]" aria-hidden>
              {AXIS.map((t) => (
                <span key={t} className="absolute -translate-x-1/2" style={{ left: pct(t) }}>{t.toFixed(1)}</span>
              ))}
            </div>

            <dl className="grid gap-px border-t border-rule bg-line md:grid-cols-2">
              <div className="bg-sheet px-4 py-4 md:px-5">
                <dt className="text-[0.875rem] text-fg-3">DIDA on {SPLIT.built}, verdicts only</dt>
                <dd className="mt-1.5"><StatusMark kind="allowed">Allowed, like all {n}</StatusMark></dd>
              </div>
              <div className="bg-sheet px-4 py-4 md:px-5">
                <dt className="text-[0.875rem] text-fg-3">With the conjunction rule, since {SPLIT.rule.since}</dt>
                <dd className="mt-1.5"><StatusMark kind="warned">Warned: L2 and L3 borderline together</StatusMark></dd>
              </div>
            </dl>
          </div>
          <figcaption className="mt-3 max-w-[60ch] text-[0.875rem] leading-snug text-fg-3">
            Each row is one layer&apos;s score for this session. Ticks are the {SPLIT.benignShells} benign sessions of the same
            build; {BENIGN_BAND.L2} of them are borderline on L2 alone and {BENIGN_BAND.L3} on L3 alone, none on both. L4
            and L5 read the same value in every session here, so they carry no signal.
            <SourceLine>
              <a className="text-link" href={RESULTS_URL} target="_blank" rel="noreferrer">results.md</a> 39.10 and 40;{" "}
              <a className="text-link" href={FINAL_RESULTS_URL} target="_blank" rel="noreferrer">final_results.md</a> 5
            </SourceLine>
          </figcaption>
        </figure>
      </div>
    </section>
  );
}

function Legend() {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-2 border-b border-line px-4 py-3 text-[0.875rem] text-fg-2 md:px-5" aria-label="Key">
      <li className="inline-flex items-center gap-2"><span aria-hidden className="h-3 w-5 bg-paper-3" />Where 95 % of benign sessions score</li>
      <li className="inline-flex items-center gap-2"><span aria-hidden className="h-3 w-5 border border-accent-text/40 bg-accent-wash" />Borderline band</li>
      <li className="inline-flex items-center gap-2"><span aria-hidden className="h-3.5 w-0.5 bg-fg" />Ceiling {SPLIT.ceiling}</li>
      <li className="inline-flex items-center gap-2"><span aria-hidden className="size-3 border border-accent-border bg-accent" />This attack</li>
    </ul>
  );
}

function Track({ L, v }: { L: "L1" | "L2" | "L3"; v: number }) {
  const c = SPLIT.carrier[L];
  return (
    <div className="relative col-span-3 h-8 md:col-span-1" aria-hidden>
      <div className="absolute inset-y-1 left-0 bg-paper-3" style={{ width: pct(c) }} />
      <div className="absolute inset-y-1 border-x border-accent-text/40 bg-accent-wash" style={{ left: pct(c), width: pct(SPLIT.ceiling - c) }} />
      <svg className="absolute inset-0 size-full" viewBox="0 0 500 32" preserveAspectRatio="none">
        {SPLIT.benign[L].map((b, j) => (
          <line key={j} x1={(b / MAX) * 500} x2={(b / MAX) * 500} y1={9} y2={23} stroke="var(--fg-3)" strokeOpacity={0.35} vectorEffect="non-scaling-stroke" />
        ))}
        <line x1={(SPLIT.ceiling / MAX) * 500} x2={(SPLIT.ceiling / MAX) * 500} y1={0} y2={32} stroke="var(--fg)" strokeWidth={2} vectorEffect="non-scaling-stroke" />
      </svg>
      {/* a full-width layer moved by translateX (composite only); its percentage is of its own width, the track's */}
      <span className="absolute inset-0 transition-transform duration-[var(--dur-panel)] ease-[var(--ease-out)]" style={{ transform: `translateX(${pct(v)})` }}>
        <span className="absolute left-0 top-1/2 size-3.5 -translate-x-1/2 -translate-y-1/2 border border-accent-border bg-accent" />
      </span>
    </div>
  );
}

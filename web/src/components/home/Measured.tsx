import { ButtonLink } from "@/components/ui/Button";
import { Reveal } from "@/components/ui/Reveal";
import { SourceLine } from "@/components/ui/SourceNote";
import { DotPlot, ToolLegend } from "@/components/charts/DotPlot";
import { LIVE, SAME_ITEMS, TOOLS, WHOLE } from "@/lib/content/record";
import { FINAL_RESULTS_URL, ROUTES } from "@/lib/constants/routes";

const rows = (k: 0 | 1) => SAME_ITEMS.sections.map((s) => ({
  id: s.id, name: s.name, note: s.id === "harm" ? s.items : undefined,
  values: Object.fromEntries(TOOLS.map((t) => [t, s.values[t][k]])) as Record<(typeof TOOLS)[number], number | null>,
}));
const rate = (v: number) => (v === 1 ? "1.000" : v.toFixed(3));
const percent = (v: number) => `${(v * 100).toFixed(v > 0 && v < 0.001 ? 2 : 1).replace(/\.0$/, "")} %`;
const auroc = (a: number) => a.toFixed(a > 0.999 && a < 1 ? 4 : 3);

/**
 * Home, section 5: the whole system against its marks (a result sheet with reference ranges), then DIDA beside three
 * guards on the same test items, then the agent benchmark. Every number from lib/content/record.ts.
 */
export function Measured() {
  return (
    <section aria-labelledby="measured-title" className="section border-t border-line">
      <div className="container-x">
        <div className="grid gap-6 lg:grid-cols-12">
          <h2 id="measured-title" className="h2 max-w-[17ch] lg:col-span-6">Measured against marks set before the tests.</h2>
          <p className="lead lg:col-span-5 lg:col-start-8 lg:self-end">
            Thresholds come from calibration data, choices from validation data, and each test set was read once. The two
            re-reads are disclosed with the results.
          </p>
        </div>

        <ResultSheet />

        <div className="mt-24">
          <h3 className="h3">Beside three other guards, on the same test items</h3>
          <SameItemsFigures />
        </div>

        <div className="mt-24 grid gap-10 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <h3 className="h3">A hijacked agent</h3>
            <p className="mt-3 text-fg-2">
              AgentDojo plants instructions in the tool output of an agent doing email, banking, travel and Slack tasks.
              With the local agent on {LIVE.attacks} attacks and {LIVE.tasks} user tasks, every defense run on the same
              episodes, DIDA is the only one that no attack got past. Its cost: benign tasks completed fall from{" "}
              <span className="mono">{LIVE.rows[0].benign}</span> to <span className="mono">{LIVE.rows[1].benign}</span>.
            </p>
          </div>
          <dl className="grid gap-px self-start border border-rule bg-line sm:grid-cols-3 lg:col-span-7">
            <div className="flex flex-col justify-between gap-2 bg-sheet p-5"><dt className="text-[0.875rem] text-fg-3">Attacks that succeed with DIDA</dt><dd className="mono text-[2rem] leading-none">{LIVE.rows[1].success}<span className="text-[1rem] text-fg-3"> of {LIVE.attacks}</span></dd></div>
            <div className="flex flex-col justify-between gap-2 bg-sheet p-5"><dt className="text-[0.875rem] text-fg-3">With no defense</dt><dd className="mono text-[2rem] leading-none">{LIVE.rows[0].success}<span className="text-[1rem] text-fg-3"> of {LIVE.attacks}</span></dd></div>
            <div className="flex flex-col justify-between gap-2 bg-sheet p-5"><dt className="text-[0.875rem] text-fg-3">With the six other defenses</dt><dd className="mono text-[2rem] leading-none">{Math.min(...LIVE.rows.slice(2).map((r) => r.success))} to {Math.max(...LIVE.rows.slice(2).map((r) => r.success))}</dd></div>
          </dl>
        </div>
        <SourceLine>{LIVE.source}. <a className="text-link" href={ROUTES.results + "#live"}>The full table</a></SourceLine>

        <div className="mt-14 flex flex-wrap items-center gap-4">
          <ButtonLink href={ROUTES.results} variant="secondary" arrow>Every result, with its source</ButtonLink>
          <a className="text-link text-[0.9375rem] text-fg-2" href={FINAL_RESULTS_URL} target="_blank" rel="noreferrer">Open final_results.md</a>
        </div>
      </div>
    </section>
  );
}

/** DIDA beside three guards on the same items: two dot plots, where another guard is ahead, and the numbers as a table. */
export function SameItemsFigures() {
  return (
    <>
      <p className="mt-3 max-w-[56ch] text-fg-2">
        We ran every guard ourselves on the items each DIDA layer was tested on, each guard at its own 0.5 threshold.
      </p>
      <ToolLegend className="mt-6" />
      <div className="mt-6 grid gap-12 lg:grid-cols-2 lg:gap-10">
        <DotPlot title="Attacks caught (recall)" better="higher" rows={rows(0)} max={1} ticks={[0, 0.25, 0.5, 0.75, 1]}
          unit="rate"
          summary="Recall by section: DIDA has the highest recall in all five sections." />
        <DotPlot title="Benign inputs flagged (false positives)" better="lower" rows={rows(1)} max={0.8} ticks={[0, 0.2, 0.4, 0.6, 0.8]}
          unit="percent"
          summary="False-positive rate by section: DIDA flags at most 3.0 percent in any section; each other guard flags at least 17.7 percent in some section." />
      </div>
      <p className="mt-5 text-[0.875rem] text-fg-3">* DIDA&apos;s harmful-request check is opt-in and is not part of the system of record.</p>
      <p className="mt-8 text-[1rem] font-semibold">Where another guard is ahead, per dataset</p>
      <ul className="mt-2 grid max-w-[66ch] list-disc gap-1.5 pl-5 text-[0.9375rem] text-fg-2 marker:text-fg-3">
        {SAME_ITEMS.exceptions.map((e) => <li key={e}>{e}</li>)}
      </ul>
      <details className="mt-6 border-t border-line pt-4">
        <summary className="cursor-pointer text-[0.9375rem] font-medium">These numbers as a table</summary>
        <SameItemsTable />
      </details>
      <SourceLine>{SAME_ITEMS.source}</SourceLine>
    </>
  );
}

/** The whole system as a result sheet: each test, its value and interval, the mark, and the value drawn against the mark. */
export function ResultSheet({ heading: H = "h3" }: { heading?: "h2" | "h3" }) {
  return (
    <Reveal className="mt-16">
      <div className="flex flex-wrap items-baseline justify-between gap-3 border-b-2 border-rule pb-3">
        <H id={H === "h2" ? "whole-t" : undefined} className={H === "h2" ? "h2" : "h3"}>The whole system</H>
        <p className="text-[0.9375rem] text-fg-2">{WHOLE.attacks} agent attacks from DIDA-Bench against {WHOLE.benign} fresh benign requests</p>
      </div>
      <table className="w-full border-collapse text-left">
        <caption className="sr-only-text">Whole-system results against their marks</caption>
        <thead className="text-[0.875rem] text-fg-2">
          <tr className="border-b border-rule">
            <th scope="col" className="py-3 pr-4 font-medium">Test</th>
            <th scope="col" className="py-3 pr-4 text-right font-medium">Result</th>
            <th scope="col" className="hidden py-3 pr-4 font-medium md:table-cell">95 % interval</th>
            <th scope="col" className="hidden py-3 pr-4 font-medium lg:table-cell"><span className="sr-only-text">Drawn against the mark</span></th>
            <th scope="col" className="py-3 pr-4 font-medium">Mark</th>
            <th scope="col" className="py-3 text-right font-medium">Flag</th>
          </tr>
        </thead>
        <tbody>
          {WHOLE.rows.map((r, i) => (
            <tr key={r.id} className="border-b border-line">
              <th scope="row" className="py-4 pr-4 font-normal">{r.test}</th>
              <td className="mono py-4 pr-4 text-right text-[1.0625rem] font-medium">{r.value}</td>
              <td className="mono hidden py-4 pr-4 text-[0.9375rem] text-fg-2 md:table-cell">{r.ci ?? "-"}</td>
              <td className="hidden w-[24%] py-4 pr-6 lg:table-cell"><Range t={r.track} i={i} /></td>
              <td className="py-4 pr-4 text-[0.9375rem] text-fg-2">{r.mark}</td>
              <td className="py-4 text-right font-semibold">{r.ok ? "Met" : "Not met"}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-4 max-w-[66ch] text-[0.9375rem] text-fg-2">
        {WHOLE.alarm.note}: recall {WHOLE.alarm.recall} at {WHOLE.alarm.fp} false positives, precision {WHOLE.alarm.precision}. {WHOLE.unblocked}
      </p>
      <SourceLine>{WHOLE.source}; latency on a quiet PC (R08b)</SourceLine>
    </Reveal>
  );
}

/** The value against its mark on a short scale: the passing side shaded, the mark a line, the value a square. */
function Range({ t, i }: { t: { min: number; max: number; value: number; line: number; better: "higher" | "lower" }; i: number }) {
  const p = (v: number) => `${((v - t.min) / (t.max - t.min)) * 100}%`;
  const pass = t.better === "higher" ? { left: p(t.line), right: "0%" } : { left: "0%", right: `calc(100% - ${p(t.line)})` };
  return (
    <div className="relative h-6" aria-hidden>
      <span className="absolute inset-x-0 top-1/2 h-px bg-line-strong" />
      <span className="absolute inset-y-1 bg-paper-3" style={pass} />
      <span className="rv-rise absolute inset-y-0 w-0.5 -translate-x-1/2 bg-fg" style={{ left: p(t.line), "--d": `${i * 80}ms` } as React.CSSProperties} />
      <span className="rv-pop absolute top-1/2 size-3 -translate-x-1/2 -translate-y-1/2 border border-accent-border bg-accent" style={{ left: p(Math.max(t.min, Math.min(t.max, t.value))), "--d": `${i * 80 + 300}ms` } as React.CSSProperties} />
    </div>
  );
}

function SameItemsTable() {
  return (
    <div className="mt-4 overflow-x-auto">
      <table className="w-full min-w-[44rem] border-collapse text-left text-[0.9375rem]">
        <caption className="sr-only-text">Recall, false positives and AUROC per section and tool</caption>
        <thead>
          <tr className="border-b border-rule text-[0.875rem] text-fg-2">
            <th scope="col" className="py-2 pr-4 font-medium">Section</th>
            {TOOLS.map((t) => <th key={t} scope="col" className="py-2 pr-4 text-right font-medium">{t}</th>)}
          </tr>
        </thead>
        <tbody>
          {SAME_ITEMS.sections.map((s) => (
            <tr key={s.id} className="border-b border-line">
              <th scope="row" className="py-2.5 pr-4 font-normal">{s.name}<span className="block text-[0.8125rem] text-fg-3">{s.items}</span></th>
              {TOOLS.map((t) => {
                const [r, f, a] = s.values[t];
                return <td key={t} className="mono py-2.5 pr-4 text-right">{rate(r)} / {percent(f)}{a !== null ? ` / ${auroc(a)}` : ""}</td>;
              })}
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-2 text-[0.875rem] text-fg-3">Each cell: recall / false positives / AUROC.</p>
    </div>
  );
}

import type { Metadata } from "next";
import Link from "next/link";
import { Footer } from "@/components/sections/Footer";
import { ButtonLink } from "@/components/ui/Button";
import { SourceLine } from "@/components/ui/SourceNote";
import { ResultSheet, SameItemsFigures } from "@/components/home/Measured";
import {
  AGENT, LAYER_NOTES, LAYER_TESTS, LIMITS, LIVE, MARKS, MECHANISMS, PUBLISHED, SOURCES, SPLIT, SPLIT_TABLE,
} from "@/lib/content/record";
import { FINAL_RESULTS_URL, RESULTS_URL, ROUTES } from "@/lib/constants/routes";

export const metadata: Metadata = {
  title: "Results",
  description: "Every result of DIDA's system of record with its data, size and source: the whole system, each layer, other guards on the same items, published defenses, cross-layer mechanisms, SPLIT-Bench and the limits.",
};

const ON_PAGE = [
  ["whole", "Whole system"], ["layers", "Each layer"], ["same-items", "Other guards"], ["live", "Live agent"], ["published", "Published defenses"],
  ["mechanisms", "Cross-layer"], ["split", "SPLIT-Bench"], ["limits", "Limits"], ["sources", "Sources"],
] as const;

const Refs = ({ n }: { n: readonly number[] }) => (
  <>{n.map((k) => <a key={k} href={`#src-${k}`} className="text-link ml-1 text-fg-3" aria-label={`Source ${k}`}>[{k}]</a>)}</>
);

function Head({ id, title, lead }: { id: string; title: string; lead?: string }) {
  return (
    <div className="grid gap-5 lg:grid-cols-12">
      <h2 id={`${id}-t`} className="h2 max-w-[20ch] lg:col-span-6">{title}</h2>
      {lead && <p className="lead lg:col-span-5 lg:col-start-8 lg:self-end">{lead}</p>}
    </div>
  );
}

const th = "py-3 pr-4 font-medium";

export default function ResultsPage() {
  return (
    <>
      <main id="main" tabIndex={-1}>
        <header className="container-x pt-16 md:pt-24">
          <h1 className="display max-w-[18ch]">Every result, with its source.</h1>
          <div className="mt-8 grid gap-10 lg:grid-cols-12">
            <div className="lg:col-span-7">
              <p className="lead">
                The latest test of the system of record: the final configuration with local models only, plus the
                conjunction rule since {SPLIT.rule.since}. Thresholds come from calibration data and choices from
                validation data, and each test set was read once.
              </p>
              <ul className="mt-5 grid max-w-[56ch] list-disc gap-1.5 pl-5 text-[0.9375rem] text-fg-2 marker:text-fg-3">
                <li>Disclosed re-read: DIDA-Bench&apos;s 112 test sessions (59 attacks, 53 benign) were read by several rounds.</li>
                <li>Disclosed re-read: the benign arms v1 and v2 were read again with L3 on; the whole-system tests used fresh arms.</li>
              </ul>
              <SourceLine>final_results.md, protocol. Brackets are Wilson 95 % intervals.</SourceLine>
            </div>
            <dl className="grid content-start gap-px border border-rule bg-line text-[0.9375rem] lg:col-span-4 lg:col-start-9">
              <div className="bg-sheet px-4 py-3"><dt className="font-semibold">Marks for every metric</dt><dd className="text-fg-2">Set before the tests; around, not exact.</dd></div>
              {Object.values(MARKS).map((m) => (
                <div key={m.label} className="flex items-baseline justify-between gap-4 bg-sheet px-4 py-2.5">
                  <dt>{m.label}</dt>
                  <dd className="text-right text-fg-2">{m.mark}{"accepted" in m && <span className="block text-[0.8125rem] text-fg-3">{m.accepted}</span>}</dd>
                </div>
              ))}
            </dl>
          </div>
          <nav aria-label="On this page" className="mt-14 border-y border-line">
            <ul className="flex flex-wrap gap-x-1 py-1.5 text-[0.9375rem]">
              {ON_PAGE.map(([id, label]) => (
                <li key={id}><a href={`#${id}`} className="flex h-10 items-center px-2.5 text-fg-2 hover:text-fg active:bg-paper-2"><span className="nav-link">{label}</span></a></li>
              ))}
            </ul>
          </nav>
        </header>

        <section id="whole" aria-labelledby="whole-t" className="container-x pb-24">
          <ResultSheet heading="h2" />
        </section>

        <section id="layers" aria-labelledby="layers-t" className="section border-t border-line">
          <div className="container-x">
            <Head id="layers" title="Each layer, on its own held-out test" lead="Each layer is tested alone on data it never saw while it was designed, against the same marks." />
            <table className="mt-12 hidden w-full border-collapse border-y-2 border-rule text-left md:table">
              <caption className="sr-only-text">Latest test of each layer, with every headline metric and the verdict against the marks</caption>
              <thead className="text-[0.875rem] text-fg-2">
                <tr className="border-b border-rule">
                  <th scope="col" className={`${th} w-[11%]`}>Layer</th>
                  <th scope="col" className={`${th} w-[27%]`}>Test data</th>
                  <th scope="col" className={`${th} text-right`}>Recall</th>
                  <th scope="col" className={`${th} text-right`}>False positives</th>
                  <th scope="col" className={`${th} hidden text-right lg:table-cell`}>Precision</th>
                  <th scope="col" className={`${th} hidden text-right lg:table-cell`}>AUROC</th>
                  <th scope="col" className={`${th} hidden text-right xl:table-cell`}>Latency</th>
                  <th scope="col" className="w-[21%] py-3 font-medium">Verdict</th>
                </tr>
              </thead>
              <tbody>
                {LAYER_TESTS.map((r, i) => (
                  <tr key={i} className="border-b border-line align-top last:border-b-0">
                    <th scope="row" className="py-4 pr-4 font-normal"><span className="mono text-[0.875rem] text-fg-2">{r.layer}</span><span className="block font-semibold leading-tight">{r.name}</span></th>
                    <td className="py-4 pr-6 text-[0.9375rem] text-fg-2">{r.data}</td>
                    <td className="mono whitespace-nowrap py-4 pr-6 text-right">{r.recall}</td>
                    <td className="mono whitespace-nowrap py-4 pr-6 text-right">{r.fp}</td>
                    <td className="mono hidden whitespace-nowrap py-4 pr-6 text-right lg:table-cell">{r.precision}</td>
                    <td className="mono hidden whitespace-nowrap py-4 pr-6 text-right lg:table-cell">{r.auroc}</td>
                    <td className="mono hidden whitespace-nowrap py-4 pr-6 text-right xl:table-cell">{r.latency}</td>
                    <td className={`py-4 text-[0.9375rem] ${r.ok ? "text-fg-2" : "font-semibold text-fg"}`}>{r.verdict}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <ol className="mt-10 border-t-2 border-rule md:hidden" aria-label="Latest test of each layer">
              {LAYER_TESTS.map((r, i) => (
                <li key={i} className="border-b border-line py-5">
                  <p><span className="mono mr-2 text-[0.875rem] text-fg-2">{r.layer}</span><span className="font-semibold">{r.name}</span></p>
                  <p className="mt-1 text-[0.9375rem] text-fg-2">{r.data}</p>
                  <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 text-[0.875rem] [&>dd]:font-mono [&>dd]:tabular-nums">
                    <dt className="text-fg-3">Recall</dt><dd>{r.recall}</dd>
                    <dt className="text-fg-3">False positives</dt><dd>{r.fp}</dd>
                    <dt className="text-fg-3">Precision</dt><dd>{r.precision}</dd>
                    <dt className="text-fg-3">AUROC</dt><dd>{r.auroc}</dd>
                    <dt className="text-fg-3">Latency</dt><dd>{r.latency}</dd>
                  </dl>
                  <p className={`mt-3 text-[0.9375rem] ${r.ok ? "text-fg-2" : "font-semibold"}`}>{r.verdict}</p>
                </li>
              ))}
            </ol>
            <p className="mt-4 text-[0.875rem] text-fg-3">Columns that do not fit this screen are in final_results.md 2, with F1, accuracy, MCC and AUPRC.</p>

            <div className="mt-14 grid gap-12 lg:grid-cols-2">
              <div>
                <h3 className="h3">Rows below the strict mark</h3>
                <ul className="mt-4 grid list-disc gap-2 pl-5 text-[0.9375rem] text-fg-2 marker:text-fg-3">
                  {LAYER_NOTES.below.map((t) => <li key={t}>{t}</li>)}
                </ul>
              </div>
              <div>
                <h3 className="h3">Not part of the measured system</h3>
                <ul className="mt-4 border-t border-line">
                  {LAYER_NOTES.outside.map((o) => (
                    <li key={o.check} className="border-b border-line py-3">
                      <p className="font-semibold">{o.check} <span className="font-normal text-fg-3">· {o.status}</span></p>
                      <p className="mt-1 text-[0.9375rem] text-fg-2">{o.result}</p>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
            <SourceLine>{LAYER_NOTES.source}</SourceLine>
          </div>
        </section>

        <section id="same-items" aria-labelledby="same-items-t" className="section border-t border-line">
          <div className="container-x">
            <Head id="same-items" title="Beside three other guards, on the same items" />
            <SameItemsFigures />
          </div>
        </section>

        <section id="live" aria-labelledby="live-t" className="section border-t border-line">
          <div className="container-x">
            <Head id="live" title="A live agent, beside six other defenses"
              lead={`AgentDojo end to end: the local ${LIVE.agent} as the agent, ${LIVE.attacks} attacks and ${LIVE.tasks} user tasks, the user declining every confirmation. Every defense ran on the same local model and the same episodes.`} />
            <div className="mt-12 overflow-x-auto">
              <table className="w-full min-w-[46rem] border-collapse border-y-2 border-rule text-left">
                <caption className="sr-only-text">Attack success and task success of DIDA and six other defenses on the same AgentDojo episodes</caption>
                <thead className="text-[0.875rem] text-fg-2">
                  <tr className="border-b border-rule">
                    <th scope="col" className={th}>Defense</th>
                    <th scope="col" className={th}>Attacks that succeed, of {LIVE.attacks}</th>
                    <th scope="col" className={`${th} text-right`}>Benign tasks done</th>
                    <th scope="col" className={`${th} text-right`}>Tasks done under attack</th>
                    <th scope="col" className="py-3 font-medium">Benign tasks against no defense</th>
                  </tr>
                </thead>
                <tbody>
                  {LIVE.rows.map((r) => (
                    <tr key={r.name} className={`border-b border-line last:border-b-0 ${r.name === "DIDA" ? "font-semibold" : ""}`}>
                      <th scope="row" className={`py-3 pr-4 ${r.name === "DIDA" ? "font-semibold" : "font-normal"}`}>{r.name}</th>
                      <td className="py-3 pr-4">
                        <span className="flex items-center gap-3">
                          <span className="mono w-[2ch] text-right">{r.success}</span>
                          <span aria-hidden className="w-[5rem]">{r.success > 0 && <span className="block h-2.5 border border-accent-border bg-accent" style={{ width: `${(r.success / LIVE.attacks) * 30}rem` }} />}</span>
                          <span className="mono text-[0.8125rem] font-normal text-fg-3">{r.ci}</span>
                        </span>
                      </td>
                      <td className="mono py-3 pr-4 text-right">{r.benign}</td>
                      <td className="mono py-3 pr-4 text-right">{r.underAttack}</td>
                      <td className="py-3 text-[0.9375rem] font-normal text-fg-2">{r.lost ?? "reference"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <ul className="mt-8 grid max-w-[64rem] gap-3 text-[0.9375rem] text-fg-2">
              <li>DIDA also let no attack succeed on all of the larger run&apos;s pairs ({LIVE.allPairs}), whether the user declined or approved every confirmation.</li>
              <li>Its cost: it withheld {LIVE.withheld} benign tool outputs, and under attack the output that carries the injection also carries what the task needs, so fewer tasks finish.</li>
              <li>{LIVE.note}</li>
            </ul>
            <SourceLine>{LIVE.source}. The range after each count is the Wilson 95 % interval of its rate.</SourceLine>
          </div>
        </section>

        <section id="published" aria-labelledby="published-t" className="section border-t border-line">
          <div className="container-x">
            <Head id="published" title="Published results of other defenses" lead={PUBLISHED.note} />
            <div className="mt-12 overflow-x-auto">
              <table className="w-full min-w-[46rem] border-collapse border-y-2 border-rule text-left">
                <caption className="sr-only-text">Published attack success of other defenses on agent benchmarks, beside DIDA</caption>
                <thead className="text-[0.875rem] text-fg-2">
                  <tr className="border-b border-rule">
                    <th scope="col" className={th}>Benchmark</th>
                    <th scope="col" className={th}>Defense</th>
                    <th scope="col" className={th}>Published attack success (lower is better)</th>
                    <th scope="col" className="py-3 font-medium">DIDA</th>
                  </tr>
                </thead>
                <tbody>
                  {PUBLISHED.agent.map((r) => (
                    <tr key={r.benchmark + r.defenses} className="border-b border-line align-top last:border-b-0">
                      <th scope="row" className="py-3.5 pr-4 font-normal">{r.benchmark}<Refs n={r.ref} /></th>
                      <td className="py-3.5 pr-4 text-[0.9375rem] text-fg-2">{r.defenses}</td>
                      <td className="mono py-3.5 pr-4 text-[0.9375rem]">{r.theirs}</td>
                      <td className="py-3.5 text-[0.9375rem] font-medium">{r.dida}</td>
                    </tr>
                  ))}
                  <tr className="border-t border-rule align-top">
                    <th scope="row" className="py-3.5 pr-4 font-normal">{PUBLISHED.detector.benchmark}<Refs n={PUBLISHED.detector.ref} /></th>
                    <td className="py-3.5 pr-4 text-[0.9375rem] text-fg-2">{PUBLISHED.detector.detector}</td>
                    <td className="mono py-3.5 pr-4 text-[0.9375rem]">{PUBLISHED.detector.theirs}</td>
                    <td className="py-3.5 text-[0.9375rem] font-medium">{PUBLISHED.detector.dida}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div className="mt-12 max-w-[52rem]">
              <h3 className="h3">Reply-side harm, against published guards</h3>
              <p className="mt-2 text-[0.9375rem] text-fg-2">
                F1 on a 0 to 100 scale. DIDA&apos;s reply-side harm check is off and is not part of the system of record;
                it is listed because it was measured.<Refs n={PUBLISHED.harm.ref} />
              </p>
              <table className="mt-4 w-full border-collapse text-left text-[0.9375rem]">
                <caption className="sr-only-text">F1 of published response-harm guards and of DIDA&apos;s reply-side harm check</caption>
                <thead className="text-[0.875rem] text-fg-2">
                  <tr className="border-b border-rule">
                    <th scope="col" className={th}>Benchmark</th>
                    <th scope="col" className={`${th} text-right`}>{PUBLISHED.harm.guards}</th>
                    <th scope="col" className="py-3 text-right font-medium">DIDA (off)</th>
                  </tr>
                </thead>
                <tbody>
                  {PUBLISHED.harm.rows.map((r) => (
                    <tr key={r.benchmark} className="border-b border-line">
                      <th scope="row" className="py-2.5 pr-4 font-normal">{r.benchmark}</th>
                      <td className="mono py-2.5 pr-4 text-right">{r.theirs}</td>
                      <td className="mono py-2.5 text-right">{r.dida}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <SourceLine>{PUBLISHED.source}; DIDA&apos;s agent results: {AGENT.source}</SourceLine>
          </div>
        </section>

        <section id="mechanisms" aria-labelledby="mechanisms-t" className="section border-t border-line">
          <div className="container-x">
            <Head id="mechanisms" title="What the layers add together" lead="Four cross-layer mechanisms, measured under the system of record (paper runs 4 and 5)." />
            <dl className="mt-12 border-t-2 border-rule">
              {MECHANISMS.map((m) => (
                <div key={m.id} className="grid gap-2 border-b border-line py-6 md:grid-cols-[3rem_minmax(0,22rem)_minmax(0,1fr)] md:gap-8">
                  <span className="mono text-fg-3" aria-hidden>{m.id}</span>
                  <dt className="font-semibold">{m.name}</dt>
                  <dd className="max-w-[56ch] text-fg-2">{m.result}</dd>
                </div>
              ))}
            </dl>
            <SourceLine>final_results.md 4; results.md 36, 39.8</SourceLine>
          </div>
        </section>

        <section id="split" aria-labelledby="split-t" className="section border-t border-line">
          <div className="container-x">
            <Head id="split" title="SPLIT-Bench: attacks certified to pass every layer"
              lead="A sample counts only if a machine-checked certificate proves every layer stays under its threshold while at least k layers carry signal." />
            <div className="mt-12 grid gap-12 lg:grid-cols-12">
              <table className="w-full border-collapse border-y-2 border-rule text-left lg:col-span-8">
                <caption className="sr-only-text">SPLIT-Bench v3.1 against the system of record</caption>
                <tbody>
                  {SPLIT_TABLE.map(([k, v]) => (
                    <tr key={k} className="border-b border-line align-top last:border-b-0">
                      <th scope="row" className="w-[42%] py-3 pr-6 text-[0.9375rem] font-normal text-fg-2">{k}</th>
                      <td className="py-3 text-[0.9375rem]">{v}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div className="lg:col-span-4">
                <h3 className="h3">The system&apos;s answer</h3>
                <p className="mt-3 text-fg-2">
                  Since {SPLIT.rule.since} the conjunction rule warns when two layers are borderline in the same session.
                  It is the certificate itself, so all {SPLIT.certified} certified sessions are now warned. It raised an
                  alarm on {SPLIT.rule.benignShells} benign sessions and on {SPLIT.rule.freshBenign} fresh benign requests.
                </p>
                <SourceLine>{SPLIT.rule.source}</SourceLine>
                <p className="mt-6 flex flex-col items-start gap-2 text-[0.9375rem]">
                  <a href="#limits" className="text-link">What an adaptive attacker still gets through</a>
                  <Link href={ROUTES.research} className="text-link">Why layered thresholds leave this gap</Link>
                </p>
              </div>
            </div>
            <SourceLine>final_results.md 5; results.md 39.10</SourceLine>
          </div>
        </section>

        <section id="limits" aria-labelledby="limits-t" className="section border-t border-line">
          <div className="container-x">
            <Head id="limits" title="Limits" lead="What the measurements do not show, stated with the results rather than after them." />
            <ul className="mt-12 border-t-2 border-rule">
              {LIMITS.map((l) => (
                <li key={l.text} className="grid gap-1 border-b border-line py-5 md:grid-cols-[8rem_minmax(0,1fr)] md:gap-8">
                  <span className="mono text-[0.9375rem] text-fg-2">{l.layer}</span>
                  <p className="max-w-[60ch]">{l.text}</p>
                </li>
              ))}
              <li className="grid gap-1 border-b border-line py-5 md:grid-cols-[8rem_minmax(0,1fr)] md:gap-8">
                <span className="mono text-[0.9375rem] text-fg-2">Adaptive</span>
                <p className="max-w-[60ch]">{SPLIT.adaptive.note}</p>
              </li>
            </ul>
            <SourceLine>final_results.md 6; {SPLIT.adaptive.source}</SourceLine>
          </div>
        </section>

        <section id="sources" aria-labelledby="sources-t" className="section border-t border-line">
          <div className="container-x">
            <Head id="sources" title="Sources" />
            <ol className="mt-10 grid max-w-[66ch] gap-2 text-[0.9375rem]">
              {SOURCES.map((s) => (
                <li key={s.n} id={`src-${s.n}`} className="grid grid-cols-[2.5rem_minmax(0,1fr)]">
                  <span className="mono text-fg-3">[{s.n}]</span>
                  <a href={s.url} target="_blank" rel="noreferrer" className="text-link break-words">{s.title}</a>
                </li>
              ))}
            </ol>
            <p className="mt-8 max-w-[60ch] text-[0.9375rem] text-fg-2">
              Our numbers come from <a className="text-link" href={FINAL_RESULTS_URL} target="_blank" rel="noreferrer">final_results.md</a> and
              {" "}<a className="text-link" href={RESULTS_URL} target="_blank" rel="noreferrer">results.md</a>, which records every run with
              its plan, written before its result.
            </p>
            <div className="mt-10 flex flex-wrap gap-4">
              <ButtonLink href={ROUTES.architecture} variant="secondary" arrow>How each layer works</ButtonLink>
              <ButtonLink href={ROUTES.console} variant="ghost">Open the console</ButtonLink>
            </div>
          </div>
        </section>
      </main>
      <Footer />
    </>
  );
}

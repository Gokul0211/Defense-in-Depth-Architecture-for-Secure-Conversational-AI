import type { Metadata } from "next";
import { Footer } from "@/components/sections/Footer";
import { ButtonLink } from "@/components/ui/Button";
import { SourceLine } from "@/components/ui/SourceNote";
import { BlindFig, CertFig, DeadZoneFig, FusionFig, RegionFig, TurnsFig } from "@/components/research/Figures";
import { CHAPTERS, CONTRIBUTIONS, KIT_ORDER, MECHANISM_ORDER, type Contribution } from "@/lib/content/contributions";
import { GITHUB_URL, RESULTS_URL, ROUTES } from "@/lib/constants/routes";

export const metadata: Metadata = {
  title: "Research",
  description: "Do layered defenses compose? What fusion cannot do against an attacker who stays under every threshold, what closing that gap costs, and each quantity measured on DIDA and on a third-party stack.",
};

const FIGURES = { blind: BlindFig, merge: FusionFig, price: RegionFig, turns: TurnsFig, dead: DeadZoneFig, certify: CertFig } as const;

const codeHref = (p: string) => (p === "results.md" ? RESULTS_URL : `${GITHUB_URL}/blob/master/${p}`);

function Item({ id }: { id: Contribution["id"] }) {
  const c = CONTRIBUTIONS[id];
  return (
    <li className="grid gap-x-8 gap-y-3 border-b border-line py-7 md:grid-cols-[3rem_minmax(0,1fr)_minmax(0,1fr)]">
      <span className="mono text-[1.125rem] text-fg-2" aria-hidden>{c.id}</span>
      <div>
        <h4 className="h3"><span className="sr-only-text">{c.id}. </span>{c.name}</h4>
        <p className="mt-2 max-w-[52ch] text-fg-2">{c.truth}</p>
      </div>
      <div>
        <p className="max-w-[52ch]">{c.result}</p>
        <a className="text-link mono mt-3 inline-block text-[0.875rem] text-fg-3" href={codeHref(c.code)} target="_blank" rel="noreferrer">
          {c.code === "results.md" ? "results.md, section 40" : c.code}
        </a>
      </div>
    </li>
  );
}

export default function ResearchPage() {
  return (
    <>
      <main id="main" tabIndex={-1}>
        <header className="container-x pb-14 pt-16 md:pt-24">
          <h1 className="display max-w-[18ch]">Do layered defenses compose?</h1>
          <p className="lead mt-6 max-w-[54ch]">
            Not by themselves, against an attacker who knows the thresholds and keeps every layer under its own. The paper
            proves what fusion cannot do and what closing that gap costs, and measures each quantity on DIDA and on a
            third-party stack.
          </p>
          <nav aria-labelledby="results-t" className="mt-12 border-t-2 border-rule pt-5">
            <h2 id="results-t" className="text-[1rem] font-semibold">Six results, in the paper&apos;s order</h2>
            <ol className="mt-2 grid gap-x-10 md:grid-cols-2">
              {CHAPTERS.map((c, i) => (
                <li key={c.id} className="border-b border-line">
                  <a href={`#${c.id}`} className="grid grid-cols-[1.75rem_minmax(0,1fr)] gap-3 py-3 text-fg-2 transition-colors duration-[var(--dur-control)] hover:text-fg">
                    <span className="mono text-fg-3">{i + 1}</span><span>{c.title}</span>
                  </a>
                </li>
              ))}
            </ol>
          </nav>
        </header>

        {CHAPTERS.map((c, i) => {
          const Figure = FIGURES[c.id];
          return (
            <section key={c.id} id={c.id} aria-labelledby={`${c.id}-t`} className="border-t border-line">
              <div className="container-x section grid gap-x-16 gap-y-10 lg:grid-cols-12">
                <div className="lg:col-span-5">
                  <p className="text-[0.9375rem] text-fg-2"><span className="mono">{i + 1}</span>&ensp;{c.label}</p>
                  <h2 id={`${c.id}-t`} className="h2 mt-2">{c.title}</h2>
                  <p className="lead mt-5">{c.body}</p>
                  <p className="mt-6 max-w-[60ch] border border-line bg-paper-2 px-4 py-3">{c.evidence}</p>
                  <SourceLine>{c.source}</SourceLine>
                </div>
                <div className="min-w-0 lg:col-span-7"><Figure /></div>
              </div>
            </section>
          );
        })}

        <section aria-labelledby="built-t" className="border-t border-line">
          <div className="container-x section">
            <h2 id="built-t" className="h2">What we built</h2>
            <p className="lead mt-5 max-w-[60ch]">Eight contributions, each with its latest measured result and where its code is.</p>
            <h3 className="mt-12 text-[1rem] font-semibold">The theory and its measurement kit</h3>
            <ol className="mt-3 border-t-2 border-rule">{KIT_ORDER.map((id) => <Item key={id} id={id} />)}</ol>
            <h3 className="mt-14 text-[1rem] font-semibold">Four cross-layer mechanisms, measured under the system of record</h3>
            <ol className="mt-3 border-t-2 border-rule">{MECHANISM_ORDER.map((id) => <Item key={id} id={id} />)}</ol>
            <SourceLine>final_results.md 4 and 5; results.md 39.10 and 40</SourceLine>
          </div>
        </section>

        <section aria-labelledby="next-t" className="border-t border-line">
          <div className="container-x section grid gap-8 lg:grid-cols-12">
            <h2 id="next-t" className="h2 max-w-[20ch] lg:col-span-6">Every number on this page, with its source.</h2>
            <div className="flex flex-wrap items-center gap-4 lg:col-span-6 lg:justify-end lg:self-end">
              <ButtonLink href={ROUTES.results} arrow>All results</ButtonLink>
              <ButtonLink href={ROUTES.console} variant="secondary">Open the console</ButtonLink>
            </div>
          </div>
        </section>
      </main>
      <Footer />
    </>
  );
}

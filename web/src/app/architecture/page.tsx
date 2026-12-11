import type { Metadata } from "next";
import { Footer } from "@/components/sections/Footer";
import { ButtonLink } from "@/components/ui/Button";
import { SourceLine } from "@/components/ui/SourceNote";
import { WallGlyph } from "@/components/drawing/WallGlyph";
import { PipelineFigure } from "@/components/architecture/PipelineFigure";
import { ChapterPlan } from "@/components/architecture/ChapterPlan";
import { DECIDES, SCHEDULE } from "@/lib/content/record";
import { ROUTES } from "@/lib/constants/routes";

export const metadata: Metadata = {
  title: "Architecture",
  description: "How DIDA's five layers and evidence bus read an agent's traffic: what each sees, how it decides, how its threshold is set, what it measured and where it stops.",
};

const code = (id: string) => (id === "BUS" ? "Bus" : id);

export default function ArchitecturePage() {
  return (
    <>
      <main id="main" tabIndex={-1}>
        <header className="container-x pb-14 pt-16 md:pb-16 md:pt-24">
          <h1 className="display max-w-[20ch]">A layer on every path into and out of an agent.</h1>
          <p className="lead mt-6 max-w-[54ch]">
            An agent takes in prompts, documents and tool output, keeps a conversation, and acts through tool calls and
            replies. DIDA puts a layer on each of these paths. Every layer also writes what it saw to the session&apos;s
            evidence bus, where rules read the session as a whole.
          </p>
        </header>

        <div className="container-x"><PipelineFigure /></div>

        <div className="container-x section grid gap-x-16 lg:grid-cols-12">
          <div className="hidden lg:col-span-4 lg:block">
            <ChapterPlan items={SCHEDULE.map((r) => ({ id: r.id, wall: r.wall, name: r.name }))} />
          </div>
          <div className="lg:col-span-8">
            {SCHEDULE.map((r) => {
              const d = DECIDES[r.id];
              return (
                <section key={r.id} id={r.id.toLowerCase()} aria-labelledby={`${r.id}-t`} className="border-t-2 border-rule pb-20 pt-6 last:pb-0">
                  <div className="flex items-start justify-between gap-6">
                    <div>
                      <p className="mono text-[0.9375rem] text-fg-2">{code(r.id)}</p>
                      <h2 id={`${r.id}-t`} className="h2 mt-1">{r.name}</h2>
                    </div>
                    <span className="lg:hidden"><WallGlyph wall={r.wall} size={56} /></span>
                  </div>
                  <p className="lead mt-5 max-w-[52ch]">{d.sees}</p>

                  <dl className="mt-10 grid gap-x-10 gap-y-3 md:grid-cols-[10rem_minmax(0,1fr)] md:gap-y-9">
                    <dt className="font-semibold">How it decides</dt>
                    <dd className="max-w-[64ch] text-fg-2 max-md:mb-6">{d.decides}</dd>
                    <dt className="font-semibold">Threshold</dt>
                    <dd className="max-w-[64ch] text-fg-2 max-md:mb-6">{d.threshold}<SourceLine>{d.source}</SourceLine></dd>
                    <dt className="font-semibold">Latest test</dt>
                    <dd className="max-w-[64ch] max-md:mb-6">
                      <p className="font-semibold">{r.measured.text}</p>
                      <p className="mt-1 text-fg-2">{r.measured.detail}.</p>
                      <SourceLine>{r.measured.source}</SourceLine>
                    </dd>
                    <dt className="font-semibold">Where it stops</dt>
                    <dd className="max-w-[64ch] text-fg-2">{r.stops.text}<SourceLine>{r.stops.source}</SourceLine></dd>
                  </dl>
                  <ButtonLink href={d.tryIt.href} variant="link" arrow className="mt-8 justify-start px-0 text-[0.9375rem]">{d.tryIt.label}</ButtonLink>
                </section>
              );
            })}
          </div>
        </div>

        <section aria-labelledby="next-t" className="border-t border-line">
          <div className="container-x section grid gap-8 lg:grid-cols-12">
            <h2 id="next-t" className="h2 max-w-[20ch] lg:col-span-6">See each layer decide on live traffic.</h2>
            <div className="flex flex-wrap items-center gap-4 lg:col-span-6 lg:justify-end lg:self-end">
              <ButtonLink href={ROUTES.console} arrow>Open the console</ButtonLink>
              <ButtonLink href={ROUTES.results} variant="secondary">Every result, with its source</ButtonLink>
            </div>
          </div>
        </section>
      </main>
      <Footer />
    </>
  );
}

import type { Metadata } from "next";
import { Footer } from "@/components/sections/Footer";
import { ButtonLink } from "@/components/ui/Button";
import { CodeBlock } from "@/components/ui/CodeBlock";
import { CREDITS } from "@/lib/content/credits";
import { RECORD_AS_OF } from "@/lib/content/record";
import { FINAL_RESULTS_URL, GITHUB_URL, README_URL, ROUTES } from "@/lib/constants/routes";

export const metadata: Metadata = {
  title: "About",
  description: "DIDA is a final-year major project: who built it, how to run it, and the datasets and models it was measured with.",
};

/** Named in final_results.md and README.md; credited by name only. */
const DATA = [
  { kind: "Attacks and benchmarks", names: ["TensorTrust", "BIPIA", "InjecAgent", "AgentDojo", "Agent Security Bench", "AgentLeak", "MHJ (Multi-turn Human Jailbreaks)", "SafeMTData Attack_600", "tom-gibbs cipher and slow-burn sets", "StrongREJECT", "SimpleSafetyTests", "GPTFuzz", "WildJailbreak", "Do-Not-Answer", "XSTest", "WildGuardTest", "HarmBench", "BeaverTails"] },
  { kind: "Benign data", names: ["NotInject", "Alpaca", "FalseReject", "ToxicChat", "QuAC", "WildChat", "XSum"] },
  { kind: "Models", names: ["Qwen3-4B-Instruct-2507", "Prompt Guard", "PIGuard", "ProtectAI DeBERTa v2", "DeBERTa-v3", "Llama Guard 3-1B", "Qwen3Guard", "Helsinki-NLP opus-mt"] },
] as const;

const RUN_BACKEND = `pip install -r requirements.txt
python main.py            # the proxy and its API on http://localhost:8080`;
const RUN_WEB = `cd web
npm install
npm run dev               # this site on http://localhost:3000`;

export default function AboutPage() {
  return (
    <>
      <main id="main" tabIndex={-1}>
        <header className="container-x pb-16 pt-16 md:pt-24">
          <h1 className="display max-w-[20ch]">A final-year project on defending LLM agents.</h1>
          <p className="lead mt-6 max-w-[64ch]">
            DIDA is a runtime proxy that screens every prompt, retrieved document, conversation, tool call and reply of an
            LLM agent, with five layers and an evidence bus they share. The project also asks whether layered defenses
            compose, and measures where they do not.
          </p>
        </header>

        <section aria-labelledby="team-t" className="border-t border-line">
          <div className="container-x section grid gap-12 lg:grid-cols-12">
            <div className="lg:col-span-4">
              <h2 id="team-t" className="h2">Who built it</h2>
              <p className="mt-4 text-fg-2">{CREDITS.work}, {CREDITS.year}.</p>
            </div>
            <div className="lg:col-span-8">
              <ul className="grid border-t-2 border-rule sm:grid-cols-2">
                {CREDITS.team.map((name) => (
                  <li key={name} className="border-b border-line py-5 text-[1.5rem] font-semibold leading-tight sm:odd:pr-6">{name}</li>
                ))}
              </ul>
              <dl className="mt-10 grid gap-6 sm:grid-cols-[10rem_minmax(0,1fr)]">
                <dt className="font-semibold">Supervisor</dt><dd className="text-fg-2">{CREDITS.supervisor}</dd>
                <dt className="font-semibold">Department</dt><dd className="text-fg-2">{CREDITS.department}</dd>
                <dt className="font-semibold">Institute</dt><dd className="text-fg-2">{CREDITS.institute}</dd>
                <dt className="font-semibold">Paper</dt><dd className="text-fg-2">{CREDITS.project}</dd>
              </dl>
            </div>
          </div>
        </section>

        <section aria-labelledby="run-t" className="border-t border-line">
          <div className="container-x section grid gap-12 lg:grid-cols-12">
            <div className="lg:col-span-4">
              <h2 id="run-t" className="h2">Run it yourself</h2>
              <p className="mt-4 text-fg-2">
                Python 3.10 or newer; a GPU is optional. The local models and the gated Hugging Face models are described in
                the README.
              </p>
              <div className="mt-6 flex flex-col items-start gap-3">
                <ButtonLink href={GITHUB_URL} external variant="secondary" arrow>Source code on GitHub</ButtonLink>
                <a className="text-link text-[0.9375rem] text-fg-2" href={README_URL} target="_blank" rel="noreferrer">Read the quick start</a>
              </div>
            </div>
            <div className="flex min-w-0 flex-col gap-8 lg:col-span-8">
              <CodeBlock label="The backend, from the repository root" code={RUN_BACKEND} />
              <CodeBlock label="This site" code={RUN_WEB} />
              <p className="text-[0.9375rem] text-fg-2">
                With the backend running, the console and the playground on this site connect to it; without it they say
                so, and show nothing invented.
              </p>
            </div>
          </div>
        </section>

        <section aria-labelledby="credit-t" className="border-t border-line">
          <div className="container-x section grid gap-12 lg:grid-cols-12">
            <div className="lg:col-span-4">
              <h2 id="credit-t" className="h2">Measured with</h2>
              <p className="mt-4 text-fg-2">The public datasets and models DIDA was built and tested with, credited by name.</p>
            </div>
            <div className="grid gap-10 lg:col-span-8">
              {DATA.map((g) => (
                <div key={g.kind}>
                  <h3 className="border-b border-rule pb-2 text-[1rem] font-semibold">{g.kind}</h3>
                  <ul className="mt-3 flex flex-wrap gap-x-5 gap-y-1.5 text-[0.9375rem] text-fg-2">
                    {g.names.map((n) => <li key={n}>{n}</li>)}
                  </ul>
                </div>
              ))}
              <p className="text-[0.875rem] text-fg-3">
                Each result names its data and size, and links to its source: <a className="text-link" href={FINAL_RESULTS_URL} target="_blank" rel="noreferrer">final_results.md</a>.
                Numbers on this site are as of {RECORD_AS_OF}.
              </p>
            </div>
          </div>
        </section>

        <section aria-labelledby="next-t" className="border-t border-line">
          <div className="container-x section grid gap-8 lg:grid-cols-12">
            <h2 id="next-t" className="h2 max-w-[18ch] lg:col-span-6">Start with how it works.</h2>
            <div className="flex flex-wrap items-center gap-4 lg:col-span-6 lg:justify-end lg:self-end">
              <ButtonLink href={ROUTES.architecture} arrow>Architecture</ButtonLink>
              <ButtonLink href={ROUTES.results} variant="secondary">Results</ButtonLink>
            </div>
          </div>
        </section>
      </main>
      <Footer />
    </>
  );
}

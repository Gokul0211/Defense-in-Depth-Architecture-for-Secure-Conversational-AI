import Link from "next/link";
import { Wordmark } from "@/components/brand/Wordmark";
import { TitleBlock } from "@/components/drawing/TitleBlock";
import { FINAL_RESULTS_URL, GITHUB_URL, RESULTS_URL, ROUTES } from "@/lib/constants/routes";

const SITE = [
  ["Home", ROUTES.home], ["Architecture", ROUTES.architecture], ["Results", ROUTES.results], ["Research", ROUTES.research],
  ["Playground", ROUTES.playground], ["Chat guide", ROUTES.chatbot], ["Console", ROUTES.console], ["About", ROUTES.about],
] as const;

export function Footer() {
  return (
    <footer className="border-t-2 border-rule">
      <div className="container-x grid gap-12 py-16 lg:grid-cols-12">
        <div className="lg:col-span-4">
          <Wordmark />
          <p className="mt-4 max-w-[38ch] text-fg-2">
            Five layers and an evidence bus between an LLM agent and the text it reads, with a measured account of what they catch and
            where each one stops.
          </p>
        </div>
        <nav aria-label="Footer" className="lg:col-span-3">
          <ul className="grid grid-cols-2 gap-x-6 gap-y-2 text-[0.9375rem]">
            {SITE.map(([label, href]) => <li key={href}><Link href={href} className="nav-link text-fg-2 hover:text-fg">{label}</Link></li>)}
          </ul>
        </nav>
        <div className="lg:col-span-5"><TitleBlock /></div>
      </div>
      <div className="container-x flex flex-wrap items-baseline justify-between gap-x-8 gap-y-2 border-t border-line py-6 text-[0.875rem] text-fg-3">
        <p>
          Every number on this site comes from{" "}
          <a className="text-link text-fg-2 hover:text-fg" href={FINAL_RESULTS_URL} target="_blank" rel="noreferrer">final_results.md</a>,{" "}
          <a className="text-link text-fg-2 hover:text-fg" href={RESULTS_URL} target="_blank" rel="noreferrer">results.md</a> or the paper, with its source beside it.
        </p>
        <a className="text-link text-fg-2 hover:text-fg" href={GITHUB_URL} target="_blank" rel="noreferrer">Source code on GitHub</a>
      </div>
    </footer>
  );
}

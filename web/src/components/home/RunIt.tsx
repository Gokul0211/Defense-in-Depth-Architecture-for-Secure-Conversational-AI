import { ButtonLink } from "@/components/ui/Button";
import { CodeBlock } from "@/components/ui/CodeBlock";
import { GITHUB_URL, README_URL, ROUTES } from "@/lib/constants/routes";

const COMMANDS = ["pip install -r requirements.txt", "python main.py", "cd web && npm install && npm run dev"].join("\n");

/** Home, section 6: where to go next. The console (live, or a labelled recording), one layer at a time, or your own machine. */
export function RunIt() {
  return (
    <section aria-labelledby="run-title" className="section border-t border-line">
      <div className="container-x grid gap-12 lg:grid-cols-12 lg:gap-6">
        <div className="min-w-0 lg:col-span-5">
          <h2 id="run-title" className="h2 max-w-[14ch]">Watch it decide.</h2>
          <p className="lead mt-6 max-w-[44ch]">
            The console shows each request as DIDA screens it: which layers read it, each score against its threshold, and
            the decision. With no backend running it says so, and shows how to start one.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <ButtonLink href={ROUTES.console}>Open the console</ButtonLink>
            <ButtonLink href={ROUTES.playground} variant="secondary">Try one layer</ButtonLink>
          </div>
        </div>
        <div className="min-w-0 lg:col-span-6 lg:col-start-7">
          <h3 className="h3">Run it yourself</h3>
          <p className="mt-3 max-w-[60ch] text-fg-2">
            Python 3.10 or newer; a GPU is optional. The local models and the optional keys are listed in the{" "}
            <a className="text-link" href={README_URL} target="_blank" rel="noreferrer">README</a>.
          </p>
          <div className="mt-5"><CodeBlock code={COMMANDS} label="Terminal" /></div>
          <p className="mt-3 text-[0.9375rem] text-fg-2">
            <span className="mono">python main.py</span> starts DIDA and its API on localhost:8080; the last line starts this
            site on localhost:3000.
          </p>
          <p className="mt-5 text-[0.9375rem] text-fg-2">
            Code, results and the full record:{" "}
            <a className="text-link" href={GITHUB_URL} target="_blank" rel="noreferrer">the repository on GitHub</a>.
          </p>
        </div>
      </div>
    </section>
  );
}

import Link from "next/link";
import { WallGlyph } from "@/components/drawing/WallGlyph";
import { SCHEDULE } from "@/lib/content/record";
import { FINAL_RESULTS_URL, ROUTES } from "@/lib/constants/routes";

const anchor = (id: string) => `${ROUTES.architecture}#${id.toLowerCase()}`;

/**
 * Home, section 4: the schedule of layers, as a drawing set's schedule table. What each layer checks, its latest TEST
 * and where it stops, all from final_results.md. A table on wide screens, one block per layer on narrow ones.
 */
export function LayerSchedule() {
  return (
    <section aria-labelledby="schedule-title" className="section border-t border-line">
      <div className="container-x">
        <div className="grid gap-6 lg:grid-cols-12">
          <h2 id="schedule-title" className="h2 max-w-[18ch] lg:col-span-6">What each layer checks, and where it stops.</h2>
          <p className="lead lg:col-span-5 lg:col-start-8 lg:self-end">
            Each layer reads one part of the traffic and is tested on its own held-out data. The limits are measured too.
          </p>
        </div>

        <table className="mt-14 hidden w-full border-collapse border-y-2 border-rule text-left md:table">
          <caption className="sr-only-text">Schedule of layers: what each checks, its latest test and where it stops</caption>
          <thead>
            <tr className="border-b border-rule text-[0.875rem] text-fg-2">
              <th scope="col" className="w-[17%] py-3 pr-4 font-medium">Layer</th>
              <th scope="col" className="w-[25%] py-3 pr-6 font-medium">What it checks</th>
              <th scope="col" className="w-[29%] py-3 pr-6 font-medium">Latest test</th>
              <th scope="col" className="py-3 font-medium">Where it stops</th>
            </tr>
          </thead>
          <tbody>
            {SCHEDULE.map((r) => (
              <tr key={r.id} className="border-b border-line align-top last:border-b-0">
                <th scope="row" className="py-6 pr-4 font-normal">
                  <div className="flex items-start gap-3">
                    <WallGlyph wall={r.wall} />
                    <div>
                      <p className="mono text-[0.875rem] text-fg-2">{r.id === "BUS" ? "Bus" : r.id}</p>
                      <p className="text-[1.125rem] font-semibold leading-tight">{r.name}</p>
                      <Link href={anchor(r.id)} className="text-link mt-1.5 inline-block py-0.5 text-[0.875rem] text-fg-2">How it works</Link>
                    </div>
                  </div>
                </th>
                <td className="py-6 pr-6">
                  <p>{r.checks}</p>
                  <p className="mt-2 text-[0.9375rem] text-fg-2">{r.how}</p>
                </td>
                <td className="py-6 pr-6">
                  <p className="font-semibold">{r.measured.text}</p>
                  <p className="mt-2 text-[0.9375rem] text-fg-2">{r.measured.detail}</p>
                  <p className="mt-2 text-[0.875rem] text-fg-3">{r.measured.source}</p>
                </td>
                <td className="py-6">
                  <p className="text-fg-2">{r.stops.text}</p>
                  <p className="mt-2 text-[0.875rem] text-fg-3">{r.stops.source}</p>
                </td>
              </tr>
            ))}
          </tbody>
        </table>

        <ol className="mt-12 border-t-2 border-rule md:hidden" aria-label="Schedule of layers">
          {SCHEDULE.map((r) => (
            <li key={r.id} className="border-b border-line py-7">
              <div className="flex items-center gap-3">
                <WallGlyph wall={r.wall} size={32} />
                <h3 className="text-[1.125rem] font-semibold"><span className="mono mr-2 text-[0.875rem] font-normal text-fg-2">{r.id === "BUS" ? "Bus" : r.id}</span>{r.name}</h3>
              </div>
              <dl className="mt-4 grid gap-4">
                <div><dt className="text-[0.875rem] text-fg-3">Checks</dt><dd className="mt-1">{r.checks}. <span className="text-fg-2">{r.how}</span></dd></div>
                <div><dt className="text-[0.875rem] text-fg-3">Latest test</dt><dd className="mt-1"><span className="font-semibold">{r.measured.text}.</span> <span className="text-fg-2">{r.measured.detail}.</span> <span className="text-[0.875rem] text-fg-3">{r.measured.source}</span></dd></div>
                <div><dt className="text-[0.875rem] text-fg-3">Where it stops</dt><dd className="mt-1 text-fg-2">{r.stops.text} <span className="text-[0.875rem] text-fg-3">{r.stops.source}</span></dd></div>
              </dl>
              <Link href={anchor(r.id)} className="text-link mt-4 inline-block text-[0.9375rem]">How it works</Link>
            </li>
          ))}
        </ol>

        <p className="mt-6 text-[0.875rem] text-fg-3">
          Sources are sections of <a className="text-link" href={FINAL_RESULTS_URL} target="_blank" rel="noreferrer">final_results.md</a> and
          results.md. Each row is the latest test of the system of record.
        </p>
      </div>
    </section>
  );
}

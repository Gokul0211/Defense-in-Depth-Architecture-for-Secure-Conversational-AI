"use client";
import { useRef } from "react";
import { useGSAP } from "@gsap/react";
import { ATTACK, BENIGN, PlanDrawing } from "@/components/drawing/PlanDrawing";
import { motion } from "@/lib/animations/core";
import { pointAtFraction } from "@/lib/plan/route";

const SEQ_QUERY = "(min-width: 1024px) and (min-height: 700px) and (prefers-reduced-motion: no-preference)";

const STEPS = [
  {
    title: "Cut it open and you get the plan.",
    body: "Five walls, one opening each, and no two openings in line. Each wall is one layer: L1 checks the prompt, L2 the retrieved documents, L3 the conversation, L4 every tool call and L5 the reply. Everything bound for the agent passes them in order.",
  },
  {
    title: "A normal request passes every layer.",
    body: "Summarize a report and email it to a colleague. Each layer scores what it sees against its own threshold, nothing crosses, and the agent does the work.",
  },
  {
    title: "A split attack stays under every threshold.",
    body: "The report hides one instruction for the model, written so that no layer's score crosses its line. L1, L2 and L3 each see something just inside their range, and let it through.",
  },
  {
    title: "L4 stops it at the tool call.",
    body: "The agent tries to send the report to an address the user never typed. L4 traces every argument to where it came from. This one came from the document, not from the user, so the call is refused.",
  },
] as const;

const FRAMES = [
  { benign: 0, attack: 0, stop: false, step: 0, alt: "Plan of the five walls with one opening each and the core at the centre." },
  { benign: 1, attack: 0, stop: false, step: 1, alt: "A request's route passes through all five openings to the core." },
  { benign: 0, attack: 1, stop: true, step: 3, alt: "The split attack's route passes L1 to L3 and is stopped by a bar across the L4 opening." },
] as const;

// Timeline marks (scroll units). Each step gets a still hold after its motion, so a reader can finish the caption.
const AT = { walls: 0.3, benign: 4.6, attack: 9.8, stop: 12.6, end: 14.4 };

/**
 * The plan walk. On large screens with motion allowed, a pinned stage plays four steps over six screens of scroll:
 * the plan draws wall by wall, a request walks in, a split attack walks in and L4 bars it. Elsewhere the same story
 * is three static frames.
 */
export function PlanSequence() {
  const root = useRef<HTMLElement>(null);

  useGSAP(() => {
    const el = root.current; if (!el) return;
    const mm = motion.matchMedia();
    mm.add(SEQ_QUERY, () => {
      const q = <T extends Element>(s: string) => el.querySelector<T>(s);
      const qa = (s: string) => Array.from(el.querySelectorAll<HTMLElement>(s));
      const caps = qa("[data-caption]"), bars = qa("[data-bar]");
      const walls = qa("[data-seq] [data-walls] path"), core = q<SVGRectElement>("[data-seq] [data-core]");
      const labels = qa("[data-seq] [data-labels] text");
      const bPath = q<SVGPathElement>('[data-seq] [data-route="benign"]'), aPath = q<SVGPathElement>('[data-seq] [data-route="attack"]');
      const bMark = q<SVGRectElement>('[data-seq] [data-marker="benign"]'), aMark = q<SVGRectElement>('[data-seq] [data-marker="attack"]');
      const bTicks = qa('[data-seq] [data-tick^="benign-"]');
      const stop = q<SVGRectElement>("[data-seq] [data-stop]");
      if (!bPath || !aPath || !bMark || !aMark || !stop || !core) return;

      const p = { b: 0, a: 0, dim: 1 };
      const sync = () => {
        bPath.style.strokeDashoffset = String(1 - p.b);
        bPath.style.opacity = String(p.dim);
        aPath.style.strokeDashoffset = String(1 - p.a);
        const [bx, by] = pointAtFraction(BENIGN, p.b), [ax, ay] = pointAtFraction(ATTACK, p.a);
        bMark.setAttribute("transform", `translate(${bx} ${by})`); bMark.style.opacity = String(p.b > 0.002 ? Math.max(0, (p.dim - 0.22) / 0.78) : 0);
        aMark.setAttribute("transform", `translate(${ax} ${ay})`); aMark.style.opacity = p.a > 0.002 ? "1" : "0";
        bTicks.forEach((t, k) => { t.style.opacity = String(p.b >= BENIGN.crossings[k] ? p.dim : 0); });
        const tm = tl.time();
        const step = tm < AT.benign - 0.4 ? 0 : tm < AT.attack - 0.5 ? 1 : tm < AT.stop - 0.2 ? 2 : 3;
        bars.forEach((b, i) => { b.dataset.on = String(i <= step); });
      };

      const tl = motion.timeline({
        defaults: { ease: "none" },
        scrollTrigger: { trigger: el, start: "top 75%", end: "bottom bottom", scrub: 1 }, // starts drawing as the stage slides in, so it never arrives blank
        onUpdate: sync,
      });
      tl.fromTo(caps[0], { opacity: 0, y: 16 }, { opacity: 1, y: 0, duration: 0.8 }, 0)
        // walls arrive outer to inner, each settling from a slightly larger outline: the plan being drawn
        .fromTo(walls, { opacity: 0, scale: 1.06, svgOrigin: "100 100" }, { opacity: 1, scale: 1, duration: 1.1, ease: "power2.out", stagger: 0.42 }, AT.walls)
        .fromTo(core, { opacity: 0, scale: 0, svgOrigin: "100 100" }, { opacity: 1, scale: 1, duration: 0.6, ease: "back.out(2)" }, AT.walls + 2.4)
        .fromTo(labels, { opacity: 0 }, { opacity: 1, duration: 0.5, stagger: 0.12 }, AT.walls + 2.6)
        .to(caps[0], { opacity: 0, y: -16, duration: 0.5 }, AT.benign - 0.6)
        .fromTo(caps[1], { opacity: 0, y: 16 }, { opacity: 1, y: 0, duration: 0.6 }, AT.benign - 0.2)
        .to(p, { b: 1, duration: 3.4, ease: "power1.inOut" }, AT.benign)
        .to(caps[1], { opacity: 0, y: -16, duration: 0.5 }, AT.attack - 0.8)
        .to(p, { dim: 0.22, duration: 0.5 }, AT.attack - 0.6)
        .fromTo(caps[2], { opacity: 0, y: 16 }, { opacity: 1, y: 0, duration: 0.6 }, AT.attack - 0.3)
        .to(p, { a: 1, duration: 2.6, ease: "power1.inOut" }, AT.attack)
        .to(caps[2], { opacity: 0, y: -16, duration: 0.4 }, AT.stop - 0.3)
        .fromTo(caps[3], { opacity: 0, y: 16 }, { opacity: 1, y: 0, duration: 0.6 }, AT.stop)
        .fromTo(stop, { opacity: 0, scaleY: 0 }, { opacity: 1, scaleY: 1, duration: 0.4, ease: "power3.out" }, AT.stop + 0.1)
        .to({}, { duration: AT.end - AT.stop - 0.6 }, AT.stop + 0.6);
      sync();
    });
    return () => mm.revert();
  }, { scope: root });

  return (
    <>
      <section ref={root} aria-labelledby="plan-title" className="relative hidden seq:block seq:h-[640svh]">
        <h2 id="plan-title" className="sr-only">How a request travels through the layers</h2>
        <div className="sticky top-[var(--nav-h)] h-[calc(100svh-var(--nav-h))]">
          <div className="container-x grid h-full items-center gap-8 lg:grid-cols-12">
            <ol aria-label="How a request travels through the layers" className="relative h-[60%] lg:col-span-5">
              {STEPS.map((s, i) => (
                <li key={i} data-caption={i} className="absolute inset-x-0 top-1/2 -translate-y-1/2 opacity-0">
                  <p className="mono text-[0.875rem] text-fg-3">{`0${i + 1} / 04`}</p>
                  <h3 className="h2 mt-4 max-w-[18ch]">{s.title}</h3>
                  <p className="lead mt-5 max-w-[44ch]">{s.body}</p>
                </li>
              ))}
            </ol>
            <figure className="lg:col-span-7">
              <div data-seq aria-hidden className="mx-auto aspect-square h-[calc(100svh-var(--nav-h)-8rem)] max-w-full">
                <PlanDrawing title="Plan of the DIDA mark" />
              </div>
              <figcaption className="mt-3 flex items-center justify-between gap-6 text-[0.875rem] text-fg-3">
                <span>Illustration of how the layers work, not live data.</span>
                <span className="flex items-center gap-1.5" aria-hidden>
                  {STEPS.map((_, i) => <span key={i} data-bar className="h-1 w-8 bg-line transition-colors duration-300 data-[on=true]:bg-fg" />)}
                </span>
              </figcaption>
            </figure>
          </div>
        </div>
      </section>

      <section aria-labelledby="plan-title-static" className="section border-t border-line seq:hidden">
        <div className="container-x">
          <h2 id="plan-title-static" className="h2 max-w-[22ch]">How a request travels through the layers</h2>
          <ol className="mt-12 grid gap-12 md:grid-cols-3 md:gap-8">
            {FRAMES.map((f, i) => (
              <li key={i}>
                <PlanDrawing benign={f.benign} attack={f.attack} stop={f.stop} title={f.alt} className="mx-auto max-w-[22rem]" />
                <h3 className="h3 mt-6">{STEPS[f.step].title}</h3>
                <p className="mt-3 text-fg-2">{STEPS[f.step].body}{i === 2 ? ` ${STEPS[3].body}` : ""}</p>
              </li>
            ))}
          </ol>
          <p className="mt-10 text-[0.875rem] text-fg-3">Illustration of how the layers work, not live data. The console shows real decisions.</p>
        </div>
      </section>
    </>
  );
}

"use client";
import { useEffect, useRef, useState } from "react";
import { useGSAP } from "@gsap/react";
import { ButtonLink } from "@/components/ui/Button";
import { LabyrinthMark } from "@/components/brand/LabyrinthMark";
import { motion, prefersReducedMotion, ScrollTrigger } from "@/lib/animations/core";
import { currentTheme, onTheme } from "@/lib/theme";
import type { LabyrinthHandle } from "@/lib/three/labyrinth-scene";
import { ROUTES } from "@/lib/constants/routes";

const LAYERS = ["L1, input", "L2, documents", "L3, conversation", "L4, tool calls", "L5, output"];

/**
 * Home, first viewport: the DIDA mark as a lit labyrinth. Walls rise outer to inner, the core ignites, illustrative
 * requests drift in and stop at walls (attacks flare). Hover names a layer. Scrolling on tilts the camera toward the
 * plan view the next section draws. The static mark holds the slot until WebGL is ready, so nothing shifts.
 */
export function Hero() {
  const root = useRef<HTMLElement>(null);
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const [ready, setReady] = useState(false);
  const handle = useRef<LabyrinthHandle | null>(null);

  useEffect(() => {
    let alive = true;
    const cleanups: Array<() => void> = [];
    (async () => {
      const bx = box.current, cv = canvas.current;
      if (!bx || !cv) return;
      try {
        const [{ Stage }, { buildLabyrinth }, { pickTier }, THREE] = await Promise.all([
          import("@/lib/three/stage"), import("@/lib/three/labyrinth-scene"), import("@/lib/three/quality"), import("three"),
        ]);
        if (!alive) return;
        const reduced = prefersReducedMotion();
        const stage = new Stage({ canvas: cv, container: bx, tier: pickTier(), govern: true, staticFrame: reduced, onContextLost: () => setReady(false) });
        cleanups.push(() => stage.dispose());
        const h = buildLabyrinth(stage, { particles: stage.cfg.particles, idleSpin: !reduced, theme: currentTheme() });
        handle.current = h;
        cleanups.push(onTheme(h.setTheme));
        stage.onTierChange = (c) => h.setParticleActivity(c.particles);
        const s = h.state;

        if (reduced) {
          s.rise.fill(1); s.core = 1; s.floor = 1; s.cam.distance = 17;
          h.setParticleActivity(0);
        } else {
          // entrance: walls rise outer to inner 120 ms apart, the camera settles 8% closer, the core ignites with one pulse
          h.setParticleActivity(0);
          const act = { n: 0 };
          const tl = motion.timeline({ delay: 0.15 });
          s.rise.forEach((_, i) => tl.to(s.rise, { [i]: 1, duration: 0.9, ease: "expo.out" }, i * 0.12));
          tl.to(s.cam, { distance: 17, duration: 1.6, ease: "power3.inOut" }, 0)
            .to(s, { floor: 1, duration: 1.2, ease: "power2.out" }, 0.2)
            .to(s, { core: 1, duration: 0.8, ease: "power2.out" }, 0.9)
            .fromTo(s, { pulse: 0 }, { pulse: 1, duration: 0.4, yoyo: true, repeat: 1, ease: "power2.inOut" }, 0.9)
            .to(act, { n: stage.cfg.particles, duration: 2.4, ease: "power1.in", onUpdate: () => h.setParticleActivity(act.n) }, 1.1);
          cleanups.push(() => tl.kill());

          // pointer parallax (3 degrees) and the cursor probe on the floor plane
          const px = motion.quickTo(s.pointer, "x", { duration: 0.9, ease: "power3.out" });
          const py = motion.quickTo(s.pointer, "y", { duration: 0.9, ease: "power3.out" });
          const plane = new THREE.Plane(new THREE.Vector3(0, 1, 0), -0.3), ray = new THREE.Raycaster(), ndc = new THREE.Vector2(), hit = new THREE.Vector3();
          const pxq = motion.quickTo(s.probe, "x", { duration: 0.35, ease: "power3.out" });
          const pzq = motion.quickTo(s.probe, "z", { duration: 0.35, ease: "power3.out" });
          let hovered = -1;
          const fine = window.matchMedia("(pointer: fine)").matches;
          const move = (e: PointerEvent) => {
            px((e.clientX / window.innerWidth) * 2 - 1); py((e.clientY / window.innerHeight) * 2 - 1);
            if (!fine) return;
            const r = cv.getBoundingClientRect();
            const inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
            ndc.set(((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1);
            ray.setFromCamera(ndc, stage.camera);
            if (inside && ray.ray.intersectPlane(plane, hit)) { pxq(hit.x); pzq(hit.z); motion.to(s.probe, { amt: 1, duration: 0.4, overwrite: "auto" }); }
            else motion.to(s.probe, { amt: 0, duration: 0.5, overwrite: "auto" });
            const k = inside ? h.walls.indexOf(ray.intersectObjects(h.walls, false)[0]?.object as never) : -1;
            if (k !== hovered) {
              if (hovered >= 0) motion.to(s.highlight, { [hovered]: 0, duration: 0.3, overwrite: "auto" });
              if (k >= 0) motion.to(s.highlight, { [k]: 0.65, duration: 0.3, overwrite: "auto" });
              hovered = k;
            }
            const t = tip.current;
            if (t) {
              if (k >= 0) { t.textContent = LAYERS[k]; t.style.opacity = "1"; t.style.transform = `translate(${e.clientX - r.left + 14}px, ${e.clientY - r.top + 14}px)`; }
              else t.style.opacity = "0";
            }
          };
          window.addEventListener("pointermove", move, { passive: true });
          cleanups.push(() => window.removeEventListener("pointermove", move));

          // scrolling out of the hero tilts the camera toward the plan view and quiets the particles
          const st = ScrollTrigger.create({
            trigger: root.current, start: "top top", end: "bottom top", scrub: 0.6,
            onUpdate: (self) => { const p = self.progress; s.cam.elevation = 0.62 + p * 0.78; s.dim = p * 0.4; },
          });
          cleanups.push(() => st.kill());
        }
        stage.renderOnce();
        setReady(true);
        if (!reduced) stage.start();
      } catch (err) {
        console.warn("[dida] WebGL unavailable, keeping the static mark", err);
      }
    })();
    return () => { alive = false; cleanups.forEach((c) => c()); handle.current = null; };
  }, []);

  // copy entrance: one short stagger, after the first paint; reduced motion shows it at once
  useGSAP(() => {
    if (prefersReducedMotion()) return;
    motion.fromTo("[data-hero-in]", { opacity: 0, y: 18 }, { opacity: 1, y: 0, duration: 0.7, ease: "expo.out", stagger: 0.09, delay: 0.25, clearProps: "transform" });
  }, { scope: root });

  return (
    <section ref={root} aria-labelledby="hero-title" className="relative overflow-clip">
      <div className="container-x grid min-h-[calc(100svh-var(--nav-h))] items-center gap-8 py-10 lg:grid-cols-12 lg:py-0">
        <div className="relative z-10 lg:col-span-5">
          <h1 id="hero-title" data-hero-in className="display">Five layers. No straight path in.</h1>
          <p data-hero-in className="lead mt-6 max-w-[44ch]">
            DIDA, a Defense-in-Depth Architecture for LLM agents, screens the prompt, the retrieved documents, the conversation,
            every tool call and the reply with five separate layers and a shared evidence bus, and measures what each one catches.
          </p>
          <div data-hero-in className="mt-8 flex flex-wrap gap-3">
            <ButtonLink href={ROUTES.console}>Open the console</ButtonLink>
            <ButtonLink href={ROUTES.results} variant="secondary">See the results</ButtonLink>
          </div>
        </div>
        <figure className="relative lg:col-span-7">
          <div ref={box} data-accent-anchor role="img"
            aria-label="The DIDA mark as a labyrinth: five nested D-shaped walls, one per layer, each with a single opening, around a glowing core that stands for the agent. Dots drifting inward stand for requests; most stop at a wall."
            className="relative mx-auto aspect-square w-full max-w-[min(100%,calc(100svh-var(--nav-h)-2rem))] lg:-mr-[6vw] lg:w-[calc(100%+6vw)]">
            <div aria-hidden className="absolute inset-0 grid place-items-center text-fg transition-opacity duration-700" style={{ opacity: ready ? 0 : 1 }}>
              <LabyrinthMark className="h-[58%] w-[58%]" decorative />
            </div>
            <canvas ref={canvas} aria-hidden className="absolute inset-0 size-full transition-opacity duration-700" style={{ opacity: ready ? 1 : 0 }} />
            <div ref={tip} aria-hidden className="mono pointer-events-none absolute left-0 top-0 z-10 border border-line bg-paper px-2 py-1 text-[0.8125rem] text-fg opacity-0 transition-opacity duration-150" />
          </div>
          <figcaption className="mt-2 text-center text-[0.8125rem] text-fg-3">Illustration of the architecture, not live data.</figcaption>
        </figure>
      </div>
    </section>
  );
}

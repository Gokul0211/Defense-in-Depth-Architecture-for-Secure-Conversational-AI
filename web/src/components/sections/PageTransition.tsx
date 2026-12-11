"use client";
import { useEffect, useRef } from "react";
import { usePathname, useRouter } from "next/navigation";
import { Instrument_Serif } from "next/font/google";
import { motion, prefersReducedMotion } from "@/lib/animations/core";

const serif = Instrument_Serif({ subsets: ["latin"], weight: "400", display: "swap" });
const TEXT = "Defense-in-Depth Architecture";
// One switch lasts about 1.8 s: cover 0.35, type 0.65 with vines growing alongside, a short hold, reveal 0.45.
const TYPE_MS = 22;
const GROW_S = 0.8;
const BLOOM_S = 0.35;

/** Deterministic PRNG: every switch grows the same garden. */
function rng(seed: number) {
  return () => { seed |= 0; seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
}

// A vine in em units, relative to its letter's box. Vines root on the letter's top or bottom edge and grow away from
// the words, so the garden frames the line instead of covering it.
interface Vine { pts: [number, number][]; leaves: { i: number; side: 1 | -1; s: number }[]; rose: number; curl: boolean; start: number }

function growVines(letter: number, r: () => number): Vine[] {
  const out: Vine[] = [];
  const n = r() < 0.3 ? 0 : r() < 0.75 ? 1 : 2;
  for (let v = 0; v < n; v++) {
    const up = r() < 0.5;
    let x = r() * 0.5, y = up ? 0.12 : 0.92;
    let a = (up ? -Math.PI / 2 : Math.PI / 2) + (r() - 0.5) * 1.9;
    const bend = (r() - 0.5) * 0.45, steps = 8 + Math.floor(r() * 9), len = 0.05 + r() * 0.025;
    const pts: [number, number][] = [[x, y]];
    for (let i = 0; i < steps; i++) {
      a += bend + Math.sin(i * 0.7 + v) * 0.16;
      x += Math.cos(a) * len; y += Math.sin(a) * len;
      y = up ? Math.min(0.12, Math.max(-0.75, y)) : Math.max(0.92, Math.min(1.75, y)); // never back into the letters
      pts.push([x, y]);
    }
    const leaves = pts.map((_, i) => i).filter((i) => i > 1 && i % 2 === 0).map((i) => ({ i, side: (i % 4 ? 1 : -1) as 1 | -1, s: 0.1 + r() * 0.07 }));
    out.push({ pts, leaves, rose: r() < 0.55 ? 0.1 + r() * 0.1 : 0, curl: r() < 0.4, start: (letter * TYPE_MS) / 1000 + 0.05 + v * 0.12 });
  }
  return out;
}

const easeOut = (t: number) => 1 - Math.pow(1 - Math.min(1, Math.max(0, t)), 3);
const easeBack = (t: number) => { t = Math.min(1, Math.max(0, t)); const c = 1.6; return 1 + (c + 1) * Math.pow(t - 1, 3) + c * Math.pow(t - 1, 2); };
const TOTAL = (TEXT.length * TYPE_MS) / 1000 + 0.17 + GROW_S + BLOOM_S;

/**
 * Page switches: a signal curtain rises, the full form of DIDA types itself while vines, leaves and roses grow from
 * the letters, and the curtain lifts on the new page, which loads underneath meanwhile. Internal links only; new tabs,
 * modified clicks, hash links and the back button navigate as usual. Click or Escape skips. Off under reduced motion.
 * Original drawing code; the idea comes from Type Garden by Akshat Agarwal.
 */
export function PageTransition() {
  const router = useRouter();
  const pathname = usePathname();
  const root = useRef<HTMLDivElement>(null);
  const line = useRef<HTMLParagraphElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const arrived = useRef<(() => void) | null>(null);
  const busy = useRef(false);

  useEffect(() => { arrived.current?.(); }, [pathname]);

  useEffect(() => {
    const el = root.current, ln = line.current, cv = canvas.current;
    if (!el || !ln || !cv) return;
    const ctx = cv.getContext("2d");
    if (!ctx) return;
    const spans = Array.from(ln.querySelectorAll<HTMLSpanElement>("[data-ch]"));
    const vines = spans.map((s, i) => (s.textContent === " " ? [] : growVines(i, rng(i * 7919 + 17))));
    const css = getComputedStyle(document.documentElement);
    const INK = css.getPropertyValue("--on-accent").trim() || "black";
    const BLOOM = css.getPropertyValue("--bloom").trim() || "white";
    const SWIRL = css.getPropertyValue("--accent").trim() || "red";

    const leaf = (x: number, y: number, ang: number, s: number) => {
      ctx.save(); ctx.translate(x, y); ctx.rotate(ang); ctx.scale(s, s);
      ctx.beginPath(); ctx.moveTo(0, 0); ctx.quadraticCurveTo(0.5, -0.42, 1, 0); ctx.quadraticCurveTo(0.5, 0.42, 0, 0);
      ctx.fillStyle = INK; ctx.fill(); ctx.restore();
    };
    const rose = (x: number, y: number, r: number, k: number) => {
      if (k <= 0) return;
      const R = r * k;
      ctx.save(); ctx.translate(x, y);
      ctx.fillStyle = BLOOM; ctx.beginPath();
      for (let i = 0; i < 9; i++) { const a = (i / 9) * Math.PI * 2; ctx.moveTo(Math.cos(a) * R * 0.62 + R * 0.38, Math.sin(a) * R * 0.62); ctx.arc(Math.cos(a) * R * 0.62, Math.sin(a) * R * 0.62, R * 0.38, 0, Math.PI * 2); }
      ctx.arc(0, 0, R * 0.7, 0, Math.PI * 2); ctx.fill();
      ctx.strokeStyle = SWIRL; ctx.lineWidth = Math.max(0.8, R * 0.07); ctx.lineCap = "round";
      ctx.beginPath();
      for (let a = 0; a < Math.PI * 4 * k; a += 0.2) { const rr = R * 0.06 * a; ctx.lineTo(Math.cos(a) * rr, Math.sin(a) * rr); }
      ctx.stroke();
      ctx.beginPath(); ctx.arc(0, R * 0.15, R * 0.62, 0.35, 1.5 * k + 0.35); ctx.stroke();
      ctx.restore();
    };
    const draw = (time: number) => {
      const b = el.getBoundingClientRect();
      ctx.clearRect(0, 0, b.width, b.height);
      spans.forEach((s, i) => {
        const typed = time >= (i * TYPE_MS) / 1000;
        s.style.opacity = typed ? "1" : "0";
        if (!typed) return;
        const r = s.getBoundingClientRect(), em = r.height;
        const P = ([x, y]: [number, number]): [number, number] => [r.left - b.left + x * em, r.top - b.top + y * em];
        for (const v of vines[i]) {
          const g = easeOut((time - v.start) / GROW_S);
          if (g <= 0) continue;
          const upto = g * (v.pts.length - 1), whole = Math.floor(upto);
          ctx.strokeStyle = INK; ctx.lineWidth = Math.max(1, em * 0.013); ctx.lineCap = "round"; ctx.lineJoin = "round";
          ctx.beginPath();
          v.pts.slice(0, whole + 1).forEach((p, j) => { const [x, y] = P(p); if (j) ctx.lineTo(x, y); else ctx.moveTo(x, y); });
          let tip = P(v.pts[whole]);
          if (whole < v.pts.length - 1) {
            const [ax, ay] = P(v.pts[whole]), [cx, cy] = P(v.pts[whole + 1]), f = upto - whole;
            tip = [ax + (cx - ax) * f, ay + (cy - ay) * f];
            ctx.lineTo(...tip);
          }
          ctx.stroke();
          for (const l of v.leaves) {
            if (upto < l.i) continue;
            const [x, y] = P(v.pts[l.i]), [px, py] = P(v.pts[l.i - 1]);
            leaf(x, y, Math.atan2(y - py, x - px) + l.side * 0.9, l.s * em * easeBack((upto - l.i) / 3));
          }
          const done = (time - v.start - GROW_S * 0.8) / BLOOM_S;
          if (v.curl && done > 0) {
            const [x, y] = tip, n = Math.min(1, done);
            ctx.beginPath();
            for (let a = 0; a < Math.PI * 3 * n; a += 0.25) { const rr = em * 0.045 * (1 - a / (Math.PI * 3.2)); ctx.lineTo(x + Math.cos(a) * rr - em * 0.045, y + Math.sin(a) * rr); }
            ctx.stroke();
          }
          if (v.rose) rose(tip[0], tip[1], v.rose * em, easeBack(done));
        }
      });
    };

    let raf = 0, skip = () => {};
    const play = (href: string) => {
      busy.current = true;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      cv.width = el.clientWidth * dpr; cv.height = el.clientHeight * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      el.style.visibility = "visible";
      draw(-1);
      let routeReady = false, gardenDone = false, left = false;
      const reveal = () => {
        if (left || !routeReady || !gardenDone) return;
        left = true;
        motion.to(el, { clipPath: "inset(0% 0% 100% 0%)", duration: 0.45, ease: "power3.inOut", onComplete: () => {
          el.style.visibility = "hidden"; motion.set(el, { clipPath: "inset(100% 0% 0% 0%)" }); busy.current = false;
        } });
      };
      arrived.current = () => { arrived.current = null; routeReady = true; reveal(); };
      const safety = window.setTimeout(() => arrived.current?.(), 5000); // a slow page still gets its curtain lifted
      skip = () => { cancelAnimationFrame(raf); draw(TOTAL); gardenDone = true; reveal(); };
      motion.fromTo(el, { clipPath: "inset(100% 0% 0% 0%)" }, { clipPath: "inset(0% 0% 0% 0%)", duration: 0.35, ease: "power3.inOut", onComplete: () => {
        router.push(href);
        const t0 = performance.now();
        const frame = (now: number) => {
          const t = (now - t0) / 1000;
          draw(t);
          if (t < TOTAL + 0.15) raf = requestAnimationFrame(frame); else { gardenDone = true; window.clearTimeout(safety); reveal(); }
        };
        raf = requestAnimationFrame(frame);
      } });
    };

    const onClick = (e: MouseEvent) => {
      if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || busy.current || prefersReducedMotion()) return;
      const a = (e.target as Element | null)?.closest?.("a[href]") as HTMLAnchorElement | null;
      if (!a || (a.target && a.target !== "_self") || a.hasAttribute("download")) return;
      const url = new URL(a.href, location.href);
      if (url.origin !== location.origin || url.pathname === location.pathname) return; // other sites and same-page anchors as usual
      e.preventDefault();
      play(url.pathname + url.search + url.hash);
    };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape" && busy.current) skip(); };
    const onSkip = () => { if (busy.current) skip(); };
    document.addEventListener("click", onClick, true);
    window.addEventListener("keydown", onKey);
    el.addEventListener("click", onSkip);
    return () => { document.removeEventListener("click", onClick, true); window.removeEventListener("keydown", onKey); el.removeEventListener("click", onSkip); cancelAnimationFrame(raf); };
  }, [router]);

  return (
    <div ref={root} aria-hidden className="fixed inset-0 grid place-items-center bg-accent px-6 text-on-accent"
      style={{ zIndex: "var(--z-toast)", visibility: "hidden", clipPath: "inset(100% 0% 0% 0%)" }}>
      <p ref={line} className={`${serif.className} relative text-center text-[clamp(2.75rem,7vw,7.5rem)] leading-[1.6] md:leading-[1.1]`}>
        {Array.from(TEXT).map((c, i) => <span key={i} data-ch>{c}</span>)}
      </p>
      <canvas ref={canvas} className="pointer-events-none absolute inset-0 size-full" />
      <p className="absolute bottom-4 right-6 text-[0.75rem]">After Type Garden by Akshat Agarwal. Click or press Escape to skip.</p>
    </div>
  );
}

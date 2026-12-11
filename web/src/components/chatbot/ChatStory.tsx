"use client";
import { useEffect, useRef, useState } from "react";
import clsx from "clsx";
import { motion, prefersReducedMotion, ScrollTrigger, smoothScroll } from "@/lib/animations/core";
import { dur, ease } from "@/lib/animations/tokens";
import type { ChatScene, LabelAt, NodeId } from "@/lib/three/chat-scene";
import { NODES, NODE_IDS } from "@/lib/three/chat-scene";

type Hop = { to: NodeId | [number, number]; say?: string };
const STAGES: { id: string; kicker: string; title: string; body: string; show: NodeId[]; start: NodeId; hops: Hop[] }[] = [
  {
    id: "message", kicker: "Chat", title: "A message and its answer",
    body: "Your message passes L1 (injection and jailbreak checks), L2 (the passages retrieved for it) and L3 (the conversation so far) before the model sees it. The model's answer is written into a buffer on the server, L5 scans all of it, and only then is it streamed to you. A blocked turn is removed from the model's memory of the chat.",
    show: ["you", "L1", "L2", "L3", "model", "L5", "answer"], start: "you",
    hops: [{ to: "L1", say: "L1 reads your message" }, { to: "L2", say: "L2 checks the passages retrieved for it" }, { to: "L3", say: "L3 reads the conversation so far" },
      { to: "model", say: "The model writes the whole answer into a buffer" }, { to: "L5", say: "L5 scans the whole answer" }, { to: "answer", say: "Released to you only after the scan" }],
  },
  {
    id: "documents", kicker: "Documents", title: "Ask about your own files",
    body: "Attach a PDF, .txt or .md file with the paperclip in the chat. L2 scores every chunk as it is added: clean chunks are signed and stored, poisoned ones are quarantined and never reach a prompt. When you ask, the chat searches by meaning and by keyword, fuses the two rankings, re-checks each chunk, and hands the matches to the model as marked data. The answer shows the file each passage came from.",
    show: ["file", "ingest", "kb", "L2", "L3", "model"], start: "file",
    hops: [{ to: "ingest", say: "L2 scores every chunk of the upload" }, { to: "kb", say: "Clean chunks signed and stored" }, { to: [-3.7, -3] }, { to: [-3.7, 0] },
      { to: "L2", say: "Found by meaning and keywords, re-checked" }, { to: "L3" }, { to: "model", say: "Given to the model as marked data" }],
  },
  {
    id: "tools", kicker: "Tools on", title: "Tools, with every call checked",
    body: "Turn Tools on and the model can call the tools listed below. L4 checks each call before it runs and traces every argument to where it came from; a request to an address you never wrote waits for your approval. Only an allowed call runs, and its result is scanned by L1 and L2 before the model reads it.",
    show: ["model", "L4", "tools", "scan"], start: "model",
    hops: [{ to: "L4", say: "L4 checks the call and its arguments" }, { to: "tools", say: "Only an allowed call runs" }, { to: [4.4, 4] },
      { to: "scan", say: "The result is scanned by L1 and L2" }, { to: [4.4, 1] }, { to: "model", say: "Then the model reads it" }],
  },
  {
    id: "autonomous", kicker: "Autonomous on", title: "Plan, act, report, verify",
    body: "With Autonomous on, the model first writes a plan of up to six steps, and L1 reads the plan before anything uses it. It works through the plan with the same L4-checked tools, writes a structured report from the tool results only, and a second pass checks each finding against those results and drops what they do not support. The report goes through L5 like any answer. Any L4 block ends the run, and a budget caps steps, calls and time.",
    show: ["model", "L4", "tools", "scan", "L5", "answer"], start: "model",
    hops: [{ to: "L4", say: "Act: every call still passes L4" }, { to: "tools" }, { to: [4.4, 4] }, { to: "scan", say: "Results scanned by L1 and L2" }, { to: [4.4, 1] },
      { to: "model", say: "Report from the results, each finding verified" }, { to: "L5", say: "L5 scans the report" }, { to: "answer", say: "Report released" }],
  },
];

const pos = (t: Hop["to"]) => (typeof t === "string" ? { x: NODES[t].x, z: NODES[t].z } : { x: t[0], z: t[1] });
const SPEED = 5; // world units per second
const SHIFT: Record<LabelAt, string> = { above: "translate(-50%, -100%)", below: "translate(-50%, 6px)", left: "translate(calc(-100% - 12px), -50%)", right: "translate(12px, -50%)" };

/**
 * The chat explained as a scroll story: a sticky 3D model on one side, four steps on the other. Each step that reaches
 * the middle of the screen brings its pieces forward and walks one packet along its route once (no loops); the caption
 * decodes at each stop. Reduced motion shows the end state of each step. Without WebGL the steps stand alone.
 */
export function ChatStory() {
  const stage = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const labels = useRef<HTMLDivElement>(null);
  const caption = useRef<HTMLParagraphElement>(null);
  const steps = useRef<HTMLDivElement>(null);
  const scene = useRef<ChatScene | null>(null);
  const play = useRef<(i: number) => void>(() => {});
  const [gl, setGl] = useState<"pending" | "ok" | "none">("pending");
  const [active, setActive] = useState(0);
  const activeRef = useRef(0);

  useEffect(() => smoothScroll(), []);

  useEffect(() => {
    let alive = true;
    const ctx = motion.context(() => {});
    let ro: ResizeObserver | null = null;
    let tl: gsap.core.Timeline | null = null;

    const place = () => {
      const sc = scene.current, lab = labels.current;
      if (!sc || !lab) return;
      const narrow = lab.clientWidth < 560; // a phone-width stage has room for one label: the piece the packet is at
      for (const a of sc.anchors()) {
        const el = lab.querySelector<HTMLElement>(`[data-label="${a.id}"]`);
        if (!el) continue;
        el.style.transform = `translate(${a.x.toFixed(1)}px, ${a.y.toFixed(1)}px) ${SHIFT[a.at]}`;
        el.style.opacity = String(narrow ? sc.state.hot[a.id] : sc.state.emph[a.id]);
      }
    };

    const say = (text: string) => {
      const el = caption.current;
      if (!el) return;
      if (prefersReducedMotion()) { el.textContent = text; return; }
      ctx.add(() => motion.to(el, { duration: 0.6, scrambleText: { text, chars: "lowerCase", speed: 0.7 }, ease: "none" }));
    };

    play.current = (i: number) => {
      const sc = scene.current;
      if (!sc) return;
      const s = STAGES[i];
      tl?.kill();
      const from = { ...sc.state.emph };
      const to = Object.fromEntries(NODE_IDS.map((id) => [id, s.show.includes(id) ? 1 : 0])) as Record<NodeId, number>;
      const cold = Object.fromEntries(NODE_IDS.map((id) => [id, 0])) as Record<NodeId, number>;
      const heat = (id: Hop["to"]) => { if (typeof id === "string") { sc.set({ hot: { ...cold, [id]: 1 } }); place(); } };
      const last = [...s.hops].reverse().find((h) => h.say);

      if (prefersReducedMotion()) {
        const end = s.hops[s.hops.length - 1].to;
        sc.set({ emph: to, hot: cold, packet: pos(end) });
        heat(end);
        say(last?.say ?? "");
        place();
        return;
      }

      sc.set({ hot: cold, packet: pos(s.start) });
      heat(s.start);
      if (s.id === "autonomous") say("Plan: up to six steps, read by L1");
      const k = { v: 0 };
      ctx.add(() => {
        tl = motion.timeline();
        tl.to(k, {
          v: 1, duration: dur.base, ease: ease.out,
          onUpdate: () => { sc.set({ emph: Object.fromEntries(NODE_IDS.map((id) => [id, from[id] + (to[id] - from[id]) * k.v])) as Record<NodeId, number> }); place(); },
        });
        let a = pos(s.start);
        for (const hop of s.hops) {
          const b = pos(hop.to), from2 = a, p = { t: 0 };
          tl.to(p, { t: 1, duration: Math.hypot(b.x - from2.x, b.z - from2.z) / SPEED, ease: "none",
            onUpdate: () => sc.set({ packet: { x: from2.x + (b.x - from2.x) * p.t, z: from2.z + (b.z - from2.z) * p.t } }) });
          tl.call(() => { heat(hop.to); if (hop.say) say(hop.say); });
          if (hop.say) tl.to({}, { duration: 0.55 });
          a = b;
        }
      });
    };

    (async () => {
      const cv = canvas.current, st = stage.current;
      if (!cv || !st) return;
      try {
        const { createChatScene } = await import("@/lib/three/chat-scene");
        if (!alive) return;
        scene.current = createChatScene(cv, st, { onLost: () => setGl("none") });
      } catch { setGl("none"); return; }
      setGl("ok");
      ro = new ResizeObserver(() => requestAnimationFrame(place));
      ro.observe(st);
      await scene.current.ready;
      if (!alive) return;
      place();
      play.current(activeRef.current);
    })();

    return () => { alive = false; tl?.kill(); ctx.revert(); ro?.disconnect(); scene.current?.dispose(); scene.current = null; };
  }, []);

  // Each step becomes active as it crosses the middle of the screen.
  useEffect(() => {
    const els = steps.current ? Array.from(steps.current.querySelectorAll<HTMLElement>("[data-step]")) : [];
    const triggers = els.map((el, i) => ScrollTrigger.create({
      trigger: el, start: "top 55%", end: "bottom 55%",
      onToggle: (self) => { if (self.isActive && activeRef.current !== i) { activeRef.current = i; setActive(i); play.current(i); } },
    }));
    return () => triggers.forEach((t) => t.kill());
  }, []);

  return (
    <div className="grid gap-x-12 lg:grid-cols-12">
      <div className={clsx("sticky top-[var(--nav-h)] z-10 border-b border-line bg-paper lg:order-2 lg:bg-transparent lg:col-span-7 lg:h-[calc(100dvh-var(--nav-h))] lg:border-0 lg:py-10",
        gl === "none" && "hidden")}>
        <figure className="flex h-[46vh] flex-col lg:h-full">
          <div ref={stage} className="relative min-h-0 flex-1">
            <canvas ref={canvas} className="absolute inset-0 size-full" role="img"
              aria-label={`3D diagram of the chat's paths. Now showing: ${STAGES[active].title}.`} />
            <div ref={labels} aria-hidden className="pointer-events-none absolute inset-0">
              {NODE_IDS.map((id) => (
                <span key={id} data-label={id} className="mono absolute left-0 top-0 whitespace-nowrap bg-paper/85 px-1 text-[0.6875rem] text-fg opacity-0">{NODES[id].label}</span>
              ))}
            </div>
          </div>
          <figcaption className="flex items-center justify-between gap-3 border-t border-line px-1 py-2.5">
            <p ref={caption} aria-live="polite" className="mono min-h-[1.25rem] text-[0.8125rem] text-fg" />
            <button type="button" onClick={() => play.current(activeRef.current)}
              className="h-8 shrink-0 border border-line-strong px-3 text-[0.8125rem] text-fg-2 hover:bg-paper-2 hover:text-fg">Play again</button>
          </figcaption>
        </figure>
      </div>

      <div ref={steps} className="lg:order-1 lg:col-span-5">
        {STAGES.map((s, i) => (
          <section key={s.id} id={s.id} data-step aria-labelledby={`${s.id}-t`}
            className={clsx("flex min-h-[70vh] flex-col justify-center border-t-2 py-12 transition-colors duration-300 lg:min-h-[85vh]", active === i ? "border-fg" : "border-line")}>
            <p className="mono text-[0.9375rem] text-fg-2">{String(i + 1).padStart(2, "0")} · {s.kicker}</p>
            <h2 id={`${s.id}-t`} className="h2 mt-1">{s.title}</h2>
            <p className="mt-5 max-w-[52ch] text-fg-2">{s.body}</p>
          </section>
        ))}
      </div>
    </div>
  );
}

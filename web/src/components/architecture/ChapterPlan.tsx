"use client";
import { useEffect, useState } from "react";
import clsx from "clsx";
import { WALL_PATHS } from "@/components/brand/LabyrinthMark";
import type { WallId } from "@/lib/content/record";

const tint = { transition: "stroke var(--dur-panel) var(--ease-out), fill var(--dur-panel) var(--ease-out), opacity var(--dur-panel) var(--ease-out)" };

/**
 * The key plan beside the chapters (1024 px and up): the wall of the chapter being read turns to ink, and the list
 * under it is the page's table of contents. The chapter in the reading band near the top third of the screen counts.
 */
export function ChapterPlan({ items }: { items: { id: WallId; wall: number | null; name: string }[] }) {
  const [active, setActive] = useState<WallId>(items[0].id);
  useEffect(() => {
    const io = new IntersectionObserver((entries) => {
      for (const e of entries) if (e.isIntersecting) setActive(e.target.id.toUpperCase() as WallId);
    }, { rootMargin: "-35% 0px -60% 0px" });
    for (const i of items) { const el = document.getElementById(i.id.toLowerCase()); if (el) io.observe(el); }
    return () => io.disconnect();
  }, [items]);
  const wall = items.find((i) => i.id === active)?.wall ?? null;

  return (
    <nav aria-label="Chapters" className="sticky top-[calc(var(--nav-h)+2.5rem)]">
      <svg viewBox="-6 -6 212 212" aria-hidden className="w-full max-w-[17rem] overflow-visible">
        <g fill="none" strokeLinejoin="miter" strokeLinecap="butt">
          {WALL_PATHS.map((w, i) => (
            <path key={i} d={w.d} pathLength={100} strokeDasharray={w.dash} strokeDashoffset={w.off} strokeWidth={i === wall ? 12 : 9}
              style={{ ...tint, stroke: i === wall ? "var(--fg)" : "var(--line)" }} />
          ))}
        </g>
        <rect x={76} y={76} width={48} height={48} fill="none" stroke="var(--fg)" strokeWidth={4} strokeDasharray="8 6"
          style={{ ...tint, opacity: active === "BUS" ? 1 : 0 }} />
        <rect x={93} y={93} width={14} height={14} fill="var(--accent)" stroke="var(--fg)" strokeWidth={1.5} />
      </svg>
      <ol className="mt-8 border-t-2 border-rule">
        {items.map((i) => (
          <li key={i.id}>
            <a href={`#${i.id.toLowerCase()}`} aria-current={active === i.id ? "location" : undefined}
              className={clsx("flex h-11 items-center gap-3 border-b border-line text-[0.9375rem] hover:text-fg active:bg-paper-2",
                active === i.id ? "font-semibold text-fg" : "text-fg-2")}>
              <span className="mono w-9 text-[0.8125rem] font-normal text-fg-3">{i.id === "BUS" ? "Bus" : i.id}</span>{i.name}
            </a>
          </li>
        ))}
      </ol>
    </nav>
  );
}

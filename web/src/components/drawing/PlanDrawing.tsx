import clsx from "clsx";
import { WALL_PATHS } from "@/components/brand/LabyrinthMark";
import { buildRoute, openingRect, pointAtFraction, tickAt } from "@/lib/plan/route";

export const BENIGN = buildRoute();
export const ATTACK = buildRoute(3);
export const STOP_WALL = 3; // L4
const STOP = openingRect(STOP_WALL);
/** Layer labels sit in each opening's corridor on the side the routes never use, so no label covers a path. */
const LABELS: [number, number][] = [[77, 8], [170, 117], [64, 156], [60, 102], [123.2, 93.8]];

/**
 * The plan of the mark drawn in its own technique: walls as poché strokes, the painted core, and the two routes.
 * Static props set the drawn state (reduced motion, mobile frames); the scroll sequence animates the same elements
 * through their data attributes. All geometry comes from lib/plan/route.ts.
 */
export function PlanDrawing({ benign = 0, attack = 0, stop = false, labels = true, className, title }: {
  benign?: number; attack?: number; stop?: boolean; labels?: boolean; className?: string; title: string;
}) {
  const bm = pointAtFraction(BENIGN, benign), am = pointAtFraction(ATTACK, attack);
  return (
    <svg viewBox="0 0 200 200" role="img" aria-label={title} className={clsx("block h-auto w-full overflow-visible", className)}>
      <g data-walls fill="none" stroke="var(--plan-wall)" strokeWidth={9} strokeLinejoin="miter" strokeLinecap="butt">
        {WALL_PATHS.map((w, i) => <path key={i} d={w.d} pathLength={100} strokeDasharray={w.dash} strokeDashoffset={w.off} />)}
      </g>
      <rect data-core x={94} y={94} width={12} height={12} fill="var(--accent)" stroke="var(--fg)" strokeWidth={0.8} />

      {labels && (
        <g data-labels className="mono" fontSize={6.4} fill="var(--fg-2)" textAnchor="middle" dominantBaseline="central">
          {LABELS.map(([x, y], k) => <text key={k} x={x} y={y}>{`L${k + 1}`}</text>)}
        </g>
      )}

      <path data-route="benign" d={BENIGN.d} fill="none" stroke="var(--fg)" strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round"
        pathLength={1} strokeDasharray="1" strokeDashoffset={1 - benign} />
      {[0, 1, 2, 3, 4].map((k) => { const [a, b] = tickAt(k); return (
        <line key={k} data-tick={`benign-${k}`} x1={a[0]} y1={a[1]} x2={b[0]} y2={b[1]} stroke="var(--fg)" strokeWidth={1.4}
          opacity={benign >= BENIGN.crossings[k] ? 1 : 0} />
      ); })}
      <rect data-marker="benign" x={-3} y={-3} width={6} height={6} fill="var(--fg)" transform={`translate(${bm[0]} ${bm[1]})`} opacity={benign > 0 ? 1 : 0} />

      <path data-route="attack" d={ATTACK.d} fill="none" stroke="var(--accent)" strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round"
        pathLength={1} strokeDasharray="1" strokeDashoffset={1 - attack} />
      <rect data-marker="attack" x={-3.2} y={-3.2} width={6.4} height={6.4} fill="var(--accent)" stroke="var(--fg)" strokeWidth={0.8}
        transform={`translate(${am[0]} ${am[1]})`} opacity={attack > 0 ? 1 : 0} />
      <rect data-stop x={STOP.x} y={STOP.y} width={STOP.w} height={STOP.h} fill="var(--accent)" stroke="var(--fg)" strokeWidth={1}
        style={{ transformBox: "fill-box", transformOrigin: "center" }} opacity={stop ? 1 : 0} />
    </svg>
  );
}

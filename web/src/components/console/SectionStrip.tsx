import { WALLS, NAME } from "@/lib/console/model";

/**
 * The request in section: five walls left to right, one opening each, none in line (the Home plan, cut open). Walls
 * that read this request are solid, the others ghosted; a warning wall is hatched; the wall that blocked is orange
 * poche with a stop bar, and the path ends there. The path draws in when the selection changes (keyed by the caller).
 */
const X = [70, 154, 238, 322, 406];
const OPEN = [28, 64, 34, 58, 40];
const WW = 10, GAP = 18, TOP = 10, BOT = 86, BUS = 112, END = 446;

export function SectionStrip({ read, acting, verdict }: { read: Set<string>; acting: string; verdict: "allowed" | "warned" | "blocked" }) {
  const stopAt = verdict === "blocked" ? WALLS.indexOf(acting as (typeof WALLS)[number]) : -1;
  const busStop = verdict === "blocked" && acting === "TIB";
  // the route: horizontal through each opening, vertical between walls
  const pts: [number, number][] = [[8, OPEN[0]]];
  for (let k = 0; k < 5; k++) {
    if (k === stopAt) { pts.push([X[k] - WW / 2 - 9, OPEN[k]]); break; }
    const next = k < 4 ? (X[k] + X[k + 1]) / 2 : busStop ? END - 22 : END;
    pts.push([next, OPEN[k]]);
    if (k < 4) pts.push([next, OPEN[k + 1]]);
  }
  const d = pts.map(([x, y], i) => `${i ? "L" : "M"}${x} ${y}`).join(" ");
  const last = pts[pts.length - 1];
  const reached = stopAt < 0 && !busStop;

  return (
    <svg viewBox="0 0 480 120" className="h-auto w-full" role="img"
      aria-label={reached ? "The request passed every wall and reached the agent." : busStop ? "The request passed the layers and was stopped by the evidence bus." : `The request was stopped at ${acting}.`}>
      <defs>
        <pattern id="ss-hatch" width="4" height="4" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
          <rect width="4" height="4" fill="var(--sheet)" /><line x1="0" y1="0" x2="0" y2="4" stroke="var(--fg)" strokeWidth="1.4" />
        </pattern>
      </defs>
      {/* evidence bus: the line every layer reports to */}
      <line x1={34} x2={END} y1={BUS} y2={BUS} stroke={busStop ? "var(--accent)" : "var(--line-strong)"} strokeWidth={busStop ? 3 : 1} strokeDasharray={busStop ? undefined : "4 3"} />
      <text x={8} y={BUS + 3.5} fontSize="10" fill={busStop ? "var(--fg)" : "var(--fg-3)"} className="mono">TIB</text>
      {WALLS.map((w, k) => {
        const on = read.has(w);
        const act = k === stopAt;
        const warn = verdict === "warned" && w === acting;
        const x = X[k] - WW / 2;
        const fill = act ? "var(--accent)" : warn ? "url(#ss-hatch)" : on ? "var(--fg)" : "none";
        const stroke = on || act ? "var(--fg)" : "var(--line-strong)";
        const dash = on || act ? undefined : "3 3";
        return (
          <g key={w}>
            {/* a blocked wall has its opening closed */}
            {act ? <rect x={x} y={TOP} width={WW} height={BOT - TOP} fill={fill} stroke={stroke} /> : (
              <>
                <rect x={x} y={TOP} width={WW} height={OPEN[k] - GAP / 2 - TOP} fill={fill} stroke={stroke} strokeDasharray={dash} />
                <rect x={x} y={OPEN[k] + GAP / 2} width={WW} height={BOT - OPEN[k] - GAP / 2} fill={fill} stroke={stroke} strokeDasharray={dash} />
              </>
            )}
            <text x={X[k]} y={BOT + 15} textAnchor="middle" fontSize="11" fill={on || act ? "var(--fg)" : "var(--fg-3)"} className="mono">{w}</text>
            <title>{`${w} ${NAME[w]}${on ? "" : ": did not read this request"}`}</title>
          </g>
        );
      })}
      {/* the agent, reached only when nothing stopped the request */}
      <rect x={END + 4} y={OPEN[4] - 9} width={18} height={18} fill={reached ? "var(--fg)" : "none"} stroke="var(--fg)" strokeDasharray={reached ? undefined : "3 3"} />
      <path d={d} pathLength={1} fill="none" stroke="var(--fg)" strokeWidth={2.5} strokeLinejoin="round" className="ss-draw" />
      {!reached && <line x1={last[0] + 3} x2={last[0] + 3} y1={last[1] - 10} y2={last[1] + 10} stroke="var(--fg)" strokeWidth={3} className="ss-stop" />}
    </svg>
  );
}

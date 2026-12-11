import { WALL_PATHS } from "@/components/brand/LabyrinthMark";

/** A key plan of the mark with one wall drawn in ink (the layer a row is about); `null` marks the evidence bus. */
export function WallGlyph({ wall, size = 36 }: { wall: number | null; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 200 200" aria-hidden className="shrink-0">
      <g fill="none" strokeWidth={wall === null ? 9 : 12} strokeLinejoin="miter" strokeLinecap="butt">
        {WALL_PATHS.map((w, i) => (
          <path key={i} d={w.d} pathLength={100} strokeDasharray={w.dash} strokeDashoffset={w.off}
            stroke={i === wall ? "var(--fg)" : "var(--line)"} />
        ))}
      </g>
      {wall === null
        ? <rect x={78} y={78} width={44} height={44} fill="none" stroke="var(--fg)" strokeWidth={8} strokeDasharray="10 8" />
        : null}
      <rect x={91} y={91} width={18} height={18} fill="var(--accent)" stroke="var(--fg)" strokeWidth={3} />
    </svg>
  );
}

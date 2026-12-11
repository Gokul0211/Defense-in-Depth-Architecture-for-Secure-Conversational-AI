import clsx from "clsx";

/** Severity as a word plus a fill level in one square glyph; colour is never the only carrier. */
const LEVEL: Record<string, number> = { CLEAN: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const label = (s: string) => s.charAt(0) + s.slice(1).toLowerCase();

export function SeverityGlyph({ level, blocked }: { level: number; blocked?: boolean }) {
  // 0 empty, 1 quarter, 2 half, 3 three quarters, 4 full; full and blocked are painted orange
  const h = [0, 3, 6, 9, 12][Math.max(0, Math.min(4, level))];
  const hot = blocked || level >= 4;
  return (
    <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden className="shrink-0">
      <rect x="0.5" y="0.5" width="11" height="11" fill="none" stroke="currentColor" />
      {h > 0 && <rect x="0.5" y={12 - h + 0.5} width="11" height={h - 1} fill={hot ? "var(--accent)" : "currentColor"} stroke={hot ? "var(--fg)" : "none"} />}
    </svg>
  );
}

export function SeverityTag({ severity, blocked, className }: { severity: string; blocked?: boolean; className?: string }) {
  const lv = LEVEL[severity] ?? 0;
  return (
    <span className={clsx("inline-flex h-6 items-center gap-1.5 text-[0.875rem] text-fg", lv >= 3 && "font-semibold", lv === 0 && "text-fg-3", className)}>
      <SeverityGlyph level={lv} blocked={blocked} />
      {label(severity)}
    </span>
  );
}

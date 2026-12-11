import clsx from "clsx";

export type Verdict = "allowed" | "warned" | "blocked";
const WORD: Record<Verdict, string> = { allowed: "Allowed", warned: "Warned", blocked: "Blocked" };

/** A decision is a glyph plus its word, never colour alone: open circle, half-filled circle, orange square. */
export function StatusGlyph({ kind, size = 12 }: { kind: Verdict; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 12 12" aria-hidden className="shrink-0">
      {kind === "blocked" ? (
        <rect x="0.5" y="0.5" width="11" height="11" fill="var(--accent)" stroke="var(--fg)" />
      ) : (
        <>
          <circle cx="6" cy="6" r="5.25" fill="none" stroke="currentColor" strokeWidth="1.2" />
          {kind === "warned" && <path d="M6 0.75 A5.25 5.25 0 0 0 6 11.25 Z" fill="currentColor" />}
        </>
      )}
    </svg>
  );
}

export function StatusMark({ kind, className, children }: { kind: Verdict; className?: string; children?: React.ReactNode }) {
  return (
    <span className={clsx("inline-flex items-center gap-2 text-fg", kind === "blocked" && "font-semibold", className)}>
      <StatusGlyph kind={kind} />
      {children ?? WORD[kind]}
    </span>
  );
}

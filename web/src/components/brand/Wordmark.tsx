import { LabyrinthMark } from "./LabyrinthMark";

export function Wordmark({ className = "" }: { className?: string }) {
  return (
    <span className={`inline-flex items-center gap-2.5 text-fg ${className}`}>
      <LabyrinthMark className="size-7" decorative />
      <span className="text-[1.0625rem] font-bold tracking-[0.02em]" style={{ fontVariationSettings: '"wdth" 125' }}>DIDA</span>
    </span>
  );
}

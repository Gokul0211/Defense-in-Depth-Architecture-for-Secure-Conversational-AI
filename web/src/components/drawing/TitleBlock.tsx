import clsx from "clsx";
import { CREDITS } from "@/lib/content/credits";

/** The drawing sheet's title block. It carries the real credits (from the paper's author block), nothing invented. */
export function TitleBlock({ className, compact }: { className?: string; compact?: boolean }) {
  const rows: [string, string][] = [
    ["Project", CREDITS.project],
    ["Work", `${CREDITS.work}, ${CREDITS.year}`],
    ["Team", CREDITS.team.join(", ")],
    ["Supervisor", CREDITS.supervisor],
    ...(compact ? [] : ([["Department", `${CREDITS.department}, ${CREDITS.institute}`]] as [string, string][])),
  ];
  return (
    <dl className={clsx("grid grid-cols-[6.5rem_minmax(0,1fr)] border border-rule bg-paper text-[0.9375rem] leading-snug", className)}>
      {rows.map(([k, v], i) => (
        <div key={k} className={clsx("contents", i > 0 && "[&>*]:border-t [&>*]:border-line-strong")}>
          <dt className="border-r border-line-strong px-3 py-2 text-[0.75rem] font-medium uppercase tracking-[0.06em] text-fg-3">{k}</dt>
          <dd className="px-3 py-2 text-fg">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

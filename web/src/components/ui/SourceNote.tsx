import { Info } from "@phosphor-icons/react/dist/ssr";
import { RESULTS_URL } from "@/lib/constants/routes";

/** Marker after a number: hover or focus shows where it came from, and the link opens the source file. */
export function SourceNote({ source, href = RESULTS_URL }: { source: string; href?: string }) {
  return (
    <a href={href} target="_blank" rel="noreferrer" aria-label={`Source: ${source}`}
       className="group relative ml-1 inline-flex size-5 items-center justify-center align-super text-fg-3 hover:text-fg">
      <Info size={14} aria-hidden />
      <span role="tooltip" className="pointer-events-none absolute bottom-full left-1/2 z-20 mb-1.5 w-max max-w-64 -translate-x-1/2 border border-rule bg-sheet px-2 py-1 text-[0.8125rem] font-normal leading-snug text-fg opacity-0 transition-opacity duration-[var(--dur-control)] group-hover:opacity-100 group-focus-visible:opacity-100">
        {source}
      </span>
    </a>
  );
}

/** Visible source line under a figure or a number: the projector cannot hover. */
export function SourceLine({ children }: { children: React.ReactNode }) {
  return <p className="mt-2 text-[0.875rem] leading-snug text-fg-3">Source: {children}</p>;
}

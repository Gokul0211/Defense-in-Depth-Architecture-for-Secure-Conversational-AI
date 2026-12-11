"use client";
import { useRef } from "react";
import { useRevealOnce } from "@/hooks/useRevealOnce";

/** A block whose rv-* descendants play their entrance once, the first time it scrolls into view. */
export function Reveal({ className, children }: { className?: string; children: React.ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useRevealOnce(ref);
  return <div ref={ref} data-reveal="wait" className={className}>{children}</div>;
}

"use client";
import { useEffect, useRef, useState } from "react";
import { prefersReducedMotion } from "@/lib/animations/core";

/** How many of `target`'s characters to show. The answer has already been scanned and received in full; this only paces
 *  how it appears (about 40 frames whatever its length), and follows `target` while it is still growing. */
export function revealCount(shown: number, length: number): number {
  const step = Math.max(4, Math.ceil(length / 40));
  return Math.min(length, shown + step);
}

export function useReveal(target: string, enabled: boolean): string {
  const [n, setN] = useState(enabled ? 0 : target.length);
  const at = useRef(n);
  useEffect(() => {
    if (!enabled || prefersReducedMotion()) { at.current = target.length; setN(target.length); return; }
    let raf = 0;
    const tick = () => {
      if (at.current < target.length) {
        at.current = revealCount(at.current, target.length);
        setN(at.current);
      }
      if (at.current < target.length) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, enabled]);
  if (!enabled) return target;
  let end = Math.min(n, target.length);
  const c = target.charCodeAt(end - 1);
  if (end > 0 && end < target.length && c >= 0xd800 && c <= 0xdbff) end += 1;   // never cut an emoji in half
  return target.slice(0, end);
}

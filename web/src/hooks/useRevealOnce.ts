"use client";
import { useLayoutEffect, type RefObject } from "react";

/**
 * Plays an element's entrance once, the first time it is in view. The element renders data-reveal="wait", which hides
 * its rv-* parts only while a script runs (html[data-js]) and gives up after 4 s (globals.css). On mount this hook plays
 * it at once if it is on screen, or arms it ("armed", no time limit) until it scrolls into view.
 */
export function useRevealOnce(ref: RefObject<Element | null>) {
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    if (r.top < window.innerHeight && r.bottom > 0) { el.setAttribute("data-reveal", "in"); return; }
    el.setAttribute("data-reveal", "armed");
    const io = new IntersectionObserver(([e]) => {
      if (!e.isIntersecting) return;
      el.setAttribute("data-reveal", "in");
      io.disconnect();
    }, { rootMargin: "0px 0px -12% 0px" });
    io.observe(el);
    return () => io.disconnect();
  }, [ref]);
}

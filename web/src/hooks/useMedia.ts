"use client";
import { useSyncExternalStore } from "react";

/** A media query's live value. The server snapshot defaults to true so the wide layout never flashes the narrow one. */
export function useMedia(query: string, serverValue = true) {
  return useSyncExternalStore(
    (cb) => { const m = window.matchMedia(query); m.addEventListener("change", cb); return () => m.removeEventListener("change", cb); },
    () => window.matchMedia(query).matches,
    () => serverValue,
  );
}

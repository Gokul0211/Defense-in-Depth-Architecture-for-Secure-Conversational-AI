"use client";
/** Site theme: data-theme on <html>, set before first paint by the script in app/layout.tsx. Dark is the default. */
export type Theme = "dark" | "light";
export const THEME_KEY = "dida-theme";

export const currentTheme = (): Theme =>
  typeof document !== "undefined" && document.documentElement.dataset.theme === "light" ? "light" : "dark";

export function setTheme(t: Theme) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem(THEME_KEY, t); } catch { /* private mode: the choice lasts this page */ }
}

/** Calls back on every theme change (including the console forcing light). Returns an unsubscribe. */
export function onTheme(cb: (t: Theme) => void) {
  const mo = new MutationObserver(() => cb(currentTheme()));
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  return () => mo.disconnect();
}

/** Colours the WebGL scenes read (they cannot read CSS variables). Mirrors styles/tokens.css. */
export const SCENE_COLORS = {
  dark: { bg: "#0b0b0c", fg: "#efebe3", lo: "#000000", hi: "#b9b5ad", edge: "#f4f0e8", edgeMix: 0.55, dot: "#efebe3", line: "#efebe3" },
  light: { bg: "#f6f6f3", fg: "#141414", lo: "#c9c6be", hi: "#ffffff", edge: "#141414", edgeMix: 0, dot: "#1f1e1c", line: "#141414" },
} as const;

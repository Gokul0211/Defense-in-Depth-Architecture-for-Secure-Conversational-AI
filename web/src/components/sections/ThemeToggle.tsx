"use client";
import { useEffect, useState } from "react";
import { Moon, Sun } from "@phosphor-icons/react";
import { currentTheme, onTheme, setTheme, type Theme } from "@/lib/theme";

/** One button that flips dark and light. The label names the theme it switches to. */
export function ThemeToggle({ className }: { className?: string }) {
  const [t, setT] = useState<Theme | null>(null); // null until mounted: the server cannot know the saved theme
  useEffect(() => { setT(currentTheme()); return onTheme(setT); }, []);
  const next = t === "light" ? "dark" : "light";
  return (
    <button type="button" onClick={() => setTheme(next)} aria-label={`Switch to ${next} theme`} title={`Switch to ${next} theme`}
      className={`grid size-10 place-items-center text-fg-2 transition-colors duration-[var(--dur-control)] hover:text-fg ${className ?? ""}`}>
      {t === "light" ? <Moon size={20} aria-hidden /> : <Sun size={20} aria-hidden />}
    </button>
  );
}

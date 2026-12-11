"use client";
import { useEffect } from "react";
import dynamic from "next/dynamic";
import { usePathname } from "next/navigation";
import { setTheme, THEME_KEY } from "@/lib/theme";
import { Nav } from "./Nav";

const BackgroundField = dynamic(() => import("@/components/three/BackgroundField"), { ssr: false });

/** Site navigation and the contour field everywhere except the console, which has its own top bar and stays light. */
export function Chrome() {
  const pathname = usePathname();
  const tool = pathname.startsWith("/console") || pathname.startsWith("/dev/");
  useEffect(() => {
    const d = document.documentElement;
    if (tool) { d.dataset.theme = "light"; return; } // not saved: the visitor's choice returns when they leave the console
    let saved: string | null = null;
    try { saved = localStorage.getItem(THEME_KEY); } catch { /* private mode */ }
    if (d.dataset.theme !== (saved === "light" ? "light" : "dark")) setTheme(saved === "light" ? "light" : "dark");
  }, [tool]);
  if (tool) return null;
  return <><BackgroundField /><Nav /></>;
}

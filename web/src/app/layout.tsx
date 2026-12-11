import type { Metadata, Viewport } from "next";
import { Mona_Sans, Atkinson_Hyperlegible_Mono } from "next/font/google";
import { Chrome } from "@/components/sections/Chrome";
import { PageTransition } from "@/components/sections/PageTransition";
import "@/styles/globals.css";

const sans = Mona_Sans({ subsets: ["latin"], axes: ["wdth"], variable: "--font-mona", display: "swap" });
const mono = Atkinson_Hyperlegible_Mono({ subsets: ["latin"], variable: "--font-atkinson-mono", display: "swap" });

export const metadata: Metadata = {
  title: { default: "DIDA: Defense-in-Depth Architecture for secure conversational AI", template: "%s | DIDA" },
  description: "DIDA screens every prompt, document, conversation turn, tool call and reply of an LLM agent with five layers, and measures what layered defenses actually catch.",
  icons: { icon: "/favicon.svg" },
};
export const viewport: Viewport = { themeColor: [{ media: "(prefers-color-scheme: dark)", color: "#0b0b0c" }, { color: "#0b0b0c" }], colorScheme: "dark light" };

// Before first paint: mark JS, and set the theme (saved choice, dark by default; the console always light) so nothing flashes.
const THEME_SCRIPT = "var d=document.documentElement;d.dataset.js='';var t;try{t=localStorage.getItem('dida-theme')}catch(e){}d.dataset.theme=location.pathname.indexOf('/console')===0?'light':(t==='light'?'light':'dark')";

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      {/* Marks a running script before first paint: scripted states (the scroll sequence, hidden-until-animated layers)
          apply only then, so the page stays complete if JavaScript fails. */}
      <head><script dangerouslySetInnerHTML={{ __html: THEME_SCRIPT }} /></head>
      <body>
        <a href="#main" className="skip-link">Skip to content</a>
        <Chrome />
        {children}
        <PageTransition />
      </body>
    </html>
  );
}

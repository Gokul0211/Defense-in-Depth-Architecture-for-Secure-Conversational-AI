"use client";
import { useState } from "react";
import { Check, Copy } from "@phosphor-icons/react";

/** Commands on black label tape. */
export function CodeBlock({ code, label }: { code: string; label?: string }) {
  const [done, setDone] = useState(false);
  const copy = async () => {
    try { await navigator.clipboard.writeText(code); setDone(true); setTimeout(() => setDone(false), 1600); } catch { /* clipboard unavailable */ }
  };
  return (
    <div className="relative bg-code text-code-fg">
      {label && <div className="border-b border-[#3a3a36] px-4 py-2 text-[0.8125rem] text-[#c8c8c1]">{label}</div>}
      <pre className="mono overflow-x-auto p-4 pr-14 text-[0.9375rem] leading-relaxed"><code>{code}</code></pre>
      <button type="button" onClick={copy} aria-label={done ? "Copied" : "Copy to clipboard"}
        className="absolute right-2 grid size-10 place-items-center text-[#c8c8c1] transition-colors hover:text-white active:text-white" style={{ top: label ? 44 : 8 }}>
        {done ? <Check size={18} aria-hidden /> : <Copy size={18} aria-hidden />}
      </button>
      <span className="sr-only-text" role="status">{done ? "Copied to clipboard" : ""}</span>
    </div>
  );
}

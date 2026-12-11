"use client";
import { useEffect, useRef, useState } from "react";
import { SlidersHorizontal } from "@phosphor-icons/react";
import clsx from "clsx";
import { useChat } from "@/lib/state/chat-store";
import type { ReasoningEffort } from "@/lib/api/types";

const EFFORT_HINT: Record<ReasoningEffort, string> = { low: "Fastest", medium: "Balanced", high: "Most careful" };

/** Per-message generation settings. The server clamps every value, so what is shown here is what will apply. */
export function ChatSettings({ disabled }: { disabled?: boolean }) {
  const { options, config, setOptions, resetOptions, preferences, savePreferences, conversationsState, kb, refreshKb } = useChat();
  const sourceNames = [...new Set(kb.map((c) => c.metadata.source).filter((x): x is string => Boolean(x)))].slice(0, 12);
  const [note, setNote] = useState(preferences);
  const [saved, setSaved] = useState<"idle" | "saving" | "ok" | string>("idle");
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const tl = config?.limits.temperature ?? [0, 2], ml = config?.limits.max_tokens ?? [16, 8192];
  const models = config?.models ?? [];

  useEffect(() => { setNote(preferences); }, [preferences]);
  useEffect(() => { if (open && kb.length === 0) void refreshKb(); }, [open, kb.length, refreshKb]);
  const savePrefs = async () => {
    setSaved("saving");
    const err = await savePreferences(note);
    setSaved(err ?? "ok");
    if (!err) setTimeout(() => setSaved("idle"), 1800);
  };

  useEffect(() => {
    if (!open) return;
    const away = (e: PointerEvent) => { if (root.current && !root.current.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("pointerdown", away); document.removeEventListener("keydown", esc); };
  }, [open]);

  return (
    <div ref={root} className="relative">
      <button type="button" onClick={() => setOpen((o) => !o)} aria-expanded={open} aria-label="Chat settings" disabled={disabled}
        className="grid size-8 place-items-center border border-line-strong text-fg-2 hover:bg-paper-2 hover:text-fg disabled:opacity-40">
        <SlidersHorizontal size={14} aria-hidden />
      </button>
      {open && (
        <div role="dialog" aria-label="Chat settings" data-lenis-prevent className="absolute right-0 top-10 z-20 max-h-[calc(100dvh-8rem)] w-72 space-y-4 overflow-y-auto overscroll-contain border border-fg bg-sheet p-4 text-[0.8125rem] max-sm:fixed max-sm:inset-x-0 max-sm:bottom-0 max-sm:top-auto max-sm:z-50 max-sm:max-h-[80dvh] max-sm:w-auto max-sm:pb-[calc(1rem+env(safe-area-inset-bottom,0px))]">
          <label className="block">
            <span className="mb-1 block text-[0.75rem] text-fg-2">Model</span>
            <select value={options.model ?? ""} onChange={(e) => setOptions({ model: e.target.value || null })}
              className="h-9 w-full border border-line-strong bg-sheet px-2 text-fg">
              <option value="">Server default{models[0] ? ` (${models[0]})` : ""}</option>
              {models.map((m) => <option key={m} value={m}>{m}</option>)}
            </select>
          </label>

          <div>
            <span className="mb-1 block text-[0.75rem] text-fg-2">Reasoning effort <span className="text-fg-3">(gpt-oss models)</span></span>
            <div role="group" aria-label="Reasoning effort" className="flex gap-1.5">
              {(config?.efforts ?? ["low", "medium", "high"]).map((e) => (
                <button key={e} type="button" aria-pressed={options.reasoning_effort === e} onClick={() => setOptions({ reasoning_effort: e })} title={EFFORT_HINT[e]}
                  className={clsx("h-8 flex-1 border text-[0.8125rem] capitalize", options.reasoning_effort === e ? "border-fg bg-fg text-paper" : "border-line-strong text-fg-2 hover:bg-paper-2 hover:text-fg")}>{e}</button>
              ))}
            </div>
          </div>

          <label className="block">
            <span className="mb-1 flex justify-between text-[0.75rem] text-fg-2"><span>Temperature</span><span className="mono text-fg">{options.temperature.toFixed(1)}</span></span>
            <input type="range" min={tl[0]} max={tl[1]} step={0.1} value={options.temperature} onChange={(e) => setOptions({ temperature: Number(e.target.value) })} className="w-full accent-[var(--fg)]" />
          </label>

          <label className="block">
            <span className="mb-1 block text-[0.75rem] text-fg-2">Max reply length (tokens, includes reasoning)</span>
            <input type="number" min={ml[0]} max={ml[1]} step={256} value={options.max_tokens} onChange={(e) => setOptions({ max_tokens: Number(e.target.value) })}
              className="h-9 w-full border border-line-strong bg-sheet px-2 text-fg" />
          </label>

          {(config?.external_tools ?? []).length > 0 && (
            <div>
              <span className="mb-1 block text-[0.75rem] text-fg-2">Groq web tools (gpt-oss only)</span>
              <div className="flex flex-wrap gap-1.5">
                {(config?.external_tools ?? []).map((n) => {
                  const on = options.external.includes(n);
                  return (
                    <button key={n} type="button" aria-pressed={on} onClick={() => setOptions({ external: on ? options.external.filter((x) => x !== n) : [...options.external, n] })}
                      className={clsx("h-7 border px-2 text-[0.75rem]", on ? "border-fg bg-fg text-paper" : "border-line-strong text-fg-2 hover:bg-paper-2 hover:text-fg")}>{n === "browser_search" ? "web search" : n === "code_interpreter" ? "run code" : n}</button>
                  );
                })}
              </div>
              <p className="mt-1 text-[0.75rem] leading-snug text-fg-3">These run on Groq&apos;s servers in one step, so DIDA cannot check each call first. It reads the finished answer and withholds it if it looks steered. Use &ldquo;Tools&rdquo; in the chat for fully checked calls.</p>
            </div>
          )}

          {sourceNames.length > 1 && (
            <div>
              <span className="mb-1 block text-[0.75rem] text-fg-2">Search only these sources {options.sources.length === 0 && <span>(all)</span>}</span>
              <div className="flex flex-wrap gap-1.5">
                {sourceNames.map((n) => {
                  const on = options.sources.includes(n);
                  return (
                    <button key={n} type="button" aria-pressed={on} onClick={() => setOptions({ sources: on ? options.sources.filter((x) => x !== n) : [...options.sources, n] })}
                      className={clsx("h-7 border px-2 text-[0.75rem]", on ? "border-fg bg-fg text-paper" : "border-line-strong text-fg-2 hover:bg-paper-2 hover:text-fg")}>{n}</button>
                  );
                })}
              </div>
            </div>
          )}

          {conversationsState !== "off" && (
            <div>
              <label className="block">
                <span className="mb-1 block text-[0.75rem] text-fg-2">Remember about me (kept on the server, read by DIDA first)</span>
                <textarea value={note} onChange={(e) => { setNote(e.target.value); setSaved("idle"); }} maxLength={500} rows={3} placeholder="For example: answer in short bullet points."
                  className="w-full resize-none border border-line-strong bg-sheet px-2 py-1.5 text-[0.8125rem] text-fg placeholder:text-fg-3" />
              </label>
              <div className="mt-1 flex items-center justify-between gap-2">
                <span role="status" className={clsx("text-[0.75rem]", saved !== "idle" && saved !== "saving" && saved !== "ok" ? "text-accent-text" : "text-fg-3")}>
                  {saved === "saving" ? "Saving..." : saved === "ok" ? "Saved" : saved === "idle" ? `${note.length}/500` : saved}
                </span>
                <button type="button" onClick={savePrefs} disabled={saved === "saving" || note === preferences} className="h-8 border border-fg px-3 text-[0.8125rem] text-fg hover:bg-fg hover:text-paper disabled:opacity-40">Save</button>
              </div>
            </div>
          )}

          <div className="flex items-center justify-between">
            <p className="text-[0.75rem] text-fg-3">Limits are enforced by the server.</p>
            <button type="button" onClick={resetOptions} className="text-link text-[0.8125rem] text-fg-2 hover:text-fg">Reset</button>
          </div>
        </div>
      )}
    </div>
  );
}

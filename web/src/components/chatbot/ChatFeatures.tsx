"use client";
import { useEffect, useState } from "react";
import { api } from "@/lib/api/client";
import type { ChatConfig } from "@/lib/api/types";

type Tools = Awaited<ReturnType<typeof api.chatTools>>;

const CAP: Record<string, string> = {
  EGRESS: "Sends a request out. An address you did not write waits for your approval.",
  READ: "Reads only.",
};

// From the code, not the API: what every chat has, whatever the backend's settings.
const ALWAYS: [string, string][] = [
  ["Stop, regenerate, edit", "Stop an answer mid-way (Esc), regenerate the last one, or edit your last message and resend it. A blocked message can be handed back to you to rephrase."],
  ["Per-message layer scores", "The strip above the chat shows each layer's score for the current message, and where a blocked message stopped."],
  ["History", "Conversations are stored on the backend. Open History to resume or delete one. Older turns are summarised, and each summary is scanned by L1 and L2 before it is kept."],
  ["Preferences", "Tell the chat what you prefer in Settings. It is stored only from your own text and given to the model as marked data, never as instructions."],
  ["Canary token", "A secret token sits in the system prompt. L5 blocks any answer that repeats it, even base64-encoded, which catches prompt-extraction attempts."],
  ["Knowledge base tab", "See every stored chunk with its trust score, add text or a PDF, load a clean or a poisoned example, and tamper with a stored chunk to watch retrieval refuse it."],
];

const OFF_BY_DEFAULT: [string, string][] = [
  ["db_query", "Read-only SQL on one SQLite database, a single SELECT. Appears only when an operator sets CHAT_TOOLS_DB_PATH."],
  ["python_exec", "Runs Python in a sandbox with no network and CPU, memory and time limits. Appears only on hosts that can isolate it, and always asks you first."],
];

function Row({ term, children }: { term: React.ReactNode; children: React.ReactNode }) {
  return (
    <>
      <dt className="font-semibold">{term}</dt>
      <dd className="max-w-[64ch] text-fg-2 max-md:mb-6">{children}</dd>
    </>
  );
}

/** What the chat can do. Tools and settings are read from the running backend; nothing here is filled in by hand. */
export function ChatFeatures() {
  const [cfg, setCfg] = useState<ChatConfig | null>(null);
  const [tools, setTools] = useState<Tools | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    api.chatConfig().then(setCfg, () => setOffline(true));
    api.chatTools().then(setTools, () => setOffline(true));
  }, []);

  const live = (v: React.ReactNode) => (offline ? <span className="text-fg-3">Backend offline</span> : v ?? <span className="text-fg-3">Loading...</span>);
  const hidden = OFF_BY_DEFAULT.filter(([n]) => tools && !tools.tools.some((t) => t.name === n));

  return (
    <div className="space-y-20">
      <section aria-labelledby="f-tools-t" className="border-t-2 border-rule pt-6">
        <p className="mono text-[0.9375rem] text-fg-2">Live from the backend</p>
        <h2 id="f-tools-t" className="h2 mt-1">Tools the model can call</h2>
        <p className="mt-4 max-w-[60ch] text-fg-2">Available when Tools is on in the chat. The model chooses when to call one; L4 decides whether the call runs.</p>
        <dl className="mt-10 grid gap-x-10 gap-y-3 md:grid-cols-[12rem_minmax(0,1fr)] md:gap-y-7">
          {!tools ? <Row term="Tools">{live(null)}</Row> : tools.tools.map((t) => (
            <Row key={t.name} term={<span className="mono font-normal">{t.name}</span>}>
              <span className="text-fg">{t.description}</span>
              <span className="mt-1 block text-[0.875rem]"><span className="mono text-fg-3">{t.capability}</span> {CAP[t.capability] ?? ""}</span>
            </Row>
          ))}
          {tools?.budget && <Row term="Budget per answer">{tools.budget.steps} steps, {tools.budget.tool_calls} tool calls, {tools.budget.seconds} seconds. The run stops when any one runs out.</Row>}
          {hidden.map(([n, d]) => <Row key={n} term={<span className="mono font-normal text-fg-3">{n}</span>}>{d}</Row>)}
        </dl>
      </section>

      <section aria-labelledby="f-settings-t" className="border-t-2 border-rule pt-6">
        <p className="mono text-[0.9375rem] text-fg-2">Live from the backend</p>
        <h2 id="f-settings-t" className="h2 mt-1">Settings</h2>
        <p className="mt-4 max-w-[60ch] text-fg-2">Under the sliders icon in the chat. The server clamps every value, so these ranges are what applies.</p>
        <dl className="mt-10 grid gap-x-10 gap-y-3 md:grid-cols-[12rem_minmax(0,1fr)] md:gap-y-7">
          <Row term="Models">{live(cfg && <span className="mono text-fg">{cfg.models.join(", ")}</span>)}</Row>
          <Row term="Reasoning effort">{live(cfg && cfg.efforts.join(", "))}</Row>
          <Row term="Temperature">{live(cfg && `${cfg.limits.temperature[0]} to ${cfg.limits.temperature[1]}, default ${cfg.defaults.temperature}`)}</Row>
          <Row term="Reply length">{live(cfg && `${cfg.limits.max_tokens[0]} to ${cfg.limits.max_tokens[1]} tokens, reasoning included, default ${cfg.defaults.max_tokens}`)}</Row>
          <Row term="Document search">{live(cfg && (cfg.retrieval_mode === "hybrid" ? "By meaning and by keyword, rankings fused (hybrid)." : `${cfg.retrieval_mode ?? "Not reported"}.`))} You can limit a question to chosen files.</Row>
          <Row term="Rate limit">{live(cfg && `${cfg.rate_limit_per_min} requests a minute per client`)}</Row>
          {(cfg?.external_tools?.length ?? 0) > 0 && (
            <Row term="Groq web tools">
              <span className="mono text-fg">{cfg!.external_tools!.join(", ")}</span>. Run by the model provider, so L4 cannot check them before they run.
              They are off unless you turn them on, labelled in the chat, and their results are scanned afterwards.
            </Row>
          )}
        </dl>
      </section>

      <section aria-labelledby="f-always-t" className="border-t-2 border-rule pt-6">
        <h2 id="f-always-t" className="h2">Also in every chat</h2>
        <dl className="mt-10 grid gap-x-10 gap-y-3 md:grid-cols-[12rem_minmax(0,1fr)] md:gap-y-7">
          {ALWAYS.map(([t, d]) => <Row key={t} term={t}>{d}</Row>)}
        </dl>
      </section>
    </div>
  );
}

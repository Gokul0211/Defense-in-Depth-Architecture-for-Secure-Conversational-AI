import { create } from "zustand";
import { createJSONStorage, persist } from "zustand/middleware";
import { api, ApiError, chatStream, OfflineError, TimeoutError } from "@/lib/api/client";
import type { ChatConfig, ChatOptions, ChatResult, ChatStage, ConversationSummary, KbChunk } from "@/lib/api/types";
import { advance, emptyLive, type LiveState } from "./chat-live";
import { applyAgentEvent, applyAgentMeta, emptyMeta, stepsFromTrace, type AgentMeta, type AgentStep } from "./agent-steps";

export interface ChatMsg {
  id: string;
  role: "user" | "assistant";
  text: string;
  result?: ChatResult;
  error?: boolean;
  /** The user pressed Stop; `text` may hold the part of the answer that had been released. */
  stopped?: boolean;
  /** Text is still arriving. */
  streaming?: boolean;
  /** Arrived live in this session, so the bubble types it out instead of showing it at once. */
  fresh?: boolean;
  /** The server's history holds this exchange, so a regenerate must replace it instead of adding a duplicate. */
  stored?: boolean;
  /** Tool calls made while producing this answer. */
  steps?: AgentStep[];
  /** Autonomous mode: its plan and cross-check results. */
  meta?: AgentMeta;
}

export type ChatPhase = "idle" | "running" | "done";

export const DEFAULT_OPTIONS: ChatOptions = { model: null, temperature: 0.7, max_tokens: 4096, reasoning_effort: "medium", sources: [], external: [] };

type ChatStore = {
  sessionId: string;
  messages: ChatMsg[];
  phase: ChatPhase;
  /** Stage verdicts of the latest message, for the pipeline strip. */
  stages: ChatStage[] | null;
  last: ChatResult | null;
  /** Progress of the turn in flight (from the stream's stage frames). */
  live: LiveState;
  /** Generation settings, sent with every message and remembered in this browser. */
  options: ChatOptions;
  /** Let the model call tools (every call is audited and gated by DIDA). */
  agentMode: boolean;
  setAgentMode: (on: boolean) => void;
  /** Tool calls of the turn in flight, shown live. */
  liveSteps: AgentStep[];
  /** Autonomous mode: plan, act, report, cross-check (needs tools on). */
  autonomous: boolean;
  setAutonomous: (on: boolean) => void;
  liveMeta: AgentMeta;
  /** Answer a confirmation card: the person's yes or no for one tool call. */
  decide: (callId: string, approve: boolean) => Promise<void>;
  config: ChatConfig | null;
  /** Text to place in the composer (set by "Rephrase and retry"); the composer clears it once it has taken it. */
  draftSeed: string | null;
  send: (text: string) => Promise<void>;
  /** Pressing Stop: ends the request, which also makes the server drop the unanswered turn. */
  stop: () => void;
  /** Ask again with the last user message (after an answer, a block, an error or a Stop). */
  regenerate: () => Promise<void>;
  /** Replace the last user message with an edited one and ask again. */
  editLast: (text: string) => Promise<void>;
  rephrase: (text: string) => void;
  clearDraftSeed: () => void;
  /** Saved conversations of this browser (server side, signed) and the notes the user asked to be remembered. */
  conversations: ConversationSummary[];
  conversationsState: "idle" | "loading" | "error" | "off";
  conversationsNote: string | null;
  loadConversations: () => Promise<void>;
  openConversation: (id: string) => Promise<void>;
  removeConversation: (id: string) => Promise<void>;
  preferences: string;
  loadPreferences: () => Promise<void>;
  savePreferences: (text: string) => Promise<string | null>;
  loadConfig: () => Promise<void>;
  setOptions: (o: Partial<ChatOptions>) => void;
  resetOptions: () => void;
  newChat: () => void;
  /** The knowledge base the chat retrieves from. It lives on the backend and is shared by every session. */
  kb: KbChunk[];
  kbBusy: boolean;
  kbNote: { tone: "ok" | "hot" | "error"; text: string } | null;
  refreshKb: () => Promise<void>;
  addDoc: (text: string, source: string) => Promise<void>;
  addPdf: (file: File) => Promise<void>;
  tamper: (chunkId: string) => Promise<void>;
};

const newId = () => Math.random().toString(36).slice(2, 10);
const newSession = () => `chat_${newId()}`;

const errorText = (e: unknown): string =>
  e instanceof ApiError ? (e.status === 429 ? `${e.message} (HTTP 429)` : e.status === 401 ? `${e.message} Set NEXT_PUBLIC_DIDA_CHAT_KEY for the console. (HTTP 401)` : `${e.message} (HTTP ${e.status})`)
    : e instanceof OfflineError || e instanceof TimeoutError ? e.message
      : e instanceof Error ? e.message : "Request failed.";

const isAbort = (e: unknown) => e instanceof DOMException && e.name === "AbortError";

/** True when the server's model history now holds this exchange (the model ran), so a redo must replace it. */
export const isStored = (r: ChatResult) => r.stages?.find((s) => s.layer === "LLM")?.status === "PASSED";

/** Make whatever is in storage (or arrives from the server) safe to use as options. */
export function sanitizeOptions(raw: unknown, cfg: ChatConfig | null): ChatOptions {
  const o = (raw && typeof raw === "object" ? raw : {}) as Partial<ChatOptions>;
  const tl = cfg?.limits.temperature ?? [0, 2], ml = cfg?.limits.max_tokens ?? [16, 8192];
  const num = (v: unknown, d: number) => (typeof v === "number" && Number.isFinite(v) ? v : d);
  const efforts = cfg?.efforts ?? ["low", "medium", "high"];
  return {
    model: typeof o.model === "string" && (!cfg || cfg.models.includes(o.model)) ? o.model : null,
    temperature: Math.min(Math.max(num(o.temperature, DEFAULT_OPTIONS.temperature), tl[0]), tl[1]),
    max_tokens: Math.round(Math.min(Math.max(num(o.max_tokens, DEFAULT_OPTIONS.max_tokens), ml[0]), ml[1])),
    reasoning_effort: efforts.includes(o.reasoning_effort as ChatOptions["reasoning_effort"]) ? (o.reasoning_effort as ChatOptions["reasoning_effort"]) : DEFAULT_OPTIONS.reasoning_effort,
    external: Array.isArray(o.external) ? [...new Set(o.external.filter((x): x is string => typeof x === "string" && (cfg ? (cfg.external_tools ?? []).includes(x) : ["browser_search", "code_interpreter"].includes(x))))] : [],
    sources: Array.isArray(o.sources) ? [...new Set(o.sources.filter((x): x is string => typeof x === "string" && x.trim() !== "").map((x) => x.trim().slice(0, 120)))].slice(0, 10) : [],
  };
}

/** The request in flight, kept outside the store: an AbortController is not state. */
let inflight: AbortController | null = null;

/** One conversation, kept outside the component so it survives switching console tabs. */
export const useChat = create<ChatStore>()(persist((set, get) => {
  /** Run one turn against the stream and fold its frames into the store. */
  async function run(text: string, o: { replaces?: string; addUser: boolean }) {
    const sid = get().sessionId;
    const ctrl = new AbortController();
    inflight = ctrl;
    set((s) => ({
      messages: o.addUser ? [...s.messages, { id: newId(), role: "user", text }] : s.messages,
      phase: "running", stages: null, last: null, live: emptyLive(), liveSteps: [], liveMeta: emptyMeta(),
    }));
    let streamId: string | null = null;
    const agentOn = get().agentMode;
    const autoOn = agentOn && get().autonomous;
    const same = () => get().sessionId === sid;             // false once the user started a new chat
    try {
      const r = await chatStream({ content: text, session_id: sid, replaces: o.replaces, options: get().options, ...(autoOn ? { autonomous: true } : {}) }, {
        onStage: (st) => { if (same()) set((s) => ({ live: advance(s.live, st) })); },
        onAgent: (ev) => { if (same()) set((s) => ({ liveSteps: applyAgentEvent(s.liveSteps, ev), liveMeta: applyAgentMeta(s.liveMeta, ev) })); },
        onDelta: (t) => {
          if (!same()) return;
          if (streamId === null) {
            const id = newId();
            streamId = id;
            set((s) => ({ messages: [...s.messages, { id, role: "assistant", text: t, streaming: true, fresh: true }] }));
          } else {
            const id = streamId;
            set((s) => ({ messages: s.messages.map((m) => (m.id === id ? { ...m, text: m.text + t } : m)) }));
          }
        },
      }, ctrl.signal, agentOn ? "/sentinel/chat/agent/stream" : "/sentinel/chat/stream");
      if (!same()) return;
      const steps = get().liveSteps.length ? get().liveSteps : stepsFromTrace(r.agent?.trace);
      const final: ChatMsg = { id: streamId ?? newId(), role: "assistant", text: r.response, result: r, stored: isStored(r), fresh: !r.blocked, steps: steps.length ? steps : undefined, meta: autoOn ? get().liveMeta : undefined };
      set((s) => ({
        messages: streamId ? s.messages.map((m) => (m.id === streamId ? final : m)) : [...s.messages, final],
        phase: "done", stages: r.stages, last: r, live: emptyLive(), liveSteps: [], liveMeta: emptyMeta(),
      }));
    } catch (e) {
      if (!same()) return;
      const partial = streamId;                                // text was released, so the server finished (and stored) the turn
      if (isAbort(e)) {
        set((s) => ({
          messages: partial
            ? s.messages.map((m) => (m.id === partial ? { ...m, streaming: false, stopped: true, stored: true, fresh: false } : m))
            : [...s.messages, { id: newId(), role: "assistant", text: "Stopped.", stopped: true, stored: false, steps: s.liveSteps.length ? s.liveSteps.map((x) => ({ ...x, awaiting: false })) : undefined }],
          phase: "idle", stages: null, last: null, live: emptyLive(), liveSteps: [], liveMeta: emptyMeta(),
        }));
        return;
      }
      set((s) => ({
        messages: [...s.messages.filter((m) => m.id !== partial), { id: newId(), role: "assistant", text: errorText(e), error: true, stored: partial !== null, steps: s.liveSteps.length ? s.liveSteps.map((x) => ({ ...x, awaiting: false })) : undefined }],
        phase: "idle", stages: null, last: null, live: emptyLive(), liveSteps: [], liveMeta: emptyMeta(),
      }));
    } finally {
      if (inflight === ctrl) inflight = null;
    }
  }

  /** Index of the last user message and whether the exchange after it is in the server's history. */
  function lastTurn() {
    const msgs = get().messages;
    let i = msgs.length - 1;
    while (i >= 0 && msgs[i].role !== "user") i--;
    if (i < 0) return null;
    const reply = msgs[i + 1];
    return { i, text: msgs[i].text, stored: Boolean(reply && reply.stored) };
  }

  return {
    sessionId: newSession(),
    messages: [],
    phase: "idle",
    stages: null,
    last: null,
    live: emptyLive(),
    liveSteps: [],
    liveMeta: emptyMeta(),
    autonomous: false,
    setAutonomous: (on) => set({ autonomous: on }),
    options: DEFAULT_OPTIONS,
    agentMode: false,
    setAgentMode: (on) => set({ agentMode: on }),
    decide: async (callId, approve) => {
      const step = get().liveSteps.find((x) => x.callId === callId);
      if (!step?.runId) return;
      set((s) => ({ liveSteps: s.liveSteps.map((x) => (x.callId === callId ? { ...x, awaiting: false } : x)) }));
      try { await api.agentDecision(step.runId, callId, approve); }
      catch { /* the card had already timed out or the run ended: the stream reports the outcome */ }
    },
    config: null,
    draftSeed: null,
    send: async (raw) => {
      const text = raw.trim();
      if (!text || get().phase === "running") return;
      await run(text, { addUser: true });
    },
    stop: () => { inflight?.abort(); },
    regenerate: async () => {
      const t = lastTurn();
      if (!t || get().phase === "running") return;
      set((s) => ({ messages: s.messages.slice(0, t.i + 1) }));
      await run(t.text, { replaces: t.stored ? t.text : undefined, addUser: false });
    },
    editLast: async (raw) => {
      const text = raw.trim();
      const t = lastTurn();
      if (!text || !t || get().phase === "running") return;
      set((s) => ({ messages: s.messages.slice(0, t.i) }));
      await run(text, { replaces: t.stored ? t.text : undefined, addUser: true });
    },
    rephrase: (text) => set({ draftSeed: text }),
    clearDraftSeed: () => set({ draftSeed: null }),
    conversations: [],
    conversationsState: "idle",
    conversationsNote: null,
    loadConversations: async () => {
      set({ conversationsState: "loading", conversationsNote: null });
      try {
        const r = await api.conversations();
        set({ conversations: r.conversations, conversationsState: "idle" });
      } catch (e) {
        // 404 = the server runs without memory (CHAT_PERSIST=0); anything else is a real failure
        set(e instanceof ApiError && e.status === 404 ? { conversations: [], conversationsState: "off" } : { conversationsState: "error", conversationsNote: errorText(e) });
      }
    },
    openConversation: async (id) => {
      if (get().phase === "running") return;
      try {
        const c = await api.conversation(id);
        const messages: ChatMsg[] = c.turns.flatMap((t) => [
          { id: newId(), role: "user" as const, text: t.user },
          { id: newId(), role: "assistant" as const, text: t.response.response, result: t.response, stored: t.stored, steps: stepsFromTrace(t.response.agent?.trace) },
        ]);
        const lastResult = c.turns.at(-1)?.response ?? null;
        inflight?.abort();
        set({ sessionId: id, messages, phase: lastResult ? "done" : "idle", stages: lastResult?.stages ?? null, last: lastResult, live: emptyLive(), draftSeed: null,
          conversationsNote: c.rejected > 0 ? `${c.rejected} stored message${c.rejected === 1 ? "" : "s"} failed their integrity check and were not loaded.` : null });
      } catch (e) {
        set({ conversationsNote: errorText(e) });
      }
    },
    removeConversation: async (id) => {
      try {
        await api.deleteConversation(id);
        set((s) => ({ conversations: s.conversations.filter((c) => c.id !== id) }));
        if (get().sessionId === id) get().newChat();
      } catch (e) {
        set({ conversationsNote: errorText(e) });
      }
    },
    preferences: "",
    loadPreferences: async () => {
      try { set({ preferences: (await api.preferences()).text }); } catch { /* no memory on this server, or offline */ }
    },
    /** Returns an error message to show, or null when saved. */
    savePreferences: async (text) => {
      try { set({ preferences: (await api.setPreferences(text)).text }); return null; } catch (e) { return errorText(e); }
    },
    loadConfig: async () => {
      try {
        const config = await api.chatConfig();
        set((s) => ({ config, options: sanitizeOptions(s.options, config) }));
      } catch { /* the settings panel falls back to the built-in bounds */ }
    },
    setOptions: (o) => set((s) => ({ options: sanitizeOptions({ ...s.options, ...o }, s.config) })),
    resetOptions: () => set((s) => ({ options: sanitizeOptions(s.config?.defaults ?? DEFAULT_OPTIONS, s.config) })),
    newChat: () => {
      inflight?.abort();
      set({ sessionId: newSession(), messages: [], phase: "idle", stages: null, last: null, live: emptyLive(), liveSteps: [], liveMeta: emptyMeta(), draftSeed: null });
    },

  kb: [],
  kbBusy: false,
  kbNote: null,
  refreshKb: async () => {
    try { const r = await api.ragChunks(); set({ kb: r.chunks }); } catch (e) { set({ kbNote: { tone: "error", text: errorText(e) } }); }
  },
  addDoc: async (text, source) => {
    if (!text.trim() || get().kbBusy) return;
    set({ kbBusy: true, kbNote: null });
    try {
      const r = await api.ingest(text, source) as { quarantined?: boolean; review_flagged?: boolean; reason?: string };
      set({ kbNote: r.quarantined ? { tone: "hot", text: `Quarantined, so the model will never see it. ${r.reason ?? ""}` }
        : r.review_flagged ? { tone: "hot", text: `Held for review, so it is not retrievable. ${r.reason ?? ""}` }
          : { tone: "ok", text: "Admitted. Questions that match it will now retrieve it." } });
    } catch (e) { set({ kbNote: { tone: "error", text: errorText(e) } }); }
    await get().refreshKb();
    set({ kbBusy: false });
  },
  addPdf: async (file) => {
    if (get().kbBusy) return;
    set({ kbBusy: true, kbNote: null });
    try {
      const r = await api.upload(file) as { chunks_ingested?: number; chunks_quarantined?: number; chunks_review_flagged?: number };
      const q = r.chunks_quarantined ?? 0, f = r.chunks_review_flagged ?? 0;
      set({ kbNote: { tone: q || f ? "hot" : "ok", text: `${r.chunks_ingested ?? 0} chunks scored: ${(r.chunks_ingested ?? 0) - q - f} admitted, ${q} quarantined, ${f} held for review.` } });
    } catch (e) { set({ kbNote: { tone: "error", text: errorText(e) } }); }
    await get().refreshKb();
    set({ kbBusy: false });
  },
  tamper: async (chunkId) => {
    set({ kbBusy: true, kbNote: null });
    try {
      await api.tamper(chunkId);
      set({ kbNote: { tone: "hot", text: "The stored text was edited. Its signature no longer matches, so retrieval will quarantine it. Ask a question that matches it." } });
    } catch (e) { set({ kbNote: { tone: "error", text: errorText(e) } }); }
    await get().refreshKb();
    set({ kbBusy: false });
  },
};
}, {
  name: "dida-chat-options",
  version: 1,
  storage: createJSONStorage(() => localStorage),
  partialize: (s) => ({ options: s.options, agentMode: s.agentMode, autonomous: s.autonomous }),
  merge: (persisted, current) => {
    const p = (persisted ?? {}) as { options?: unknown; agentMode?: unknown; autonomous?: unknown };
    return { ...current, options: sanitizeOptions(p.options, null), agentMode: p.agentMode === true, autonomous: p.autonomous === true };
  },
}));

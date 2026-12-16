import { create } from "zustand";
import { createJSONStorage, persist } from "zustand/middleware";
import { api, ApiError, chatStream, OfflineError, TimeoutError } from "@/lib/api/client";
import type { ChatConfig, ChatOptions, ChatResult, ChatStage, ConversationSummary, KbChunk } from "@/lib/api/types";
import { advance, emptyLive, type LiveState } from "./chat-live";
import { applyAgentEvent, applyAgentMeta, emptyMeta, stepsFromTrace, type AgentMeta, type AgentStep } from "./agent-steps";

/** A document attached to a chat: scanned by L2 when added, then shown on the message it was sent with. */
export interface ChatFile {
  name: string;
  /** scanning = L2 is still reading it; ok = admitted; hot = quarantined or held; error = refused. */
  state: "scanning" | "ok" | "hot" | "error";
  note: string;
}

export interface ChatMsg {
  id: string;
  role: "user" | "assistant";
  text: string;
  /** User messages: the documents attached with this message. */
  files?: ChatFile[];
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
  /** Seconds since 1970 when the message was sent or answered. */
  ts?: number;
  /** Thumbs on an answer: 1 up, -1 down. */
  rating?: -1 | 0 | 1;
  /** An error from a rate limit: when (ms since 1970) the server will accept a retry. */
  retryAt?: number;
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
  /** `remember`: also allow the card's host for the rest of this chat. */
  decide: (callId: string, approve: boolean, remember?: boolean) => Promise<void>;
  config: ChatConfig | null;
  /** Text to place in the composer (set by "Rephrase and retry"); the composer clears it once it has taken it. */
  draftSeed: string | null;
  send: (text: string) => Promise<void>;
  /** Documents attached in the composer, waiting for the next message. They move onto that message when it is sent. */
  pendingFiles: ChatFile[];
  attachFile: (file: File) => Promise<void>;
  removePendingFile: (name: string) => void;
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
  /** How many saved conversations the server keeps for this browser (it deletes the oldest past that). */
  conversationsLimit: number | null;
  loadConversations: (q?: string) => Promise<void>;
  renameConversation: (id: string, title: string) => Promise<void>;
  /** The saved conversation as Markdown text, or null when it could not be fetched (a note says why). */
  exportConversation: (id: string) => Promise<string | null>;
  /** Thumbs up/down on an answer; pressing the same one again clears it. */
  rate: (msgId: string, rating: -1 | 1) => Promise<void>;
  /** `quiet`: a restore on page load, so a missing conversation is not reported. */
  openConversation: (id: string, quiet?: boolean) => Promise<void>;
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
  /** Delete one document (every chunk of a source) from the knowledge base. */
  removeDocument: (source: string) => Promise<void>;
  tamper: (chunkId: string) => Promise<void>;
};

const newId = () => Math.random().toString(36).slice(2, 10);
const newSession = () => `chat_${newId()}`;

/** A name for pasted text that tells documents apart: its first words, made unique among `taken`. */
export function pastedName(text: string, taken: string[]): string {
  const words = text.replace(/\s+/g, " ").trim();
  const base = `pasted: ${words.length > 32 ? words.slice(0, 32).trimEnd() + "..." : words}`;
  let name = base, n = 2;
  while (taken.includes(name)) name = `${base} (${n++})`;
  return name;
}

/** The documents a stored turn was scoped to that the turn before it was not: where the chat "attached" them. */
function filesOfTurn(sources: string[] | undefined, before: string[] | undefined): ChatFile[] | undefined {
  const fresh = (sources ?? []).filter((n) => !(before ?? []).includes(n));
  return fresh.length ? fresh.map((name) => ({ name, state: "ok" as const, note: "Scanned by L2" })) : undefined;
}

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
  async function run(text: string, o: { replaces?: string; addUser: boolean; files?: ChatFile[] }) {
    const sid = get().sessionId;
    const ctrl = new AbortController();
    inflight = ctrl;
    set((s) => ({
      messages: o.addUser ? [...s.messages, { id: newId(), role: "user", text, ts: Date.now() / 1000, ...(o.files?.length ? { files: o.files } : {}) }] : s.messages,
      phase: "running", stages: null, last: null, live: emptyLive(), liveSteps: [], liveMeta: emptyMeta(),
    }));
    let streamId: string | null = null;
    const agentOn = get().agentMode;
    const autoOn = agentOn && get().autonomous;
    const same = () => get().sessionId === sid;             // false once the user started a new chat
    try {
      // A document attached to this chat limits retrieval to it, so older documents in the shared knowledge base
      // cannot leak into the answer. A source list the person set in settings still wins.
      const opts = get().options;
      const attached = [...new Set(get().messages.flatMap((m) => (m.files ?? []).filter((f) => f.state === "ok" || f.state === "hot").map((f) => f.name)))];
      const options = opts.sources.length === 0 && attached.length > 0 ? { ...opts, sources: attached.slice(0, 10) } : opts;
      const r = await chatStream({ content: text, session_id: sid, replaces: o.replaces, options, ...(autoOn ? { autonomous: true } : {}) }, {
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
      const final: ChatMsg = { id: streamId ?? newId(), role: "assistant", text: r.response, ts: Date.now() / 1000, result: r, stored: isStored(r), fresh: !r.blocked, steps: steps.length ? steps : undefined, meta: autoOn ? get().liveMeta : undefined };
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
        messages: [...s.messages.filter((m) => m.id !== partial), { id: newId(), role: "assistant", text: errorText(e), error: true, ts: Date.now() / 1000, ...(e instanceof ApiError && e.retryAfter ? { retryAt: Date.now() + e.retryAfter * 1000 } : {}), stored: partial !== null, steps: s.liveSteps.length ? s.liveSteps.map((x) => ({ ...x, awaiting: false })) : undefined }],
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
    decide: async (callId, approve, remember = false) => {
      const step = get().liveSteps.find((x) => x.callId === callId);
      if (!step?.runId) return;
      set((s) => ({ liveSteps: s.liveSteps.map((x) => (x.callId === callId ? { ...x, awaiting: false } : x)) }));
      try { await api.agentDecision(step.runId, callId, approve, remember && approve); }
      catch { /* the card had already timed out or the run ended: the stream reports the outcome */ }
    },
    config: null,
    draftSeed: null,
    send: async (raw) => {
      const text = raw.trim();
      if (!text || get().phase === "running" || get().kbBusy) return;
      const files = get().pendingFiles.filter((f) => f.state !== "scanning");
      set({ pendingFiles: [] });
      await run(text, { addUser: true, files });
    },
    pendingFiles: [],
    attachFile: async (file) => {
      if (get().kbBusy) return;
      const name = file.name;
      const isPdf = file.type === "application/pdf" || /\.pdf$/i.test(name);
      const isText = /\.(txt|md)$/i.test(name) || file.type.startsWith("text/");
      const put = (f: ChatFile) => set((s) => ({ pendingFiles: [...s.pendingFiles.filter((x) => x.name !== name), f] }));
      if (!isPdf && !isText) { put({ name, state: "error", note: "Attach a PDF, .txt or .md file." }); return; }
      put({ name, state: "scanning", note: "L2 is reading it" });
      if (isPdf) await get().addPdf(file); else await get().addDoc(await file.text(), name);
      const n = get().kbNote;
      put({ name, state: !n ? "ok" : n.tone === "ok" ? "ok" : n.tone === "hot" ? "hot" : "error", note: n?.text ?? "Admitted." });
    },
    removePendingFile: (name) => set((s) => ({ pendingFiles: s.pendingFiles.filter((f) => f.name !== name) })),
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
      const files = get().messages[t.i].files;
      set((s) => ({ messages: s.messages.slice(0, t.i) }));
      await run(text, { replaces: t.stored ? t.text : undefined, addUser: true, files });
    },
    rephrase: (text) => set({ draftSeed: text }),
    clearDraftSeed: () => set({ draftSeed: null }),
    conversations: [],
    conversationsState: "idle",
    conversationsNote: null,
    conversationsLimit: null,
    loadConversations: async (q = "") => {
      set({ conversationsState: "loading", conversationsNote: null });
      try {
        const r = await api.conversations(q);
        set({ conversations: r.conversations, conversationsLimit: r.limit ?? null, conversationsState: "idle" });
      } catch (e) {
        // 404 = the server runs without memory (CHAT_PERSIST=0); anything else is a real failure
        set(e instanceof ApiError && e.status === 404 ? { conversations: [], conversationsState: "off" } : { conversationsState: "error", conversationsNote: errorText(e) });
      }
    },
    openConversation: async (id, quiet = false) => {
      if (get().phase === "running") return;
      try {
        const c = await api.conversation(id);
        const messages: ChatMsg[] = c.turns.flatMap((t, i) => {
          const a = t.response.agent;
          const meta: AgentMeta | undefined = a?.autonomous ? { phase: null, plan: a.plan ?? null, checks: a.checks ?? [], notes: [] } : undefined;
          return [
            { id: newId(), role: "user" as const, text: t.user, ts: t.ts, files: filesOfTurn(t.response.options?.sources, c.turns[i - 1]?.response.options?.sources) },
            { id: newId(), role: "assistant" as const, text: t.response.response, result: { ...t.response, turn: t.idx }, stored: t.stored, ts: t.ts,
              rating: t.rating === 1 || t.rating === -1 ? t.rating : 0, steps: stepsFromTrace(a?.trace), meta },
          ];
        });
        const lastResult = c.turns.at(-1)?.response ?? null;
        inflight?.abort();
        set({ sessionId: id, messages, phase: lastResult ? "done" : "idle", stages: lastResult?.stages ?? null, last: lastResult, live: emptyLive(), draftSeed: null,
          conversationsNote: c.rejected > 0 ? `${c.rejected} stored message${c.rejected === 1 ? "" : "s"} failed their integrity check and were not loaded.` : null });
      } catch (e) {
        if (!quiet) set({ conversationsNote: errorText(e) });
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
    renameConversation: async (id, title) => {
      try {
        const r = await api.renameConversation(id, title);
        set((s) => ({ conversations: s.conversations.map((c) => (c.id === id ? { ...c, title: r.title } : c)) }));
      } catch (e) { set({ conversationsNote: errorText(e) }); }
    },
    exportConversation: async (id) => {
      try { return await api.exportConversation(id); } catch (e) { set({ conversationsNote: errorText(e) }); return null; }
    },
    rate: async (msgId, rating) => {
      const m = get().messages.find((x) => x.id === msgId);
      const turn = m?.result?.turn;
      if (!m || typeof turn !== "number") return;
      const next: -1 | 0 | 1 = m.rating === rating ? 0 : rating;
      const set1 = (v: -1 | 0 | 1 | undefined) => set((s) => ({ messages: s.messages.map((x) => (x.id === msgId ? { ...x, rating: v } : x)) }));
      set1(next);
      try { await api.rateAnswer(get().sessionId, turn, next); } catch { set1(m.rating); }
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
      set({ sessionId: newSession(), messages: [], phase: "idle", stages: null, last: null, live: emptyLive(), liveSteps: [], liveMeta: emptyMeta(), draftSeed: null, pendingFiles: [] });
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
      const r = await api.upload(file) as { chunks_ingested?: number; chunks_quarantined?: number; chunks_review_flagged?: number; chunks_total?: number; truncated?: boolean };
      const q = r.chunks_quarantined ?? 0, f = r.chunks_review_flagged ?? 0;
      const cut = r.truncated ? ` Only the first ${r.chunks_ingested} of ${r.chunks_total} parts were kept, so questions about the rest will not find it.` : "";
      set({ kbNote: { tone: q || f || r.truncated ? "hot" : "ok", text: `${r.chunks_ingested ?? 0} part${r.chunks_ingested === 1 ? "" : "s"} scored: ${(r.chunks_ingested ?? 0) - q - f} admitted, ${q} quarantined, ${f} held for review.${cut}` } });
    } catch (e) { set({ kbNote: { tone: "error", text: errorText(e) } }); }
    await get().refreshKb();
    set({ kbBusy: false });
  },
  removeDocument: async (source) => {
    if (get().kbBusy) return;
    set({ kbBusy: true, kbNote: null });
    try {
      const r = await api.deleteDocument(source);
      set((s) => ({ kbNote: { tone: "ok", text: `Deleted ${source} (${r.deleted} part${r.deleted === 1 ? "" : "s"}).` }, pendingFiles: s.pendingFiles.filter((f) => f.name !== source) }));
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
  partialize: (s) => ({ options: s.options, agentMode: s.agentMode, autonomous: s.autonomous, sessionId: s.sessionId }),
  merge: (persisted, current) => {
    const p = (persisted ?? {}) as { options?: unknown; agentMode?: unknown; autonomous?: unknown; sessionId?: unknown };
    // the id of the chat that was open, so a reload picks it up again (ChatPanel loads its messages)
    const sessionId = typeof p.sessionId === "string" && /^chat_[a-z0-9]{4,16}$/.test(p.sessionId) ? p.sessionId : current.sessionId;
    return { ...current, sessionId, options: sanitizeOptions(p.options, null), agentMode: p.agentMode === true, autonomous: p.autonomous === true };
  },
}));

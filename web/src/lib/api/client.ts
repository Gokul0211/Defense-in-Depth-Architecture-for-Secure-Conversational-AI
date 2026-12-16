import { SseParser } from "./sse";
import type { AgentEvent } from "@/lib/state/agent-steps";
import type { ChatConfig, ChatOptions, ChatResult, ConversationList, DemoList, StoredConversation, KbChunk, Health, SessionState, SessionSummary, StreamStage, ThreatEvent, Thresholds } from "./types";

export const API_URL = (process.env.NEXT_PUBLIC_DIDA_API_URL ?? "http://localhost:8080").replace(/\/$/, "");
export const WS_URL = API_URL.replace(/^http/, "ws") + "/ws/events";

export class ApiError extends Error {
  constructor(public status: number, message: string, public body?: unknown, /** Seconds the server asked the client to wait (Retry-After on a 429). */ public retryAfter?: number) { super(message); this.name = "ApiError"; }
}
export class TimeoutError extends Error {
  constructor(public ms: number) { super(`The backend did not answer within ${Math.round(ms / 1000)}s. The first request after a start can be slow while models load; try again.`); this.name = "TimeoutError"; }
}
export class OfflineError extends Error {
  constructor() { super(`Backend not reachable at ${API_URL}. Start it with python main.py.`); this.name = "OfflineError"; }
}

const retryAfterOf = (res: Response): number | undefined => { const n = Number(res.headers.get("Retry-After")); return Number.isFinite(n) && n > 0 ? Math.min(n, 3600) : undefined; };

type Opts = { method?: string; json?: unknown; form?: FormData; timeoutMs?: number; signal?: AbortSignal };

/** Optional shared key for the chat endpoints (DIDA_CHAT_API_KEY on the server). Anything in NEXT_PUBLIC_* ships in the
 *  browser bundle, so this is a speed bump for casual abuse, not a secret. */
const CHAT_KEY = process.env.NEXT_PUBLIC_DIDA_CHAT_KEY ?? "";

/** A random id this browser keeps, sent as X-DIDA-Profile. It scopes saved conversations and preferences to this browser;
 *  it is not a login (anyone who has the id can read what it owns). */
export function profileId(): string {
  try {
    let p = localStorage.getItem("dida-profile") ?? "";
    if (!/^[A-Za-z0-9_-]{8,64}$/.test(p)) {
      p = "p_" + (globalThis.crypto?.randomUUID?.().replace(/-/g, "") ?? Math.random().toString(36).slice(2) + Date.now().toString(36));
      localStorage.setItem("dida-profile", p);
    }
    return p;
  } catch { return ""; }              // storage blocked: the chat still works, it just is not remembered
}
const chatHeaders = (): Record<string, string> => {
  const h: Record<string, string> = {};
  if (CHAT_KEY) h["X-DIDA-Key"] = CHAT_KEY;
  const p = profileId();
  if (p) h["X-DIDA-Profile"] = p;
  return h;
};

export async function request<T>(path: string, opts: Opts = {}): Promise<T> {
  const ctrl = new AbortController();
  const ms = opts.timeoutMs ?? 60000;
  let timedOut = false;
  const timer = setTimeout(() => { timedOut = true; ctrl.abort(); }, ms);
  opts.signal?.addEventListener("abort", () => ctrl.abort());
  try {
    const res = await fetch(API_URL + path, {
      method: opts.method ?? (opts.json || opts.form ? "POST" : "GET"),
      headers: { ...(opts.json ? { "Content-Type": "application/json" } : {}), ...(path.startsWith("/sentinel/chat") || path.startsWith("/sentinel/rag/") ? chatHeaders() : {}) },
      body: opts.form ?? (opts.json ? JSON.stringify(opts.json) : undefined),
      signal: ctrl.signal,
    });
    const text = await res.text();
    let body: unknown = text;
    try { body = text ? JSON.parse(text) : null; } catch { /* keep text */ }
    if (!res.ok) {
      const detail = typeof body === "object" && body && "detail" in body ? String((body as { detail: unknown }).detail) : text || res.statusText;
      throw new ApiError(res.status, detail, body, retryAfterOf(res));
    }
    return body as T;
  } catch (e) {
    if (e instanceof ApiError) throw e;
    if (timedOut) throw new TimeoutError(ms);
    throw new OfflineError();
  } finally {
    clearTimeout(timer);
  }
}

export interface ChatStreamBody { content: string; session_id: string; replaces?: string; options?: ChatOptions; autonomous?: boolean }
export interface ChatStreamHandlers { onStage?: (s: StreamStage) => void; onDelta?: (text: string) => void; onAgent?: (ev: AgentEvent) => void }
/** No byte from the server for this long (it sends a keep-alive every 10 s) means the connection is dead. */
const STREAM_IDLE_MS = 45000;

/**
 * POST /sentinel/chat/stream and read its server-sent events. Resolves with the final result (the "done" frame),
 * calls `onStage` / `onDelta` as frames arrive, and rejects with ApiError for an HTTP error or an "error" frame.
 * Aborting `signal` rejects with the browser's AbortError (the caller treats that as the user pressing Stop).
 */
export async function chatStream(body: ChatStreamBody, h: ChatStreamHandlers = {}, signal?: AbortSignal, path = "/sentinel/chat/stream"): Promise<ChatResult> {
  const ctrl = new AbortController();
  signal?.addEventListener("abort", () => ctrl.abort());
  let idleTimedOut = false;
  let idle: ReturnType<typeof setTimeout> | undefined;
  const arm = () => { clearTimeout(idle); idle = setTimeout(() => { idleTimedOut = true; ctrl.abort(); }, STREAM_IDLE_MS); };
  try {
    arm();
    const res = await fetch(API_URL + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "text/event-stream", ...chatHeaders() },
      body: JSON.stringify(body),
      signal: ctrl.signal,
    });
    if (!res.ok || !res.body) {
      const text = await res.text();
      let detail = text || res.statusText;
      try { const j = JSON.parse(text); if (j && typeof j === "object" && "detail" in j) detail = String(j.detail); } catch { /* keep text */ }
      throw new ApiError(res.status, detail, undefined, retryAfterOf(res));
    }
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const parser = new SseParser();
    let result: ChatResult | null = null;
    for (;;) {
      const { done, value } = await reader.read();
      arm();
      if (done) break;
      for (const f of parser.push(decoder.decode(value, { stream: true }))) {
        if (f.event === "stage") h.onStage?.(f.data as StreamStage);
        else if (f.event === "delta") h.onDelta?.((f.data as { text: string }).text);
        else if (f.event === "agent") h.onAgent?.(f.data as AgentEvent);
        else if (f.event === "done") result = f.data as ChatResult;
        else if (f.event === "error") { const d = f.data as { status?: number; detail?: string }; throw new ApiError(d.status ?? 500, d.detail ?? "The server reported an error."); }
      }
    }
    if (!result) throw new ApiError(502, "The connection closed before the reply was complete. Try again.");
    return result;
  } catch (e) {
    if (e instanceof ApiError) throw e;
    if (idleTimedOut) throw new TimeoutError(STREAM_IDLE_MS);
    if (signal?.aborted) throw e;                 // Stop: let the caller see the AbortError
    throw new OfflineError();
  } finally {
    clearTimeout(idle);
  }
}

export const api = {
  health: () => request<Health>("/health", { timeoutMs: 4000 }),
  thresholds: () => request<Thresholds>("/sentinel/config/thresholds"),
  demos: () => request<DemoList>("/sentinel/demo"),
  runDemo: (id: string) => request<{ status: string; scenario: string; name: string; session_id: string; layers: string[] }>(`/sentinel/demo/${encodeURIComponent(id)}`, { method: "POST" }),
  reset: () => request<{ status: string }>("/sentinel/reset", { method: "POST" }),
  events: (limit = 200) => request<ThreatEvent[]>(`/sentinel/events?limit=${limit}`),
  sessions: () => request<SessionSummary[]>("/sentinel/sessions"),
  session: (id: string) => request<SessionState>(`/sentinel/sessions/${encodeURIComponent(id)}/events`),
  l1Scan: (text: string, harmHead = true) => request<Record<string, unknown>>("/sentinel/l1/scan", { json: { text, harm_head: harmHead } }),
  ingest: (text: string, source = "playground") => request<Record<string, unknown>>("/sentinel/rag/ingest", { json: { text, source } }),
  ragChunks: () => request<{ chunks: KbChunk[] }>("/sentinel/rag/chunks"),
  deleteDocument: (source: string) => request<{ success: boolean; deleted: number }>("/sentinel/rag/delete", { json: { source } }),
  tamper: (id: string) => request<{ success: boolean; message: string }>(`/sentinel/rag/tamper/${encodeURIComponent(id)}`, { method: "POST" }),
  upload: (file: File) => { const f = new FormData(); f.append("file", file); return request<Record<string, unknown>>("/sentinel/rag/upload", { form: f }); },
  toolCall: (body: Record<string, unknown>) => request<Record<string, unknown>>("/sentinel/agent/tool_call", { json: body }),
  toolResponse: (response: string, session_id?: string) => request<Record<string, unknown>>("/sentinel/agent/tool_response", { json: { response, session_id } }),
  outputScan: (response: string, system_prompt = "", session_id?: string) => request<Record<string, unknown>>("/sentinel/output/scan", { json: { response, system_prompt, session_id } }),
  chatConfig: () => request<ChatConfig>("/sentinel/chat/config", { timeoutMs: 6000 }),
  chatTools: () => request<{ tools: { name: string; description: string; capability: string }[]; mediated: boolean; budget?: { steps: number; tool_calls: number; seconds: number } }>("/sentinel/chat/tools", { timeoutMs: 6000 }),
  agentDecision: (run_id: string, call_id: string, approve: boolean, remember = false) =>
    request<{ recorded: boolean; approved: boolean; remembered_host?: string }>("/sentinel/chat/agent/decision", { method: "POST", json: { run_id, call_id, approve, ...(remember ? { remember: true } : {}) }, timeoutMs: 8000 }),
  conversations: (q = "") => request<ConversationList>(`/sentinel/chat/conversations${q.trim() ? `?q=${encodeURIComponent(q.trim())}` : ""}`, { timeoutMs: 8000 }),
  renameConversation: (id: string, title: string) => request<{ id: string; title: string }>(`/sentinel/chat/conversations/${encodeURIComponent(id)}`, { method: "PUT", json: { title }, timeoutMs: 8000 }),
  exportConversation: (id: string) => request<string>(`/sentinel/chat/conversations/${encodeURIComponent(id)}/export`, { timeoutMs: 8000 }),
  rateAnswer: (id: string, turn: number, rating: -1 | 0 | 1) => request<{ turn: number; rating: number }>(`/sentinel/chat/conversations/${encodeURIComponent(id)}/feedback`, { method: "PUT", json: { turn, rating }, timeoutMs: 8000 }),
  conversation: (id: string) => request<StoredConversation>(`/sentinel/chat/conversations/${encodeURIComponent(id)}`, { timeoutMs: 8000 }),
  deleteConversation: (id: string) => request<{ deleted: string }>(`/sentinel/chat/conversations/${encodeURIComponent(id)}`, { method: "DELETE", timeoutMs: 8000 }),
  preferences: () => request<{ text: string; max_chars: number }>("/sentinel/chat/preferences", { timeoutMs: 8000 }),
  setPreferences: (text: string) => request<{ text: string; max_chars: number }>("/sentinel/chat/preferences", { method: "PUT", json: { text }, timeoutMs: 15000 }),
  chat: (message: string, session_id?: string) => request<ChatResult>("/sentinel/chat", { json: { content: message, session_id }, timeoutMs: 60000 }),
  scanImage: (file: File) => { const f = new FormData(); f.append("file", file); return request<Record<string, unknown>>("/sentinel/l1/scan-image", { form: f }); },
};

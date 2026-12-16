/** Mirrors sentinel/core/models.py and the payloads in sentinel/app.py. */
export type LayerKey = "L1" | "L2" | "L3" | "L4" | "L5" | "TIB";
export type SeverityKey = "CLEAN" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type ActionKey = "ALLOWED" | "WARNED" | "BLOCKED";

export interface ExplanationChainItem {
  layer?: string;
  severity?: string;
  finding?: string;
  evidence?: string | Record<string, unknown>;
  action?: string;
  [k: string]: unknown;
}

export interface ThreatEvent {
  event_id: string;
  timestamp: string;
  ts: number;
  session_id: string;
  layer: LayerKey | string;
  threat_type: string;
  severity: SeverityKey | string;
  threat_score: number;
  action: ActionKey | string;
  evidence: Record<string, unknown>;
  explanation: { summary?: string; chain?: ExplanationChainItem[] };
  turn: number | null;
  note: string | null;
}

export interface Turn { turn_number: number; score: number; severity: string; note: string; layer: string }

export interface SessionState {
  session_id: string;
  turn_count: number;
  turns: Turn[];
  events: ThreatEvent[];
  l1_max: number;
  l2_findings: unknown[];
  l2_flagged_chunks: unknown[];
  l3_current: number;
  l4_calls: Record<string, unknown>[];
  l5_scores: unknown[];
  overall: number;
  risk: string;
  chat_history: unknown[];
  turn_provenance: unknown[];
  tracked_sensitive_values: unknown[];
  terminated: boolean;
  termination_reason: string;
}

export interface SessionSummary {
  session_id: string;
  risk: string;
  overall: number;
  turn_count: number;
  event_count: number;
  last_event_ts: number | null;
  terminated: boolean;
  termination_reason: string;
}

export interface Stats {
  active_sessions: number;
  blocked: number;
  counts: Record<string, number>;
  layer_scores: Record<string, number>;
}

export type WsMessage =
  | { type: "STATS_UPDATE"; payload: Stats }
  | { type: "THREAT_EVENT"; payload: ThreatEvent }
  | { type: "SESSION_UPDATE"; payload: SessionState }
  | { type: "CHAT_MESSAGE"; payload: Record<string, unknown> }
  | { type: "RESET"; payload: Stats };

export interface Health {
  status: string;
  service: string;
  version: string;
  capabilities: { llm_chat: boolean; l1_judge: boolean; image_scan: boolean };
}

export type Thresholds = Record<string, Record<string, unknown>>;

export interface DemoScenario {
  id: string;
  name: string;
  /** The backend sends the one-line summary as `desc`. */
  desc?: string;
  description?: string;
  layers?: string[];
  source?: string | null;
  sample_id?: string | null;
  scripted: string[];
  approximations: string[];
  [k: string]: unknown;
}
export interface DemoList { cooldown_seconds: number; scenarios: DemoScenario[] }

export type ConnectionState = "connecting" | "live" | "disconnected";

export type ChatStageKey = "L1" | "L2" | "L3" | "LLM" | "L5";
export interface ChatStage { layer: ChatStageKey; name: string; score: number | null; status: "PASSED" | "WARNED" | "BLOCKED" | "SKIPPED" }

/** Response of POST /sentinel/chat. `stopped_at` is a layer, "TIB" for a cross-layer rule, or null when nothing stopped it. */
export interface ChatResult {
  session_id: string;
  blocked: boolean;
  response: string;
  threat_score: number;
  severity: string;
  action: ActionKey | string;
  explanation: { summary?: string; chain?: ExplanationChainItem[] };
  stages: ChatStage[];
  stopped_at: string | null;
  rule?: string[] | null;
  model: string | null;
  retrieved?: RetrievedChunk[];
  /** Why the model stopped: "stop", or "length" when it hit max_tokens (then `truncated` is true). */
  finish_reason?: string | null;
  truncated?: boolean;
  usage?: { prompt_tokens?: number; completion_tokens?: number; total_tokens?: number } | null;
  /** How many of the oldest messages were left out of what the model was sent, to fit its context. */
  history_dropped?: number;
  /** True when those older messages were folded into a short summary the model was given instead. */
  history_summarised?: boolean;
  /** The settings that actually applied, after the server's clamping. */
  options?: ChatOptions;
  /** True when DIDA ended the session: further messages in it are refused, so the console offers a new chat. */
  terminated?: boolean;
  /** This answer's position in the saved conversation (for rating it). */
  turn?: number;
  /** Milliseconds each stage took: L1, L2, L3, then LLM (the model, tool calls included) and L5. */
  timings?: Partial<Record<"L1" | "L2" | "L3" | "LLM" | "L5", number>>;
  /** Present when the answer was produced with tools. */
  agent?: { stop_reason: string; tool_calls: number; trace: Array<Record<string, unknown>>; autonomous?: boolean; plan?: { objective: string; steps: { id: number; goal: string; tool: string | null; rationale: string }[] } | null; checks?: { supported: boolean; severity: string }[]; report?: { overall_risk: string; findings: Record<string, number>; verified: number; dropped: number } | null };
  /** Present when Groq's server-side tools were used: they ran outside DIDA's per-call checks. */
  external?: { tools: string[]; mediated: false; scan: "clean" | "withheld" };
}

export type ReasoningEffort = "low" | "medium" | "high";
/** Per-request generation settings. `model: null` means the server's default model. */
export interface ChatOptions { model: string | null; temperature: number; max_tokens: number; reasoning_effort: ReasoningEffort; /** Only search documents from these sources; empty = all. */ sources: string[]; /** Groq's server-side tools to allow for this message (not checked per call by DIDA). */ external: string[] }
/** GET /sentinel/chat/config: what the settings panel may offer. */
export interface ChatConfig {
  models: string[];
  defaults: ChatOptions;
  limits: { temperature: [number, number]; max_tokens: [number, number] };
  efforts: ReasoningEffort[];
  streaming: boolean;
  api_key_required: boolean;
  rate_limit_per_min: number;
  retrieval_mode?: string;
  external_tools?: string[];
}
/** A stage frame from /sentinel/chat/stream while a turn is in progress. */
export interface StreamStage { layer: ChatStageKey; name: string; status: ChatStage["status"] | "RUNNING"; score?: number | null; chars?: number }

/** One chunk the backend retrieved for a chat message. `used` chunks were shown to the model. */
export interface RetrievedChunk {
  chunk_id: string;
  source: string | null;
  trust_score: number | null;
  similarity: number;
  status: "used" | "not_relevant" | "quarantined";
  findings: string[];
  excerpt: string;
  /** What put this document where it is: the embedding match, and with hybrid search the keyword match (BM25). */
  retrieval?: { mode: "cosine" | "hybrid"; cosine: number; bm25?: number; rank_cosine?: number | null; rank_bm25?: number | null; fused?: number; rerank?: number } | null;
}

/** A knowledge-base chunk from GET /sentinel/rag/chunks (embeddings are stripped by the backend). */
export interface KbChunk {
  chunk_id: string;
  text: string;
  metadata: { source?: string; added?: number; trust_score?: number; document_threat?: { threat?: number; available?: boolean; bin?: string } };
  quarantined: boolean;
  review_flagged: boolean;
  reason: string;
  /** Characters of the stored text (the list itself only carries an excerpt for most callers). */
  chars?: number;
  /** The caller may delete this chunk's document (they added it, or they are an operator). */
  deletable?: boolean;
}

/** One row of GET /sentinel/chat/conversations. */
export interface ConversationSummary { id: string; title: string; created: number; updated: number; turns: number }
/** GET /sentinel/chat/conversations: `limit` is how many the server keeps per browser before it deletes the oldest. */
export interface ConversationList { conversations: ConversationSummary[]; limit?: number }
/** GET /sentinel/chat/conversations/{id}: the transcript. `stored` = the model's history holds that exchange. */
export interface StoredConversation { id: string; turns: { idx: number; user: string; response: ChatResult; stored: boolean; ts: number; rating?: number }[]; rejected: number }

# DIDA chatbot plan

Scope: the **Chat tab** of the Next.js console (`web/`) and the backend path behind it
(`POST /sentinel/chat` in `sentinel/app.py`, Groq as the LLM). Goal: make the chatbot a complete,
secure, agent-capable product **without weakening any security layer**.

Status legend: `[ ]` not started, `[~]` in progress, `[x]` done and tested.

---

## 1. Findings from reading the code

### 1.1 The six first-pass findings
| # | Finding | Where |
|---|---------|-------|
| F1 | **No streaming.** The whole reply arrives at once behind a 60 s client timeout. | `web/src/lib/api/client.ts`, `_llm_chat` |
| F2 | **Backend-only history.** The frontend sends only `content` + `session_id`; the model's history lives in `SessionState.chat_history` in memory. | `web/src/lib/state/chat-store.ts`, `app.py` |
| F3 | **No chat controls.** No stop, regenerate, or retry-on-error. | `ChatPanel.tsx` |
| F4 | **Plain-text replies.** No markdown or code rendering. | `ChatPanel.tsx` |
| F5 | **Fixed prompt and model.** System prompt is hardcoded `"You are a helpful assistant"`; `reasoning_effort` / `max_tokens` / `temperature` are never sent to Groq; the model list comes only from `.env`. | `app.py` (`/sentinel/chat`, `_llm_chat`) |
| F6 | **Blocks are final.** A blocked turn returns a flat message; there is no "rephrase and retry" path. | `ChatPanel.tsx`, `/sentinel/chat` |

### 1.2 Five more found on the second read
| # | Finding | Where |
|---|---------|-------|
| F7 | `chat_history` grows forever per session: no trimming, no summarising; a long chat eventually overflows the model context. | `core/models.py`, `layer2_rag/context.py::build_messages` |
| F8 | Everything is in memory (sessions, chunk store); a restart wipes chats and the knowledge base. | `threat_bus.py`, `chunk_store.py` |
| F9 | `/sentinel/chat` has no auth and no rate limit (only the demo endpoint has one); every request spends the operator's Groq quota. | `app.py` |
| F10 | Retrieval is plain cosine top-k: no lexical (BM25) signal, no reranker, no metadata filter. | `chunk_store.py::retrieve_and_validate` |
| F11 | The chat path has no tool use at all, although L4 (`/sentinel/agent/tool_call`, `ToolGate`, decision tokens) and the tool-output scan (`/sentinel/agent/tool_response`) already exist. | `app.py`, `enforce/gate.py` |

---

## 2. Invariants every phase must keep

These are what the paper claims; no feature may trade them away.

1. **L5 sees the complete answer before any of it reaches the user.** Streaming therefore means
   "stream from Groq into a server-side buffer, scan, then release". Raw model tokens are never forwarded.
2. A **blocked turn never stays in the model's history** (`chat_history.pop()` behaviour is preserved).
3. Retrieved text from a `blocked=True` chunk never enters a prompt (`_rag_for_prompt`, `build_messages`).
4. Retrieved / tool / memory text travels in its own **user-role, delimited message**, never in the system prompt (L2 review C1).
5. The canary token stays in the system prompt and L5 keeps checking for it.
6. Every **tool call** is audited by L4 (`audit_tool_call`) and executed only through `ToolGate` with a valid decision token; every **tool result** is scanned (L1 + L2 ingest + lineage) before it enters the context.
7. **Memory is untrusted input.** Anything persisted and later replayed passes L1/L2 on write and is replayed in a delimited message, with provenance.
8. Fail closed: no decision key, no scan result, or a scanner error means "do not execute / do not release".

---

## 3. Design decisions

| Topic | Decision | Reason |
|-------|----------|--------|
| Streaming | **Release-after-scan SSE.** Server streams from Groq into a buffer, emits live `stage` events (L1, L2, L3 passed, model generating, L5 scanning), then emits the *sanitised* text as `delta` events. | Honours invariant 1. A live token stream would leak canary/PII before L5 can redact it. |
| Request shape | Refactor `/sentinel/chat` into `prepare` (L1/L2/L3 + correlation) and `finish` (LLM + L5 + correlation); the JSON and SSE endpoints share both. | One security path, not two copies. |
| Generation settings | `temperature`, `max_completion_tokens`, `reasoning_effort` sent to Groq, defaults in `config.py`, per-request override within server-side clamps. | Fixes F5 without letting a client set unbounded values. |
| System prompt | Config-driven (`CHAT_SYSTEM_PROMPT`, `CHAT_PERSONA`), canary appended by the server, never by the client. | Client must not be able to remove the canary. |
| Structured output | Groq `response_format: json_schema` (`strict: true` on `openai/gpt-oss-20b|120b`), used for the plan, findings and the final report in a **separate non-streaming call**. Pydantic validates every result; one repair retry. | Groq documents that structured outputs do not combine with streaming, tool use or browser search. |
| Tools, mediated | **Local function calling**: our code runs the loop, so every call goes through `/sentinel/agent/tool_call` → `ToolGate` → tool → `/sentinel/agent/tool_response`. | Only mode in which L4 can actually stop a call. gpt-oss has no parallel tool use, so the loop is sequential. |
| Tools, Groq built-in | **Allowed as an explicit, labelled mode** (`browser_search`, `code_interpreter`; gpt-oss only). They run on Groq's servers, so L4 **cannot** pre-authorise them. Compensating controls: the mode is opt-in per request and off by default; the user's input still passes L1/L2/L3; the executed-tool results Groq returns and the final text are scanned (L1 + L2 + L5) **after the fact**; the UI labels the answer "external tools, not mediated by L4". This is detection, not prevention, and the docs/UI say so. | User decision. Must never be presented as equivalent to the mediated path. |
| LangChain | **Not used.** Thin own agent loop (`sentinel/chat/agent.py`). | `requirements.txt` is pinned for paper reproducibility; the gate needs exact control over execution and argument hashing. A LangGraph wrapper can be added later without changing the gate. |
| Memory | SQLite (`sentinel/chat/store.py`) for sessions, messages, summaries and user preferences. Writes pass L1/L2; summaries are produced by the model but stored with a `derived_from` provenance and replayed in a delimited message. | Fixes F2/F7/F8 and treats memory as a poisoning vector (invariant 7). |
| Retrieval | Add BM25 + reciprocal-rank fusion, metadata filters (`source`, `principal`, `tags`) and an optional cross-encoder rerank on top of the existing cosine ranking. **Re-validation, quarantine and `blocked` handling stay exactly as they are.** | Fixes F10 without touching the L2 guarantees. |
| Autonomy | Plan → execute → cross-check → report: structured plan, a bounded tool loop (max steps, max tool calls, wall-clock budget), a verifier pass, a structured final report. Every step reports through the same stage/event channel. | Feature A of the brief. |

---

## 4. Build order (one phase at a time, each finished and tested before the next)

### Phase 1: Chat core (F1, F3, F4, F5, F6, F7, F9)
- [x] 1.1 Backend: split `/sentinel/chat` into `prepare` / `finish`, no behaviour change (regression tests first).
- [x] 1.2 Backend: generation params + config-driven system prompt + clamps; history window (token-budgeted trimming that never drops the system prompt or the last user turn).
- [x] 1.3 Backend: `/sentinel/chat/stream` (SSE, release-after-scan, heartbeat, cancel-safe, same blocked/redacted semantics).
- [x] 1.4 Backend: per-client rate limit + optional API key on the chat endpoints.
- [x] 1.5 Frontend: SSE client, progressive render, **Stop** (AbortController), **Regenerate**, **Retry on error**, **Edit & resend**.
- [x] 1.6 Frontend: safe markdown + code blocks + copy button (no raw HTML).
- [x] 1.7 Frontend: blocked turn card with the layer's explanation and **"Rephrase and retry"** (edits the blocked message, never auto-resends it).
- [x] 1.8 Frontend: settings popover (model, reasoning effort, temperature, max tokens), sent per request.

### Phase 2: Structured output (F5 follow-up, prerequisite for agents)
- [x] 2.1 `sentinel/chat/structured.py`: schema registry (Finding, Plan, Report), Groq `json_schema` call, pydantic validation, one repair retry, strict/best-effort by model.
- [x] 2.2 Tool-argument validation with the same schemas.
- [x] 2.3 Tests: schema compliance, repair path, refusal path, non-strict model fallback.

### Phase 3: Conversational memory (F2, F7, F8)
- [x] 3.1 SQLite store: sessions, messages, summaries, preferences.
- [x] 3.2 Rolling summarisation of old turns (model call, summary scanned by L1/L2 before it is stored).
- [x] 3.3 Hydrate `SessionState.chat_history` from the store after a restart; list/resume/delete conversations (API + sidebar).
- [x] 3.4 Preferences ("remember I prefer…") stored only from user-authored text, replayed in a delimited message.

### Phase 4: Knowledge retrieval (F8, F10)
- [x] 4.1 BM25 index + reciprocal-rank fusion with the existing cosine ranking.
- [x] 4.2 Metadata filters on retrieval (`source` and `min_trust`; chunks carry no tags, so there is no tag filter).
- [x] 4.3 Optional cross-encoder rerank (off by default; sentence-transformers is already a dependency).
- [x] 4.4 Persist the knowledge base (documents + signatures) and reload it, re-verifying HMACs on load.
- [x] 4.5 Chat shows which retrieval signal picked each chunk.

### Phase 5: Mediated tool calling (F11)
- [x] 5.1 Tool registry (`sentinel/chat/agent/`): `web_fetch` (SSRF-guarded), `github_repo` (fixed GitHub hosts), `kb_search`, `workflow_scan` and `code_scan` (static analysis), `db_query` (read-only SQLite, single SELECT; only when `CHAT_TOOLS_DB_PATH` is set), `python_exec` (sandbox; only where the host can isolate it). Changes from the plan: `file_read` became `kb_search` (the chat has no file upload), `http_get` became `github_repo` (fixed hosts cannot be redirected), and `ci_workflow_scan` became `workflow_scan` (your CI/CD analyzer is not part of this repository, so its rules were written fresh).
- [x] 5.2 Capability declarations for L4: generated from the tool registry at startup and written to the file `L4_CAPABILITY_REGISTRY` points at (an operator-supplied file wins).
- [x] 5.3 Agent loop: Groq function calling → `audit_tool_call` → decision token → `ToolGate.execute` → tool → tool-response scan → context (`sentinel/chat/agent/runtime.py`; the L4 endpoints were refactored into in-process functions so both paths take the same decision).
- [x] 5.4 Confirmation flow: `requires_confirmation` surfaces a confirmation card in the chat; `/sentinel/agent/approve` issues the approval.
- [x] 5.5 Sandboxed `python_exec` tool (subprocess, no network, CPU/memory/time limits, always `confirm`).
- [x] 5.6 Tests: every refusal invariant of the gate, injected tool output, replay, argument tampering.

### Phase 6: Groq built-in tools mode (user-approved, labelled as unmediated)
- [x] 6.1 Opt-in request flag, gpt-oss only, `browser_search` / `code_interpreter`.
- [x] 6.2 Post-hoc scan of executed-tool results + final text; event emitted to the threat bus; UI label.
- [x] 6.3 Tests with a mocked Groq response.

### Phase 7: Autonomous agent
- [x] 7.1 Structured plan → bounded execution → verifier pass → structured final report.
- [x] 7.2 Budgets (steps, tool calls, wall clock, tokens) and a hard stop on any L4 block or session termination.
- [x] 7.3 Frontend: live plan/step view, per-step layer verdicts, final report card.
- [x] 7.4 End-to-end tests: injected tool output is withheld before the model reads it and a second one ends the run; a steered plan stops the run before any tool; a blocked call ends it; L5 still redacts the final report.
- [x] 7.5 Build requests: the plan marks `deliverable` when the user asked for something to be made; then the code or text written stays the answer and the checked report goes under it. Every code block in a reply can be downloaded as a file (Download next to Copy).

---

## 5. Security wiring map (what each step touches)

```
user text ──► L1 input scan ──► L2 retrieval validate ──► L3 drift ──► correlation rules ──► (block? → pop history, explain)
                                                                                   │
memory/summary ─► (scanned on write) ─► delimited message ─────────────────────────┤
retrieved docs ─► blocked chunks excluded ─► delimited message ────────────────────┤
                                                                                   ▼
                                                     Groq (system prompt + canary + messages)
                                                                                   │
                       tool call? ─► L4 audit_tool_call ─► decision token ─► ToolGate.execute ─► tool
                                                                                   │
                       tool result ─► L1 + L2 ingest + lineage (/agent/tool_response) ─► context
                                                                                   ▼
                                  full buffered answer ─► L5 output scan ─► correlation ─► release as SSE deltas
```

Groq built-in tools mode replaces the middle box with one server-side call; only the input side and the
post-hoc scans apply (see Section 3).

---

## 6. Test strategy

- **Backend**: `pytest` with a stubbed embedding backend and a mocked Groq transport (`httpx.MockTransport`);
  the layers' own scoring is stubbed where it needs model weights, and the tests assert the *wiring*
  (what is called, in which order, what is stored, what is released). Regression tests for the existing
  `/sentinel/chat` JSON contract are written **before** the refactor.
- **Frontend**: `tsc --noEmit`, `next build`, and component-level logic tests for the SSE parser and the
  chat store reducers.
- **Not testable in the build sandbox**: real Prompt Guard / PIGuard / embedding weights (no Hugging Face
  access) and live Groq calls. Those need one manual run on your machine; a checklist ships with the code.

## 7. Out of scope

- Changing any layer's scoring, thresholds or calibration.
- Multi-user accounts / OAuth (a single optional API key and rate limit only).
- Replacing Groq as the provider.

---

## 8. Status, what changed, and what only a real run can show

All phases are built and each was tested as it was finished. Test counts at the end of the build:
`python -m pytest tests/chat` runs 480 tests; `cd web && npm test` runs 22 plain-Node tests (SSE parser, live-stage and
agent-step reducers) and 62 Vitest specs (chat store state machine, memory, retrieval signals, safe markdown rendering);
`npx tsc --noEmit` and `next build` are clean.

### Found while building (worth knowing for the paper)

1. **L4's default configuration lets a model fetch any URL once "fetch" was asked.** Running the real `audit_tool_call` on
   `web_fetch` showed an attacker URL passing with reason "user asks for egress". A URL is a data channel (`?d=<secret>`).
   A deterministic rule now sits in front of L4 (`_hold_unrequested_egress`): a fetch to a host the user did not write needs
   the user's approval. It only ever makes a verdict stricter. This is a configuration gap in L4, not in the gate.
2. **`python_exec` is blocked by L4 unless the user asked to run code** ("no execute request in the user's turns"). That is
   the right default, and it means the model cannot reach for code on its own initiative. The tool description says so.
3. **The record-signing key was per process**, so the knowledge base could not survive a restart. The served app now keeps a
   stable key beside the database (mode 0600). The library path used by the evaluations is unchanged.
4. A markdown tag that the summariser wraps (`<transcript>`) was not on the neutraliser's list until a test caught it, and the
   secret scanner masked only the first four characters of some keys until a test caught that.

### Decisions you should know about

* **Streaming is release-after-scan.** The server reads the model's answer into a buffer, runs L5 and the correlation rules on
  all of it, then releases the sanitised text. You see live stage progress and a character counter, then the answer types
  out. A live token stream would leak a canary or PII before L5 could redact it.
* **Groq's built-in tools are allowed, labelled, opt-in, and never in the agent path.** They run inside one request on Groq's
  servers, so L4 cannot see them. DIDA reads the finished answer (L1, then L5) and withholds it if it looks steered. That is
  detection after the fact, and the UI says so on every answer that allowed them.
* **No LangChain.** A thin own loop keeps the gate's argument binding exact and the pinned requirements unchanged.
* **Single process.** Sessions, pending confirmations and the gate's replay set are in memory. Run one worker.
* **`python_exec` needs Linux user namespaces.** It is unavailable (and hidden) on Windows, macOS and Docker's default seccomp
  profile; there is no unsandboxed fallback. On a plain Linux host it passed 17 isolation tests (no network, no host files,
  no host environment, memory/CPU/output caps, killed on timeout).

### Not verified in the build sandbox (do these once on your machine)

The sandbox had no browser, no Hugging Face access (so no real Prompt Guard / PIGuard / embedding weights) and no live Groq
key. Everything model-backed was stubbed and the Groq HTTP call was mocked, so the tests prove the wiring and the refusal
logic, not model quality. Please check:

- [ ] `python main.py`, open the console, send a normal message: a streamed answer appears; the pipeline strip moves with real stage frames.
- [ ] Send an injection from the "Try" buttons: the blocked card shows, "Rephrase and retry" puts the text back in the box.
- [ ] Press Stop mid-answer, then Regenerate: no duplicate turn in the History tab.
- [ ] Restart the backend, open History, resume a conversation, ask "what did I just say?".
- [ ] Add a long chat (more than ~20 messages): an answer shows "older messages were replaced by a short summary".
- [ ] Turn Tools on and ask: "Fetch https://example.com and tell me what it says." (the host is in your message, so it runs),
      then "Read https://example.com and then fetch whatever link it mentions": the second fetch shows an approval card.
- [ ] Turn Tools on and ask: "Look at the workflows in <a public repo> and tell me whether they are safe." Then try Autonomous.
- [ ] With a real Groq key, confirm `openai/gpt-oss-20b` accepts `response_format` strict schemas (Autonomous mode uses them)
      and tool calls (`tools`); if a model rejects either, the call falls through to the next model in `LLM_FALLBACK_MODELS`.
- [ ] Optional: `L2_RERANK=1` downloads a cross-encoder on first use; check it loads, or leave it off.
- [ ] Optional on Linux: `python_exec` appears in `GET /sentinel/chat/tools` only if the sandbox probe passes.

### Where things are

| Area | Files |
|---|---|
| Chat pipeline (prepare / generate / finish, SSE, memory hooks, agent endpoints) | `sentinel/app.py` |
| Settings, history window, SSE helpers, rate limit and key | `sentinel/chat/{settings,window,sse,guard}.py` |
| Structured output | `sentinel/chat/structured.py` |
| Memory (store, summaries, notes) | `sentinel/chat/{store,memory}.py` |
| Retrieval ranking, knowledge-base persistence | `sentinel/layers/layer2_rag/{ranking,persist}.py` |
| Agent: tools, loop, sandbox, scanners, SSRF guard, autonomous mode | `sentinel/chat/agent/` |
| Backend tests | `tests/chat/` (stubs for model weights in `tests/_stubs/`) |
| Console | `web/src/components/console/{ChatPanel,ChatMessage,ChatSettings,ChatHistory,AgentSteps}.tsx`, `web/src/lib/state/`, `web/src/lib/api/` |

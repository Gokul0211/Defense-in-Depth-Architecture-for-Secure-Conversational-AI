import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ChatResult, ChatStage } from "@/lib/api/types";

vi.mock("@/lib/api/client", async (orig) => {
  const real = await orig<typeof import("@/lib/api/client")>();
  return { ...real, chatStream: vi.fn(), api: { ...real.api, chatConfig: vi.fn() } };
});

import { ApiError, api, chatStream } from "@/lib/api/client";
import { DEFAULT_OPTIONS, isStored, sanitizeOptions, useChat } from "./chat-store";

const stream = vi.mocked(chatStream);
type Handlers = Parameters<typeof chatStream>[1];

const ST = (llm: ChatStage["status"]): ChatStage[] => [
  { layer: "L1", name: "Input", score: 0, status: "PASSED" }, { layer: "L2", name: "Documents", score: 0, status: "PASSED" },
  { layer: "L3", name: "Conversation", score: 0, status: "PASSED" }, { layer: "LLM", name: "Model", score: null, status: llm },
  { layer: "L5", name: "Output", score: llm === "PASSED" ? 0 : null, status: llm === "PASSED" ? "PASSED" : "SKIPPED" },
];
const answer = (text: string, over: Partial<ChatResult> = {}): ChatResult => ({
  session_id: "s", blocked: false, response: text, threat_score: 0, severity: "NONE", action: "ALLOWED", explanation: {},
  stages: ST("PASSED"), stopped_at: null, model: "m", ...over });
const inputBlock = (): ChatResult => answer("I can't help with that.", { blocked: true, action: "BLOCKED", stopped_at: "L1", model: null, stages: ST("SKIPPED") });
const abortErr = () => new DOMException("aborted", "AbortError");
/** A request that never answers until it is aborted (the user's Stop). */
const hang = (deltas: string[] = []) => (_b: unknown, h?: Handlers, signal?: AbortSignal) => new Promise<ChatResult>((_res, rej) => {
  deltas.forEach((d) => h?.onDelta?.(d));
  signal?.addEventListener("abort", () => rej(abortErr()));
});

const reset = () => { useChat.getState().newChat(); useChat.setState({ options: DEFAULT_OPTIONS, config: null, draftSeed: null }); };
beforeEach(() => { stream.mockReset(); reset(); });
const state = () => useChat.getState();
const texts = () => state().messages.map((m) => `${m.role[0]}:${m.text}`);

describe("send", () => {
  it("posts the text, the session id and the options, then stores the answer", async () => {
    stream.mockResolvedValueOnce(answer("hello"));
    await state().send("  hi there  ");
    const [body] = stream.mock.calls[0];
    expect(body).toMatchObject({ content: "hi there", session_id: state().sessionId, options: DEFAULT_OPTIONS });
    expect(body.replaces).toBeUndefined();
    expect(texts()).toEqual(["u:hi there", "a:hello"]);
    expect(state().phase).toBe("done");
    expect(state().messages[1]).toMatchObject({ stored: true, fresh: true });
  });

  it("ignores empty text and a second send while one is running", async () => {
    stream.mockImplementationOnce(hang());
    const first = state().send("one");
    await state().send("two");
    await state().send("   ");
    expect(stream).toHaveBeenCalledTimes(1);
    state().stop();
    await first;
  });

  it("an input-side block is not stored on the server and is not typed out", async () => {
    stream.mockResolvedValueOnce(inputBlock());
    await state().send("attack");
    expect(state().messages[1]).toMatchObject({ stored: false, fresh: false });
    expect(isStored(inputBlock())).toBe(false);
  });

  it("folds stage and delta frames into live progress and one streaming message", async () => {
    let seen: { live: unknown; msgs: number } | null = null;
    stream.mockImplementationOnce(async (_b, h) => {
      h?.onStage?.({ layer: "L1", name: "Input", status: "PASSED" });
      h?.onStage?.({ layer: "LLM", name: "Model", status: "RUNNING", chars: 42 });
      h?.onDelta?.("Hel"); h?.onDelta?.("lo");
      seen = { live: JSON.parse(JSON.stringify(state().live)), msgs: state().messages.length };
      return answer("Hello");
    });
    await state().send("hi");
    expect(seen).toEqual({ live: { done: { L1: "PASSED" }, active: "LLM", chars: 42 }, msgs: 2 });
    expect(state().messages).toHaveLength(2);                          // the streaming bubble became the final one
    expect(state().messages[1]).toMatchObject({ text: "Hello", result: { response: "Hello" } });
    expect(state().messages[1].streaming).toBeUndefined();
    expect(state().live).toEqual({ done: {}, active: null, chars: 0 });
  });
});

describe("errors", () => {
  it("shows an error bubble that is never stored, and clears the strip", async () => {
    stream.mockRejectedValueOnce(new ApiError(503, "LLM Backend Service unavailable"));
    await state().send("hi");
    expect(state().messages[1]).toMatchObject({ error: true, stored: false });
    expect(state().messages[1].text).toContain("HTTP 503");
    expect(state().phase).toBe("idle");
  });

  it("explains 429 and 401", async () => {
    stream.mockRejectedValueOnce(new ApiError(429, "Too many requests."));
    await state().send("a");
    expect(state().messages.at(-1)!.text).toContain("429");
    stream.mockRejectedValueOnce(new ApiError(401, "A valid X-DIDA-Key header is required."));
    await state().regenerate();
    expect(state().messages.at(-1)!.text).toContain("NEXT_PUBLIC_DIDA_CHAT_KEY");
  });

  it("retry after an error sends no `replaces` (the server already dropped the turn)", async () => {
    stream.mockRejectedValueOnce(new ApiError(503, "down"));
    await state().send("hi");
    stream.mockResolvedValueOnce(answer("ok"));
    await state().regenerate();
    expect(stream.mock.calls[1][0].replaces).toBeUndefined();
    expect(texts()).toEqual(["u:hi", "a:ok"]);
  });

  it("an error after text was released keeps `stored` so the retry replaces instead of duplicating", async () => {
    stream.mockImplementationOnce(async (_b, h) => { h?.onDelta?.("partial"); throw new ApiError(502, "closed early"); });
    await state().send("q");
    expect(state().messages.map((m) => m.error)).toEqual([undefined, true]);
    expect(state().messages[1].stored).toBe(true);
    stream.mockResolvedValueOnce(answer("full"));
    await state().regenerate();
    expect(stream.mock.calls[1][0].replaces).toBe("q");
  });
});

describe("regenerate and edit", () => {
  it("regenerate replaces the last reply and tells the server which exchange it replaces", async () => {
    stream.mockResolvedValueOnce(answer("first"));
    await state().send("joke");
    stream.mockResolvedValueOnce(answer("second"));
    await state().regenerate();
    expect(stream.mock.calls[1][0]).toMatchObject({ content: "joke", replaces: "joke" });
    expect(texts()).toEqual(["u:joke", "a:second"]);
  });

  it("regenerating a blocked turn does not claim to replace anything", async () => {
    stream.mockResolvedValueOnce(inputBlock());
    await state().send("attack");
    stream.mockResolvedValueOnce(inputBlock());
    await state().regenerate();
    expect(stream.mock.calls[1][0].replaces).toBeUndefined();
  });

  it("edit sends the new text and replaces the OLD text; earlier turns stay", async () => {
    stream.mockResolvedValueOnce(answer("a1"));
    await state().send("first");
    stream.mockResolvedValueOnce(answer("a2"));
    await state().send("second");
    stream.mockResolvedValueOnce(answer("a2b"));
    await state().editLast(" second, reworded ");
    expect(stream.mock.calls[2][0]).toMatchObject({ content: "second, reworded", replaces: "second" });
    expect(texts()).toEqual(["u:first", "a:a1", "u:second, reworded", "a:a2b"]);
  });

  it("editing after an input block replaces nothing", async () => {
    stream.mockResolvedValueOnce(answer("a1"));
    await state().send("good");
    stream.mockResolvedValueOnce(inputBlock());
    await state().send("attack");
    stream.mockResolvedValueOnce(answer("fine"));
    await state().editLast("polite");
    expect(stream.mock.calls[2][0].replaces).toBeUndefined();
    expect(texts()).toEqual(["u:good", "a:a1", "u:polite", "a:fine"]);
  });

  it("does nothing when there is no user message or a turn is running", async () => {
    await state().regenerate();
    await state().editLast("x");
    expect(stream).not.toHaveBeenCalled();
  });
});

describe("stop", () => {
  it("before any text: a Stopped note that a retry treats as never stored", async () => {
    stream.mockImplementationOnce(hang());
    const p = state().send("long task");
    state().stop();
    await p;
    expect(state().phase).toBe("idle");
    expect(state().messages[1]).toMatchObject({ stopped: true, text: "Stopped.", stored: false });
    stream.mockResolvedValueOnce(answer("done"));
    await state().regenerate();
    expect(stream.mock.calls[1][0].replaces).toBeUndefined();
    expect(texts()).toEqual(["u:long task", "a:done"]);
  });

  it("after text was released: the text is kept and a retry replaces the stored exchange", async () => {
    stream.mockImplementationOnce(hang(["The answer so ", "far"]));
    const p = state().send("q");
    state().stop();
    await p;
    expect(state().messages[1]).toMatchObject({ stopped: true, text: "The answer so far", stored: true, streaming: false });
    stream.mockResolvedValueOnce(answer("again"));
    await state().regenerate();
    expect(stream.mock.calls[1][0].replaces).toBe("q");
  });

  it("stop with nothing running is harmless", () => { expect(() => state().stop()).not.toThrow(); });
});

describe("new chat", () => {
  it("a reply that arrives for the old chat is dropped", async () => {
    let finish!: (r: ChatResult) => void;
    stream.mockImplementationOnce(() => new Promise<ChatResult>((res) => { finish = res; }));
    const p = state().send("old chat");
    const before = state().sessionId;
    state().newChat();
    finish(answer("late"));
    await p;
    expect(state().sessionId).not.toBe(before);
    expect(state().messages).toEqual([]);
    expect(state().phase).toBe("idle");
  });

  it("aborts the request in flight", async () => {
    let signal: AbortSignal | undefined;
    stream.mockImplementationOnce((_b, _h, s) => { signal = s; return new Promise(() => {}); });
    void state().send("x");
    state().newChat();
    expect(signal?.aborted).toBe(true);
  });
});

describe("rephrase", () => {
  it("hands the text to the composer without sending", () => {
    state().rephrase("blocked text");
    expect(state().draftSeed).toBe("blocked text");
    state().clearDraftSeed();
    expect(state().draftSeed).toBeNull();
    expect(stream).not.toHaveBeenCalled();
  });
});

describe("options", () => {
  const cfg = { models: ["m1", "m2"], defaults: { ...DEFAULT_OPTIONS, model: null }, limits: { temperature: [0, 2] as [number, number], max_tokens: [16, 8192] as [number, number] },
    efforts: ["low", "medium", "high"] as const, streaming: true, api_key_required: false, rate_limit_per_min: 30 };

  it("sanitize clamps numbers, drops unknown models and bad efforts, and survives garbage", () => {
    const c = { ...cfg, efforts: [...cfg.efforts] };
    expect(sanitizeOptions({ model: "evil", temperature: 99, max_tokens: 1e9, reasoning_effort: "x" }, c)).toEqual({ model: null, temperature: 2, max_tokens: 8192, reasoning_effort: "medium", sources: [], external: [] });
    expect(sanitizeOptions({ model: "m2", temperature: -1, max_tokens: 3 }, c)).toMatchObject({ model: "m2", temperature: 0, max_tokens: 16 });
    expect(sanitizeOptions("garbage", null)).toEqual(DEFAULT_OPTIONS);
    expect(sanitizeOptions({ temperature: NaN, max_tokens: "7" }, null)).toMatchObject({ temperature: 0.7, max_tokens: 4096 });
  });

  it("loadConfig stores the config and fixes a stale saved model", async () => {
    useChat.setState({ options: { ...DEFAULT_OPTIONS, model: "retired-model" } });
    vi.mocked(api.chatConfig).mockResolvedValueOnce({ ...cfg, efforts: [...cfg.efforts] });
    await state().loadConfig();
    expect(state().config?.models).toEqual(["m1", "m2"]);
    expect(state().options.model).toBeNull();
  });

  it("a failed config load leaves the console usable", async () => {
    vi.mocked(api.chatConfig).mockRejectedValueOnce(new Error("offline"));
    await expect(state().loadConfig()).resolves.toBeUndefined();
    expect(state().config).toBeNull();
  });

  it("setOptions clamps, resetOptions returns to the server defaults, and options ride on every request", async () => {
    useChat.setState({ config: { ...cfg, efforts: [...cfg.efforts] } });
    state().setOptions({ temperature: 7, reasoning_effort: "high", model: "m1" });
    expect(state().options).toMatchObject({ temperature: 2, reasoning_effort: "high", model: "m1" });
    stream.mockResolvedValueOnce(answer("x"));
    await state().send("hi");
    expect(stream.mock.calls[0][0].options).toMatchObject({ temperature: 2, reasoning_effort: "high", model: "m1" });
    state().resetOptions();
    expect(state().options).toEqual(DEFAULT_OPTIONS);
  });
});

describe("source filter", () => {
  it("is cleaned: strings only, trimmed, unique, at most 10", () => {
    const o = sanitizeOptions({ sources: [" handbook ", "handbook", 5, "", "wiki", ...Array.from({ length: 20 }, (_, i) => `s${i}`)] }, null);
    expect(o.sources.slice(0, 2)).toEqual(["handbook", "wiki"]);
    expect(o.sources).toHaveLength(10);
    expect(sanitizeOptions({ sources: "handbook" }, null).sources).toEqual([]);
  });
  it("rides on the request", async () => {
    stream.mockResolvedValueOnce(answer("x"));
    state().setOptions({ sources: ["handbook"] });
    await state().send("q");
    expect(stream.mock.calls[0][0].options?.sources).toEqual(["handbook"]);
  });
});

describe("server-side tool opt-in", () => {
  it("keeps only the tools the server offers", () => {
    const cfg = { models: ["m"], defaults: DEFAULT_OPTIONS, limits: { temperature: [0, 2] as [number, number], max_tokens: [16, 8192] as [number, number] }, efforts: ["low", "medium", "high"] as ("low" | "medium" | "high")[], streaming: true, api_key_required: false, rate_limit_per_min: 30, external_tools: ["browser_search"] };
    expect(sanitizeOptions({ external: ["browser_search", "code_interpreter", "shell", 5] }, cfg).external).toEqual(["browser_search"]);
    expect(sanitizeOptions({ external: ["browser_search"] }, { ...cfg, external_tools: [] }).external).toEqual([]);
    expect(sanitizeOptions({ external: "browser_search" }, null).external).toEqual([]);
    expect(sanitizeOptions({}, null).external).toEqual([]);
  });
});

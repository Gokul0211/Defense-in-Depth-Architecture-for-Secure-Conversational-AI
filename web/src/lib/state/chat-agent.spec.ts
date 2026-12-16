import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ChatResult, ChatStage } from "@/lib/api/types";
import type { AgentEvent } from "./agent-steps";

vi.mock("@/lib/api/client", async (orig) => {
  const real = await orig<typeof import("@/lib/api/client")>();
  return { ...real, chatStream: vi.fn(), api: { ...real.api, agentDecision: vi.fn(), chatConfig: vi.fn() } };
});

import { api, chatStream } from "@/lib/api/client";
import { DEFAULT_OPTIONS, useChat } from "./chat-store";

const stream = vi.mocked(chatStream);
const ST: ChatStage[] = [{ layer: "LLM", name: "Model", score: null, status: "PASSED" }];
const res = (text: string, over: Partial<ChatResult> = {}): ChatResult => ({
  session_id: "s", blocked: false, response: text, threat_score: 0, severity: "NONE", action: "ALLOWED", explanation: {}, stages: ST, stopped_at: null, model: "m", ...over });
const state = () => useChat.getState();
const ev = (e: AgentEvent) => e;

beforeEach(() => {
  vi.resetAllMocks();
  state().newChat();
  useChat.setState({ options: DEFAULT_OPTIONS, agentMode: false, autonomous: false, liveSteps: [] });
});

describe("agent mode", () => {
  it("is off by default and chooses the stream endpoint", async () => {
    stream.mockResolvedValueOnce(res("plain"));
    await state().send("hi");
    expect(stream.mock.calls[0][3]).toBe("/sentinel/chat/stream");
    state().setAgentMode(true);
    stream.mockResolvedValueOnce(res("with tools"));
    await state().send("again");
    expect(stream.mock.calls[1][3]).toBe("/sentinel/chat/agent/stream");
  });

  it("collects the tool calls of a turn and keeps them on the answer", async () => {
    state().setAgentMode(true);
    let during = 0;
    stream.mockImplementationOnce(async (_b, h) => {
      h?.onAgent?.(ev({ event: "agent_start", run_id: "r1" }));
      h?.onAgent?.(ev({ event: "tool_call", call_id: "c1", tool: "code_scan", arguments: { code: "x" } }));
      h?.onAgent?.(ev({ event: "tool_verdict", call_id: "c1", verdict: "allow", score: 0.2 }));
      during = state().liveSteps.length;
      h?.onAgent?.(ev({ event: "tool_result", call_id: "c1", ok: true, preview: "{}" }));
      return res("done", { agent: { stop_reason: "answered", tool_calls: 1, trace: [] } });
    });
    await state().send("scan");
    expect(during).toBe(1);
    const m = state().messages[1];
    expect(m.steps).toHaveLength(1);
    expect(m.steps![0]).toMatchObject({ tool: "code_scan", verdict: "allow", result: { ok: true } });
    expect(state().liveSteps).toEqual([]);
  });

  it("a confirmation request puts the step in a waiting state and the answer goes to the server", async () => {
    state().setAgentMode(true);
    vi.mocked(api.agentDecision).mockResolvedValue({ recorded: true, approved: true });
    let release!: () => void;
    stream.mockImplementationOnce(async (_b, h) => {
      h?.onAgent?.(ev({ event: "tool_call", call_id: "c1", tool: "web_fetch", arguments: { url: "https://x" } }));
      h?.onAgent?.(ev({ event: "tool_verdict", call_id: "c1", verdict: "confirm" }));
      h?.onAgent?.(ev({ event: "tool_confirm", call_id: "c1", run_id: "run9", card: { held_because: ["not in your request"] } }));
      await new Promise<void>((r) => { release = r; });
      return res("fetched");
    });
    const p = state().send("go");
    await Promise.resolve();
    expect(state().liveSteps[0]).toMatchObject({ awaiting: true, runId: "run9" });
    await state().decide("c1", true);
    expect(api.agentDecision).toHaveBeenCalledWith("run9", "c1", true, false);
    expect(state().liveSteps[0].awaiting).toBe(false);
    release();
    await p;
  });

  it("remembering a host is only sent with an approval", async () => {
    const wait = async (decide: boolean) => {
      let release!: () => void;
      stream.mockImplementationOnce(async (_b, h) => {
        h?.onAgent?.(ev({ event: "tool_call", call_id: "c1", tool: "web_fetch", arguments: { url: "https://x" } }));
        h?.onAgent?.(ev({ event: "tool_confirm", call_id: "c1", run_id: "run9", card: { remember_host: "x" } }));
        await new Promise<void>((r) => { release = r; });
        return res("ok");
      });
      const p = state().send("go");
      await Promise.resolve();
      await state().decide("c1", decide, true);
      release();
      await p;
    };
    await wait(true);
    await wait(false);
    expect(vi.mocked(api.agentDecision).mock.calls.map((c) => [c[2], c[3]])).toEqual([[true, true], [false, false]]);
  });

  it("deciding on a call that is not waiting does nothing", async () => {
    await state().decide("nope", true);
    expect(api.agentDecision).not.toHaveBeenCalled();
  });

  it("a server that has already moved on is not an error for the person", async () => {
    state().setAgentMode(true);
    vi.mocked(api.agentDecision).mockRejectedValue(new Error("404"));
    useChat.setState({ liveSteps: [{ callId: "c1", tool: "t", arguments: {}, awaiting: true, runId: "r" }] });
    await expect(state().decide("c1", false)).resolves.toBeUndefined();
  });

  it("Stop keeps the steps seen so far and ends any open card", async () => {
    state().setAgentMode(true);
    stream.mockImplementationOnce((_b, h, signal) => new Promise<ChatResult>((_res, rej) => {
      h?.onAgent?.(ev({ event: "tool_call", call_id: "c1", tool: "web_fetch", arguments: {} }));
      h?.onAgent?.(ev({ event: "tool_confirm", call_id: "c1", run_id: "r" }));
      signal?.addEventListener("abort", () => rej(new DOMException("a", "AbortError")));
    }));
    const p = state().send("go");
    state().stop();
    await p;
    const m = state().messages[1];
    expect(m.stopped).toBe(true);
    expect(m.steps?.[0].awaiting).toBe(false);
    expect(state().liveSteps).toEqual([]);
  });


  it("agent mode is remembered; the live steps are not", () => {
    const persisted = JSON.parse(localStorage.getItem("dida-chat-options") ?? "{}");
    state().setAgentMode(true);
    expect(JSON.parse(localStorage.getItem("dida-chat-options") ?? "{}").state?.agentMode ?? persisted.state?.agentMode).toBe(true);
    expect(JSON.parse(localStorage.getItem("dida-chat-options") ?? "{}").state?.liveSteps).toBeUndefined();
  });
});

describe("autonomous mode", () => {
  it("only applies with tools on, and asks the server for it", async () => {
    useChat.setState({ autonomous: true, agentMode: false });
    stream.mockResolvedValueOnce(res("a"));
    await state().send("x");
    expect(stream.mock.calls[0][0].autonomous).toBeUndefined();
    useChat.setState({ agentMode: true });
    stream.mockResolvedValueOnce(res("b"));
    await state().send("y");
    expect(stream.mock.calls[1][0].autonomous).toBe(true);
    expect(stream.mock.calls[1][3]).toBe("/sentinel/chat/agent/stream");
  });

  it("keeps the plan and the cross-check results on the answer", async () => {
    useChat.setState({ autonomous: true, agentMode: true });
    stream.mockImplementationOnce(async (_b, h) => {
      h?.onAgent?.(ev({ event: "phase", phase: "planning" }));
      h?.onAgent?.(ev({ event: "plan", plan: { objective: "o", steps: [{ id: 1, goal: "scan", tool: "code_scan", rationale: "r" }] } }));
      h?.onAgent?.(ev({ event: "verify", supported: true, severity: "high" }));
      return res("report text", { agent: { stop_reason: "answered", tool_calls: 1, trace: [], autonomous: true, report: { overall_risk: "high", findings: {}, verified: 1, dropped: 0 } } });
    });
    await state().send("audit");
    const m = state().messages[1];
    expect(m.meta?.plan?.steps[0].goal).toBe("scan");
    expect(m.meta?.checks).toEqual([{ supported: true, severity: "high" }]);
    expect(state().liveMeta.phase).toBeNull();
  });

  it("a plain turn carries no autonomy panel", async () => {
    useChat.setState({ autonomous: false, agentMode: true });
    stream.mockResolvedValueOnce(res("plain"));
    await state().send("hi");
    expect(state().messages[1].meta).toBeUndefined();
  });

  it("is remembered with the other chat settings", () => {
    state().setAutonomous(true);
    expect(JSON.parse(localStorage.getItem("dida-chat-options") ?? "{}").state?.autonomous).toBe(true);
  });
});

import test from "node:test";
import assert from "node:assert/strict";
import { SseParser } from "./sse.ts";

const frame = (event: string, data: unknown) => `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;

test("parses complete frames", () => {
  const p = new SseParser();
  const out = p.push(frame("start", { session_id: "s" }) + frame("delta", { text: "hi" }));
  assert.deepEqual(out, [{ event: "start", data: { session_id: "s" } }, { event: "delta", data: { text: "hi" } }]);
  assert.equal(p.pending, "");
});

test("a frame split at every possible byte boundary parses the same", () => {
  const whole = frame("stage", { layer: "L1", status: "PASSED" }) + frame("delta", { text: "naïve — café\nline2" }) + frame("done", { ok: true });
  const expected = new SseParser().push(whole);
  assert.equal(expected.length, 3);
  for (let cut = 1; cut < whole.length; cut++) {
    const p = new SseParser();
    const got = [...p.push(whole.slice(0, cut)), ...p.push(whole.slice(cut))];
    assert.deepEqual(got, expected, `cut at ${cut}`);
  }
});

test("one character at a time", () => {
  const p = new SseParser();
  const got = [...(frame("delta", { text: "x" }) + frame("done", {}))].flatMap((c) => p.push(c));
  assert.deepEqual(got.map((f) => f.event), ["delta", "done"]);
});

test("keep-alive comments are dropped, also when glued to a frame", () => {
  const p = new SseParser();
  assert.deepEqual(p.push(": ping\n\n"), []);
  assert.deepEqual(p.push(": ping\n\nevent: done\ndata: {\"a\":1}\n\n"), [{ event: "done", data: { a: 1 } }]);
});

test("CRLF line endings", () => {
  const p = new SseParser();
  assert.deepEqual(p.push("event: done\r\ndata: {\"a\":1}\r\n\r\n"), [{ event: "done", data: { a: 1 } }]);
});

test("multi-line data is joined with a newline; non-JSON stays a string", () => {
  const p = new SseParser();
  assert.deepEqual(p.push("event: x\ndata: a\ndata: b\n\n"), [{ event: "x", data: "a\nb" }]);
});

test("an unfinished tail is kept and reported as pending", () => {
  const p = new SseParser();
  assert.deepEqual(p.push("event: done\ndata: {\"a\""), []);
  assert.ok(p.pending.startsWith("event: done"));
});

test("a frame with no data line is ignored", () => {
  assert.deepEqual(new SseParser().push("event: noop\n\n"), []);
});

test("a newline inside the JSON text never splits a frame (server escapes it)", () => {
  const p = new SseParser();
  const out = p.push(frame("delta", { text: "a\n\nb" }));
  assert.deepEqual(out, [{ event: "delta", data: { text: "a\n\nb" } }]);
});

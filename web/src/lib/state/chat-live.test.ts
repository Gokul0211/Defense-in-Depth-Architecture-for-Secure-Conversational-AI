import test from "node:test";
import assert from "node:assert/strict";
import { advance, cursorOf, emptyLive } from "./chat-live.ts";

const ORDER = ["L1", "L2", "L3", "LLM", "L5"];

test("settled stages accumulate and the running stage is tracked", () => {
  let s = emptyLive();
  s = advance(s, { layer: "L1", status: "PASSED" });
  s = advance(s, { layer: "L2", status: "WARNED" });
  s = advance(s, { layer: "L3", status: "PASSED" });
  s = advance(s, { layer: "LLM", status: "RUNNING" });
  assert.deepEqual(s.done, { L1: "PASSED", L2: "WARNED", L3: "PASSED" });
  assert.equal(s.active, "LLM");
  assert.equal(cursorOf(s, ORDER), 3);
});

test("progress frames update the character count only for the model stage", () => {
  let s = advance(emptyLive(), { layer: "LLM", status: "RUNNING", chars: 120 });
  assert.equal(s.chars, 120);
  s = advance(s, { layer: "L5", status: "RUNNING" });
  assert.equal(s.chars, 120);
  assert.equal(s.active, "L5");
});

test("a settled stage stops being the active one", () => {
  let s = advance(emptyLive(), { layer: "L5", status: "RUNNING" });
  s = advance(s, { layer: "L5", status: "PASSED" });
  assert.equal(s.active, null);
});

test("cursor sits after the last settled stage when nothing is running, and never past the end", () => {
  assert.equal(cursorOf(emptyLive(), ORDER), 0);
  let s = advance(emptyLive(), { layer: "L1", status: "PASSED" });
  assert.equal(cursorOf(s, ORDER), 1);
  for (const id of ORDER) s = advance(s, { layer: id, status: "PASSED" });
  assert.equal(cursorOf(s, ORDER), 4);
});

test("advance does not mutate its input", () => {
  const a = emptyLive();
  advance(a, { layer: "L1", status: "PASSED" });
  assert.deepEqual(a, emptyLive());
});

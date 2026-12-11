/**
 * Incremental parser for a server-sent-events body. Bytes arrive in arbitrary pieces (a frame can be split anywhere,
 * even inside a multi-byte character, which the caller's TextDecoder in stream mode already handles), so the parser
 * keeps the unfinished tail between calls. Comment frames (": ping") are keep-alives and are dropped.
 * No imports on purpose: this file is unit-tested directly by Node (sse.test.ts).
 */
export interface SseFrame { event: string; data: unknown }

export class SseParser {
  private buf = "";

  push(chunk: string): SseFrame[] {
    this.buf += chunk;
    const out: SseFrame[] = [];
    for (;;) {
      const m = /\r?\n\r?\n/.exec(this.buf);
      if (!m) break;
      const raw = this.buf.slice(0, m.index);
      this.buf = this.buf.slice(m.index + m[0].length);
      const frame = parseFrame(raw);
      if (frame) out.push(frame);
    }
    return out;
  }

  /** Text received after the last complete frame (a connection that closes mid-frame leaves something here). */
  get pending(): string { return this.buf; }
}

function parseFrame(raw: string): SseFrame | null {
  let event = "message";
  const data: string[] = [];
  for (const line of raw.split(/\r?\n/)) {
    if (!line || line.startsWith(":")) continue;
    const i = line.indexOf(":");
    const field = i === -1 ? line : line.slice(0, i);
    let value = i === -1 ? "" : line.slice(i + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") event = value;
    else if (field === "data") data.push(value);
  }
  if (data.length === 0) return null;
  const text = data.join("\n");
  try { return { event, data: JSON.parse(text) }; } catch { return { event, data: text }; }
}

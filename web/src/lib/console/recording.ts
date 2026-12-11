import type { WsMessage } from "@/lib/api/types";

/**
 * A recorded real backend run (FRONTEND_REDESIGN_PLAN.md section 9): public/recordings/<date>.jsonl, first line a
 * manifest, then one { t: ms offset, msg: WsMessage as received } per line. public/recordings/index.json names the
 * latest file. Played only from the offline state, always under a "not live" bar.
 */
export interface RecordingManifest {
  kind: "dida-recording";
  version: number;
  recordedAt: string;
  backendCommit?: string;
  frontendCommit?: string;
  scenarios?: string[];
  note?: string;
}
export interface Recording { manifest: RecordingManifest; frames: { t: number; msg: WsMessage }[] }

export async function findRecording(): Promise<string | null> {
  try {
    const r = await fetch("/recordings/index.json", { cache: "no-store" });
    if (!r.ok) return null;
    const j = (await r.json()) as { latest?: unknown };
    return typeof j.latest === "string" && /^[\w.-]+\.jsonl$/.test(j.latest) ? `/recordings/${j.latest}` : null;
  } catch {
    return null;
  }
}

export async function loadRecording(url: string): Promise<Recording> {
  const res = await fetch(url, { cache: "no-store" });
  if (!res.ok) throw new Error(`The recording could not be loaded (HTTP ${res.status}).`);
  const lines = (await res.text()).split(/\r?\n/).filter((l) => l.trim());
  const manifest = JSON.parse(lines[0] ?? "null") as RecordingManifest | null;
  if (manifest?.kind !== "dida-recording") throw new Error("This file is not a DIDA recording.");
  const frames = lines.slice(1).flatMap((l) => {
    try {
      const f = JSON.parse(l) as { t?: unknown; msg?: { type?: unknown } };
      return typeof f.t === "number" && f.msg && typeof f.msg.type === "string" ? [f as { t: number; msg: WsMessage }] : [];
    } catch { return []; }
  });
  return { manifest, frames: frames.sort((a, b) => a.t - b.t) };
}

/** Feeds the frames at their recorded offsets (divided by speed). Returns a stop function. */
export function playRecording(rec: Recording, onMessage: (m: WsMessage) => void, onDone: () => void, speed = 1): () => void {
  let i = 0;
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const t0 = performance.now();
  const tick = () => {
    if (stopped) return;
    const elapsed = (performance.now() - t0) * speed;
    while (i < rec.frames.length && rec.frames[i].t <= elapsed) onMessage(rec.frames[i++].msg);
    if (i >= rec.frames.length) { onDone(); return; }
    timer = setTimeout(tick, Math.max(16, Math.min(250, (rec.frames[i].t - elapsed) / speed)));
  };
  tick();
  return () => { stopped = true; clearTimeout(timer); };
}

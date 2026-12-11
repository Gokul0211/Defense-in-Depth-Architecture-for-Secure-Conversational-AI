/** What the pipeline strip shows while a turn is in flight, built from the stream's stage frames (pure, unit-tested). */
export type LiveStatus = "PASSED" | "WARNED" | "BLOCKED" | "SKIPPED";
export interface LiveState { done: Record<string, LiveStatus>; active: string | null; chars: number }
export interface LiveFrame { layer: string; status: LiveStatus | "RUNNING"; chars?: number }

export const emptyLive = (): LiveState => ({ done: {}, active: null, chars: 0 });

export function advance(live: LiveState, f: LiveFrame): LiveState {
  if (f.status === "RUNNING") {
    return { ...live, active: f.layer, chars: f.layer === "LLM" && typeof f.chars === "number" ? f.chars : live.chars };
  }
  return { ...live, done: { ...live.done, [f.layer]: f.status }, active: live.active === f.layer ? null : live.active };
}

/** Index (in `order`) the pulse should sit on: the running stage, else the one after the last settled stage. */
export function cursorOf(live: LiveState, order: readonly string[]): number {
  if (live.active) { const i = order.indexOf(live.active); if (i >= 0) return i; }
  let last = -1;
  order.forEach((id, i) => { if (live.done[id]) last = i; });
  return Math.min(last + 1, order.length - 1);
}

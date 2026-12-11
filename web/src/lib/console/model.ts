import type { ExplanationChainItem, ThreatEvent, Thresholds } from "@/lib/api/types";
import type { Verdict } from "@/components/drawing/Status";
import { redact } from "./redact";

/** What the console derives from one ThreatEvent. Everything here comes from the event or the live thresholds. */

export const WALLS = ["L1", "L2", "L3", "L4", "L5"] as const;
export const LAYER_KEYS = [...WALLS, "TIB"] as const;
export const NAME: Record<string, string> = { L1: "Input", L2: "Documents", L3: "Conversation", L4: "Tool calls", L5: "Output", TIB: "Evidence bus" };
/** The part of the traffic each layer reads. */
export const STAGE: Record<string, string> = { L1: "Prompt", L2: "Document", L3: "Turn", L4: "Tool call", L5: "Reply", TIB: "Session" };

/** "L2_Retrieval" and "L4b" are sub-checks of L2 and L4. */
export const layerKey = (l: string | undefined): string => (!l ? "" : /^L[1-5]/.test(l) ? l.slice(0, 2) : l.toUpperCase() === "TIB" ? "TIB" : l);

export const verdictOf = (action: string): Verdict => (action === "BLOCKED" ? "blocked" : action === "WARNED" ? "warned" : "allowed");
export const VERDICT_WORD: Record<Verdict, string> = { allowed: "Allowed", warned: "Warned", blocked: "Blocked" };

const chainFlag = (a: unknown): Verdict | null => {
  const s = String(a ?? "").toUpperCase();
  return s.startsWith("BLOCK") ? "blocked" : s.startsWith("WARN") ? "warned" : s ? "allowed" : null;
};

export interface Band { warn: number; block: number }
const pickBand = (o: unknown): Band | null => {
  const r = o as Record<string, unknown> | undefined;
  return r && typeof r.warn === "number" && typeof r.block === "number" ? { warn: r.warn, block: r.block } : null;
};
/** A layer's live warn/block pair. L2 reports several profiles; retrieval is compared on the shared axis. */
export function bandOf(th: Thresholds | null, key: string): Band | null {
  if (!th) return null;
  if (key === "shared") return pickBand(th.shared_axis);
  return pickBand(th[key]);
}

/** The axis the event's own score was decided on: L4 has its own operating point, every other layer reports on the shared axis. */
export const decisionBand = (ev: ThreatEvent, th: Thresholds | null) => bandOf(th, layerKey(ev.layer) === "L4" ? "L4" : "shared");

const chainOf = (ev: ThreatEvent): ExplanationChainItem[] => (Array.isArray(ev.explanation?.chain) ? ev.explanation.chain : []);

/** The layer that acted: the first chain entry that warned or blocked (the evidence-bus summary last), else the event's layer. */
export function actingLayer(ev: ThreatEvent): string {
  if (ev.action === "ALLOWED") return layerKey(ev.layer);
  const chain = chainOf(ev);
  const hit = chain.find((c) => layerKey(c.layer) !== "TIB" && chainFlag(c.action) !== "allowed" && chainFlag(c.action) !== null);
  return layerKey(hit?.layer ?? ev.layer) || "TIB";
}

/** Walls that read this request: from the evidence it carries, its chain, and its own layer. */
export function wallsRead(ev: ThreatEvent): Set<string> {
  const out = new Set<string>();
  const ev2 = ev.evidence ?? {};
  const map: Record<string, string> = { l1: "L1", l1_steg: "L1", l2: "L2", l2_retrieval: "L2", l3: "L3", l4: "L4", l4b: "L4", l5: "L5" };
  for (const k of Object.keys(ev2)) if (map[k]) out.add(map[k]);
  // only the five walls: a layer name the console does not know (a newer backend, a malformed event) adds nothing
  const wall = (k: string) => (WALLS as readonly string[]).includes(k);
  for (const c of chainOf(ev)) { const k = layerKey(c.layer); if (wall(k)) out.add(k); }
  const own = layerKey(ev.layer);
  if (wall(own)) out.add(own);
  return out;
}

const num = (x: unknown): number | null => (typeof x === "number" && Number.isFinite(x) ? x : null);
const sub = (ev: ThreatEvent, k: string) => ((ev.evidence ?? {}) as Record<string, unknown>)[k] as Record<string, unknown> | undefined;

/** flag null: the backend recorded no verdict for this layer although its score is not clearly under warn. */
export interface RangeRow { key: string; label: string; score: number; band: Band | null; flag: Verdict | null; scale: string }

/**
 * One row per layer that scored this request, each on its own scale with its own live thresholds. The flag is the
 * backend's own verdict for that layer (its explanation chain), never recomputed here.
 */
export function rangeRows(ev: ThreatEvent, th: Thresholds | null): RangeRow[] {
  const chain = chainOf(ev);
  // the chain lists a layer only when it scored above 0.1; an absent layer is a pass only while it sits under warn
  const flagFor = (score: number, band: Band | null, ...names: string[]): Verdict | null => {
    const c = chain.find((x) => names.includes(String(x.layer)));
    return chainFlag(c?.action) ?? (score <= 0.1 || (band && score < band.warn) ? "allowed" : null);
  };
  const rows: RangeRow[] = [];
  const add = (key: string, label: string, score: number, band: Band | null, scale: string, ...names: string[]) =>
    rows.push({ key, label, score, band, flag: flagFor(score, band, ...names), scale });
  const l1 = sub(ev, "l1"), l2r = sub(ev, "l2_retrieval"), l3 = sub(ev, "l3");
  if (l1 && num(l1.score) !== null) add("L1", "L1 Input", num(l1.score)!, bandOf(th, "L1"), "L1 scale", "L1");
  if (l1 && num(l1.harm_score) !== null) add("L1H", "L1 Harm (opt-in)", num(l1.harm_score)!, bandOf(th, "L1H"), "harm head", "L1H", "L1_Harm");
  if (l2r && num(l2r.score) !== null) add("L2", "L2 Documents", num(l2r.score)!, bandOf(th, "shared"), "shared axis", "L2_Retrieval", "L2");
  if (l3 && num(l3.score) !== null) add("L3", "L3 Conversation", num(l3.score)!, bandOf(th, "L3"), "L3 scale", "L3");
  if (rows.length) return rows;
  // single-layer events (a tool call, an ingested document, a reply, an image): the event's own score and axis
  const key = layerKey(ev.layer);
  return [{ key, label: `${key} ${NAME[key] ?? ""}`.trim(), score: ev.threat_score, band: decisionBand(ev, th), flag: verdictOf(ev.action), scale: key === "L4" ? "L4 scale" : "shared axis" }];
}

/** The evidence bus's part in this decision: its chain entries and any correlation rule. */
export function busNotes(ev: ThreatEvent): string[] {
  const out = chainOf(ev).filter((c) => layerKey(c.layer) === "TIB").map((c) => redact([c.finding, c.evidence].filter(Boolean).map(String).join(". ")));
  const rule = (ev.evidence as Record<string, unknown> | undefined)?.rule;
  if (typeof rule === "string" && rule) out.push(redact(`Correlation rule ${rule}`));
  return out;
}

/** First useful line of explanation, redacted. */
export function reasonOf(ev: ThreatEvent): string {
  const first = chainOf(ev).find((c) => typeof c.finding === "string" && c.finding)?.finding;
  return redact(String(ev.explanation?.summary || first || ev.note || "").trim());
}

export function findings(ev: ThreatEvent): { layer: string; flag: Verdict | null; text: string }[] {
  return chainOf(ev)
    .filter((c) => layerKey(c.layer) !== "TIB")
    .map((c) => ({
      layer: layerKey(c.layer),
      flag: chainFlag(c.action),
      text: redact([c.finding, typeof c.evidence === "string" ? c.evidence : c.evidence ? JSON.stringify(c.evidence) : ""].filter(Boolean).map(String).join(". ")),
    }));
}

/** Scenario sessions carry the demo_ prefix the backend gives them. */
export const isScripted = (sessionId: string, started: Set<string>) => started.has(sessionId) || sessionId.startsWith("demo_");

export const SEVERITY_RANK: Record<string, number> = { CLEAN: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
export const VERDICT_RANK: Record<Verdict, number> = { allowed: 0, warned: 1, blocked: 2 };

export function headline(ev: ThreatEvent): string {
  const v = verdictOf(ev.action);
  if (v === "allowed") return "Allowed";
  const k = actingLayer(ev);
  return `${VERDICT_WORD[v]} at ${k}${NAME[k] ? `, ${NAME[k]}` : ""}`;
}

export const fmtScore = (x: number | null | undefined) => (typeof x === "number" ? x.toFixed(2) : "–");

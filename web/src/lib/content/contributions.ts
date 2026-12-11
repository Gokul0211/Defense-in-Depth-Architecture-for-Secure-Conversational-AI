import { MECHANISMS } from "./record";

/**
 * The research page: the paper's theory section in its own order (Section V), each claim with what was measured, and
 * the eight contributions with their latest result. Numbers are copied from final_results.md and results.md.
 */
export const CHAPTERS = [
  {
    id: "blind", label: "Observation 1",
    title: "Rules that read threshold crossings are blind to a split attack.",
    body: "If every layer stays below its threshold, every crossing reads zero, so any rule built on crossings sees an all-clear. Every hand-written correlation rule in DIDA is such a rule.",
    evidence: "DIDA allowed all 19 certified attacks and its correlation rules fired 0 times. LLM Guard plus Llama Guard 3 blocked 0 of its 107.",
    source: "final_results.md 5; results.md 39.10, 13.6",
  },
  {
    id: "merge", label: "Proposition 1",
    title: "Fusion that stays valid under unknown dependence adds no detection.",
    body: "A merge of the layers' e-values that stays valid whatever their dependence can only alarm where some single layer's own test already does. Only a merge that assumes the layers are independent has a region of its own.",
    evidence: "The mean merge finds 0 of the 19 certified attacks, and 0 of 107 on the third-party stack, which it ranks at AUROC 0.976. The product merge, which assumes independence, finds 4 of 19, 3 that no single layer catches.",
    source: "final_results.md 5; results.md 39.10, 13.6",
  },
  {
    id: "price", label: "Theorem 1",
    title: "Closing the attacker's region costs its benign mass, and no less.",
    body: "A detector that catches a share of the attacks in the region pays at least that share of the benign sessions inside it. The conjunction rule, which warns when two layers reach their carrier levels in the same session, pays exactly that.",
    evidence: "No held-out benign session falls in DIDA's region, so the conjunction rule catches 19 of 19 with no alarm on 1,041 held-out benign sessions. On the third-party stack it catches 107 of 107 at 2.4 % benign alarms; the Bonferroni union catches 93 at 4.1 %.",
    source: "results.md 40; final_results.md 5",
  },
  {
    id: "turns", label: "Proposition 2",
    title: "Across turns, valid fusion can add detections.",
    body: "Multiplied over turns, the per-turn mean merge stays a valid test whatever the dependence within a turn. When the evidence moves from layer to layer, it can cross the alarm line while no single layer does.",
    evidence: "Proved, not measured: DIDA's per-turn scores are not yet conditionally valid e-values. This marks where future cross-layer gain has to come from.",
    source: "results.md 40",
  },
  {
    id: "dead", label: "Corollary 2",
    title: "A layer that exports a verdict loses what its evidence knew.",
    body: "If every benign session exports the same value and attacks export at least that value, the exported AUROC is exactly one half plus half the share of attacks that export more.",
    evidence: "L2 exports 0 on all 340 benign shells and on 15 of the 19 attacks, so its exported AUROC is 0.5 + 0.5 × 4/19 = 0.605, measured 0.605. Its continuous evidence separates the same sessions at 0.988.",
    source: "results.md 40; final_results.md 5",
  },
  {
    id: "certify", label: "SPLIT-Bench",
    title: "Certify the attack against the system you deploy.",
    body: "SPLIT-Bench runs each candidate through the production pipeline and keeps it only with a machine-checked certificate: allowed, every layer at most 0.45, and at least two layers in their carrier band, set where 95 % of benign sessions score.",
    evidence: "Against DIDA's system of record 52.9 % of two-layer candidates are stopped by the pipeline itself, 19 of 4,080 certify, and no three-layer split is feasible. Against LLM Guard plus Llama Guard 3, 107 certify.",
    source: "final_results.md 5; results.md 39.10, 13.6",
  },
] as const;

export type ChapterId = (typeof CHAPTERS)[number]["id"];

export type Contribution = {
  id: "A" | "B" | "C" | "D" | "E" | "F" | "G" | "H";
  name: string; truth: string; result: string; code: string;
};

const mech = (id: "A" | "B" | "C" | "D") => MECHANISMS.find((m) => m.id === id)!.result;

export const CONTRIBUTIONS: Record<Contribution["id"], Contribution> = {
  E: { id: "E", name: "Detectability theory", truth: "What fusion cannot do against an attacker who stays under every threshold, and what closing that gap costs.", result: "Observation 1, Propositions 1 and 2, Theorem 1 and Corollaries 1 and 2, with every measurable quantity measured on DIDA and on a third-party stack.", code: "results.md" },
  G: { id: "G", name: "SPLIT-Bench", truth: "Attack sessions with a machine-checked certificate that the deployed system allows them, every layer stays under its threshold and at least two layers carry signal.", result: "19 of 4,080 two-layer candidates certify against the system of record; three-layer splits are infeasible. 107 certify against LLM Guard plus Llama Guard 3.", code: "sentinel/eval/split_bench.py" },
  H: { id: "H", name: "Threshold-aware adversary", truth: "The attacker who knows every threshold and searches for sessions that stay under all of them.", result: "A variant that must also stay under the learned fusion alarm certifies 0 of 4,080 against the system of record.", code: "sentinel/eval/split_attack.py" },
  F: { id: "F", name: "Anytime-valid e-value fusion", truth: "Fuses layer scores across layers and turns with false alarms controlled under any dependence.", result: "Within one decision it finds 0 of the 19 certified attacks, as Proposition 1 predicts; Proposition 2 shows where it can add detections across turns.", code: "sentinel/core/evidence_fusion.py" },
  A: { id: "A", name: "Taint-propagation graph", truth: "Turns a session into a provenance graph and flags high-impact calls fed by low-trust content.", result: mech("A"), code: "sentinel/core/taint_graph.py" },
  B: { id: "B", name: "Cost-aware sequential triage", truth: "Runs the layers as a Wald sequential test and stops once the evidence is decisive.", result: mech("B"), code: "sentinel/core/sequential_triage.py" },
  C: { id: "C", name: "Correlation-pattern mining", truth: "Mines attack-chain patterns from labelled cross-layer sequences instead of hand-writing rules.", result: mech("C"), code: "sentinel/core/pattern_mining.py" },
  D: { id: "D", name: "Conformal risk control", truth: "Sets each threshold by split-conformal calibration on benign data, for a distribution-free false-positive guarantee.", result: mech("D"), code: "sentinel/core/conformal_risk_control.py" },
};

/** Presentation order: the theory and its measurement kit, then the four cross-layer mechanisms. */
export const KIT_ORDER = ["E", "G", "H", "F"] as const;
export const MECHANISM_ORDER = ["A", "B", "C", "D"] as const;

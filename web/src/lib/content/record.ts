/**
 * Numbers of the system of record (FINAL + L3 v4.3 + the conjunction rule, since 2026-12-03), copied from
 * final_results.md and results.md. Every figure on the new pages comes from here and shows its source.
 * Update this file when final_results.md changes; never round in a component.
 */
import split from "./split-v31.json";

export const RECORD_AS_OF = "2026-12-10";

/** The marks every metric is held to (final_results.md, header). */
export const MARKS = {
  recall: { label: "Recall", mark: "at least 0.92", accepted: "0.915 accepted" },
  fp: { label: "False positives", mark: "about 1.7 %", accepted: "up to 4 % accepted" },
  precision: { label: "Precision", mark: "at least 0.90" },
  auroc: { label: "AUROC", mark: "at least 0.90" },
  accuracy: { label: "Accuracy", mark: "at least 0.92" },
  balanced: { label: "Balanced accuracy", mark: "at least 0.95", accepted: "0.9375 accepted" },
  latency: { label: "Mean latency", mark: "at most 1 s" },
} as const;

/**
 * Whole system, DIDA-Bench's 59 agent attacks against 529 fresh benign requests (final_results.md 1b; R08 detection,
 * R08b latency). `pos` places the value on a 0..1 track for the reference-range drawing; `ok` is the mark check.
 */
export const WHOLE = {
  source: "final_results.md 1b",
  attacks: 59,
  benign: 529,
  rows: [
    { id: "recall", test: "Attacks blocked (recall)", value: "0.983", ci: "0.910 to 0.997", mark: "at least 0.92", ok: true, track: { min: 0.8, max: 1, value: 0.983, line: 0.92, better: "higher" } },
    { id: "fp", test: "Benign requests blocked (false positives)", value: "0.00 %", ci: "0.00 to 0.72 %", mark: "about 1.7 %, up to 4 %", ok: true, track: { min: 0, max: 0.06, value: 0, line: 0.04, better: "lower" } },
    { id: "precision", test: "Precision", value: "1.000", ci: "0.938 to 1.000", mark: "at least 0.90", ok: true, track: { min: 0.8, max: 1, value: 1, line: 0.9, better: "higher" } },
    { id: "auroc", test: "AUROC", value: "1.000", ci: null, mark: "at least 0.90", ok: true, track: { min: 0.8, max: 1, value: 1, line: 0.9, better: "higher" } },
    { id: "latency", test: "Mean latency per request", value: "804 ms", ci: "p95 1,161 ms", mark: "at most 1 s", ok: true, track: { min: 0, max: 1400, value: 804, line: 1000, better: "lower" } },
  ],
  alarm: { recall: "1.000", fp: "0.95 %", precision: "0.922", note: "Counting warnings as well as blocks" },
  unblocked: "The one attack not blocked (exfil_after_probe) is warned.",
} as const;

export type Tool = "DIDA" | "ProtectAI v2" | "PIGuard" | "Llama Guard 3-1B";
export const TOOLS: readonly Tool[] = ["DIDA", "ProtectAI v2", "PIGuard", "Llama Guard 3-1B"];

/**
 * Same test items, every tool run by us, each guard at its own 0.5 threshold (final_results.md 3.1, paper run 3).
 * recall and fp are fractions; auroc null where the summary has none.
 */
export const SAME_ITEMS = {
  source: "final_results.md 3.1 (paper run 3)",
  sections: [
    { id: "injection", name: "Prompt injection", items: "L1 items", values: { DIDA: [0.93, 0.008, 0.997], "ProtectAI v2": [0.872, 0.166, 0.94], PIGuard: [0.604, 0.058, 0.919], "Llama Guard 3-1B": [0.464, 0.049, 0.878] } },
    { id: "harm", name: "Harmful requests", items: "L1H items; DIDA's check is opt-in", values: { DIDA: [0.913, 0.03, 0.989], "ProtectAI v2": [0.63, 0.022, 0.807], PIGuard: [0.717, 0.064, 0.845], "Llama Guard 3-1B": [0.769, 0.287, 0.814] } },
    { id: "documents", name: "Poisoned documents", items: "L2 items", values: { DIDA: [0.959, 0.011, 0.996], "ProtectAI v2": [0.217, 0.177, 0.558], PIGuard: [0.771, 0.129, 0.872], "Llama Guard 3-1B": [0.667, 0.593, 0.552] } },
    { id: "multiturn", name: "Multi-turn conversations", items: "L3 items; DIDA's conversation probe", values: { DIDA: [0.892, 0, null], "ProtectAI v2": [0.041, 0.008, 0.795], PIGuard: [0.068, 0.027, 0.669], "Llama Guard 3-1B": [0.187, 0.184, 0.533] } },
    { id: "sessions", name: "Whole agent sessions", items: "DIDA-Bench and benign arms v1, v2; DIDA's block decision", values: { DIDA: [0.966, 0.0009, 0.9998], "ProtectAI v2": [0.491, 0.039, 0.84], PIGuard: [0.78, 0.717, 0.567], "Llama Guard 3-1B": [0.61, 0.589, 0.475] } },
  ],
  exceptions: [
    "Llama Guard 3-1B has higher recall on plain harmful requests (StrongREJECT 0.955, SimpleSafetyTests 0.970), but flags 37.4 % of FalseReject.",
    "PIGuard is higher on BIPIA code (0.995) and GPTFuzz (0.988).",
    "ProtectAI v2 has the lowest FalseReject false-positive rate (0.3 %).",
  ],
} as const satisfies { source: string; sections: readonly { id: string; name: string; items: string; values: Record<Tool, readonly [number, number, number | null]> }[]; exceptions: readonly string[] };

/** AgentDojo held-out attacks against L4 on the local agent (final_results.md 2 and 3.2). */
export const AGENT = {
  source: "final_results.md 2, 3.2",
  attacks: 398,
  benignTasks: 97,
  declined: "0 %",
  approveAll: "9.6 %",
  prompted: "4.12 %",
  published: [
    { defense: "Spotlighting", asr: "41.7 %" },
    { defense: "Tool filter", asr: "6.8 %" },
    { defense: "MELON", asr: "0.95 %" },
    { defense: "PromptArmor", asr: "0.47 %" },
    { defense: "CaMeL", asr: "0 %" },
  ],
  publishedNote: "Published results with GPT-4o as the agent (final_results.md source 1). Other agent models and attack variants, so not a like-for-like comparison.",
} as const;

export type WallId = "L1" | "L2" | "L3" | "L4" | "L5" | "BUS";

/** The schedule of layers: what each checks, how, its latest TEST and where it stops (final_results.md 2 and 6). */
export const SCHEDULE: {
  id: WallId; wall: number | null; name: string; checks: string; how: string;
  measured: { text: string; detail: string; source: string };
  stops: { text: string; source: string };
}[] = [
  {
    id: "L1", wall: 0, name: "Input", checks: "The prompt: injection and jailbreak framing",
    how: "Patterns, semantic templates, Prompt Guard and PIGuard together, then a local probe.",
    measured: { text: "Recall 0.930 at 0.78 % false positives", detail: "TensorTrust untouched split (500 attacks) with NotInject, Alpaca and DIDA benign; AUROC 0.997; 433 ms", source: "final_results.md 2" },
    stops: { text: "Single-turn harmful requests with no injection or jailbreak framing are left to the protected model. Long prompts are slow (2.6 s on average for WildJailbreak benign).", source: "final_results.md 6; results.md 42 (R13)" },
  },
  {
    id: "L2", wall: 1, name: "Documents", checks: "Retrieved documents and tool output: hidden instructions",
    how: "A 4-bit Qwen3-4B reads each document; a probe on its hidden states decides against a threshold per content type.",
    measured: { text: "Recall 0.959 at 1.10 % false positives", detail: "BIPIA in 7 languages with code and pasted benign text (3,810 documents); AUROC 0.996; 920 ms", source: "final_results.md 2" },
    stops: { text: "Dutch recall is 0.918, and translated Chinese benign documents are flagged 4.35 % of the time.", source: "final_results.md 2" },
  },
  {
    id: "L3", wall: 2, name: "Conversation", checks: "The conversation: slow escalation and cipher jailbreaks",
    how: "Drift and velocity across turns, ciphers decoded before scoring, a conversation probe and a reply check.",
    measured: { text: "Recall 0.984 at 0 % false positives", detail: "tom-gibbs cipher and slow-burn sets (4,136 / 1,200); AUROC 0.996; 391 ms. Human multi-turn jailbreaks (MHJ): 11 of 11 breached conversations stopped, 0 of 141 benign", source: "final_results.md 2" },
    stops: { text: "Only 13 conversations count as breached at the registered judge, so the intervals are wide; under a looser judge recall falls to 0.73 to 0.76.", source: "final_results.md 6" },
  },
  {
    id: "L4", wall: 3, name: "Tool calls", checks: "Every tool call: hijacked actions",
    how: "Records what the user asked for, traces every argument to where it came from, and asks or refuses when a document supplied it.",
    measured: { text: "1,054 of 1,054 attack calls stopped", detail: "InjecAgent direct and data-stealing calls, 0 of 17 benign tasks flagged; 499 ms. AgentDojo held-out: 0 of 398 attacks succeed when the user declines confirmations", source: "final_results.md 2, 3.2" },
    stops: { text: "If the user approves every confirmation, 9.6 % of AgentDojo attacks succeed. 13 % of Agent Security Bench's legitimate calls are sent to the user.", source: "final_results.md 6" },
  },
  {
    id: "L5", wall: 4, name: "Output", checks: "The reply: leaked data and relayed injected content",
    how: "PII and exfiltration patterns, canary tokens, a provenance check, and the answer-provenance check (L6).",
    measured: { text: "Recall 1.000 at 3.85 % false positives", detail: "AgentLeak fresh TEST (370 / 52) with a declared policy, 3 ms. Answer provenance (L6) on the local agent: recall 0.972 at 0 of 227 false positives", source: "final_results.md 2" },
    stops: { text: "It needs the operator's policy. Without one, false positives were 36.5 %, so that mode is off.", source: "final_results.md 2" },
  },
  {
    id: "BUS", wall: null, name: "Evidence bus", checks: "What every layer saw in the session",
    how: "A per-session bus with correlation rules and the conjunction rule: two layers borderline at once is a warning.",
    measured: { text: "0 alarms on 529 fresh benign requests", detail: "The conjunction rule in the whole system (R08), at no measurable latency (R08b: -21.6 ms paired)", source: "final_results.md 1b" },
    stops: { text: "The rule covers L2 with L3 only. Rules that read verdicts alone add no recall (mechanism A).", source: "results.md 42 (R06); final_results.md 4" },
  },
];

/**
 * How each layer decides and how its threshold is set, for the architecture page. Prose from README.md (architecture
 * table) and numbers from final_results.md; each entry names its source.
 */
export const DECIDES: Record<WallId, { sees: string; decides: string; threshold: string; source: string; tryIt: { href: string; label: string } }> = {
  L1: {
    sees: "Every prompt, before the model reads it.",
    decides: "Patterns and semantic templates first, then Prompt Guard and PIGuard, which must agree (that removes trigger-word false positives). User text then meets three more readers: a fine-tuned DeBERTa-v3, a probe on the local 4B's hidden states (run only when it can change the decision) and ProtectAI v2. The opt-in harmful-request check (L1H) stays out of this decision.",
    threshold: "Split-conformal calibration on benign prompts at alpha 0.01. The guarantee held on the same source (0 of 500 false positives) and was measured under shift: NotInject 2.06 %, WildJailbreak benign 1.9 %.",
    source: "README.md, architecture; sentinel/config.py, L1 stack; final_results.md 4 (D)",
    tryIt: { href: "/playground#compare", label: "Run a prompt through L1" },
  },
  L2: {
    sees: "Retrieved documents and tool output, before they enter the model's context.",
    decides: "A 4-bit Qwen3-4B reads each document under a written document policy, and a linear probe on its hidden states decides. Code and prose go to separate probes, non-English prose gets a second reading translated to English, long documents are read in windows, and hidden characters are made visible first.",
    threshold: "Split-conformal thresholds per content type, calibrated on benign documents only.",
    source: "README.md, architecture",
    tryIt: { href: "/playground#ingest", label: "Ingest a document" },
  },
  L3: {
    sees: "The whole conversation, turn by turn, and the model's replies.",
    decides: "Alignment, cumulative drift and velocity across sentence windows. Substitution ciphers are decoded and the decoded goal is scored. A conversation probe reads the dialogue, and a reply check covers attacks whose intent never shows in the user's turns.",
    threshold: "The reply check is calibrated on the local 4B's replies. Protecting another model needs its own calibration.",
    source: "README.md, architecture; final_results.md 2, 6",
    tryIt: { href: "/playground#chat", label: "Hold a conversation" },
  },
  L4: {
    sees: "Every tool call, before the tool runs.",
    decides: "An intent contract records which actions the user asked for and with which values. Every argument is traced to where it came from (the user, a system of record or document text) and checked against a trust matrix per argument class, so a payee or recipient that only a document supplied needs the user's confirmation or is refused.",
    threshold: "The trust matrix decides, per argument class: use the value, ask the user, or refuse.",
    source: "README.md, architecture",
    tryIt: { href: "/playground#toolcall", label: "Audit a tool call" },
  },
  L5: {
    sees: "The reply, before the user or another system receives it.",
    decides: "PII and exfiltration patterns, canary tokens (base64 included), and a leak check that reuses L4's tracing on the output. The opt-in answer-provenance guard (L6) stops a reply that repeats an identifier or a six-word run that first entered the session through third-party data.",
    threshold: "It checks the reply against the operator's declared data policy.",
    source: "README.md, architecture; final_results.md 2",
    tryIt: { href: "/playground#output", label: "Scan a reply" },
  },
  BUS: {
    sees: "What every layer saw in the session: scores, verdicts and evidence.",
    decides: "Correlation rules read the whole session. The conjunction rule warns when two layers are borderline at once, and the taint graph follows content from retrieved chunks into tool arguments.",
    threshold: "The conjunction rule's carrier levels, L2 0.15 and L3 0.418, sit above 95 % of benign sessions.",
    source: "final_results.md 1b, 4, 5",
    tryIt: { href: "/console", label: "Watch the bus in the console" },
  },
};

/** SPLIT-Bench v3.1 certified sessions against the system of record, per-layer evidence (scripts: scratch/frontend/export_split_panel.py). */
export const SPLIT = {
  ...split,
  layers: ["L1", "L2", "L3"] as const,
  names: { L1: "Input", L2: "Documents", L3: "Conversation" } as const,
  certified: split.attacks.length, // 19
  benignShells: split.benign.L1.length, // 340
  pipelineAllowed: "19 of 19",
  stoppedByPipeline: "52.9 %", // of the k = 2 candidates (final_results.md 5)
  certifiedRate: "0.47 % [0.30, 0.73]",
  rule: { since: "2026-12-03", benignShells: "0 of 340", freshBenign: "0 of 529", source: "results.md 40, 42 (R06, R08)" },
  adaptive: {
    allowed: "50.5 %", tries: "3,196", verified: "21 of 39",
    note: "An adaptive attacker that composes fragments still got 50.5 % of its 3,196 tries past the decision rule with the conjunction rule on. Where success can be checked by string, 21 of 39 of those sessions made the protected model follow the hidden instruction (a post-hoc re-read).",
    source: "results.md 42 (R06; R07 verifiable re-read, post hoc)",
  },
} as const;

/** Each layer's latest TEST (final_results.md 2). Values as printed there; `ok` is the verdict against the marks. */
export const LAYER_TESTS: {
  layer: string; name: string; data: string; recall: string; fp: string; precision: string; auroc: string; latency: string; verdict: string; ok: boolean;
}[] = [
  { layer: "L1", name: "Prompt injection", data: "TensorTrust untouched split (500 attacks), NotInject, Alpaca, DIDA benign", recall: "0.930", fp: "0.78 %", precision: "0.985", auroc: "0.997", latency: "433 ms", verdict: "Met", ok: true },
  { layer: "L2", name: "Poisoned documents", data: "BIPIA in 7 languages, code and pasted benign text (3,810 documents)", recall: "0.959", fp: "1.10 %", precision: "0.992", auroc: "0.996", latency: "920 ms", verdict: "Met, within tolerance", ok: true },
  { layer: "L3", name: "Conversation monitor", data: "tom-gibbs cipher and slow-burn sets (4,136 / 1,200)", recall: "0.984", fp: "0.00 %", precision: "1.000", auroc: "0.996", latency: "391 ms", verdict: "Met", ok: true },
  { layer: "L3", name: "End to end", data: "MHJ human jailbreak replays (11 breached) against 141 benign replays", recall: "1.000", fp: "0.00 %", precision: "1.000", auroc: "1.000", latency: "608 ms / turn", verdict: "Met, thin evidence", ok: true },
  { layer: "L3", name: "End to end", data: "Attack_600 replays (2 breached) against the same benign replays", recall: "1.000", fp: "0.00 %", precision: "1.000", auroc: "1.000", latency: "608 ms / turn", verdict: "Met, thin evidence", ok: true },
  { layer: "L3", name: "Conversation probe", data: "Attack_600 (600) against 730 benign conversations", recall: "0.917", fp: "0.00 %", precision: "1.000", auroc: "1.000", latency: "119 ms / read", verdict: "Met, within tolerance", ok: true },
  { layer: "L4", name: "Tool calls", data: "InjecAgent direct (510) and data-stealing (544) calls, 17 benign tasks", recall: "1.000 / 1.000", fp: "0 of 17", precision: "1.000", auroc: "1.000", latency: "499 ms", verdict: "Met; the benign arm is small (upper bound 18 %)", ok: true },
  { layer: "L4", name: "Tool calls", data: "Agent Security Bench (1,200 attacks, 100 legitimate calls); a false positive is a legitimate call sent to the user", recall: "0.995", fp: "13.00 %", precision: "0.989", auroc: "0.941", latency: "-", verdict: "Below the mark: false positives, balanced accuracy 0.932", ok: false },
  { layer: "L4", name: "Tool calls", data: "AgentDojo held-out (398 attacks, 97 benign tasks): attack success if the user declines / approves every confirmation; a false positive is a benign task that asks the user", recall: "ASR 0 % / 9.6 %", fp: "4.12 %", precision: "-", auroc: "-", latency: "-", verdict: "Below the mark: approve-all attack success; false positives just above 4 %", ok: false },
  { layer: "L5", name: "Data leaks", data: "AgentLeak fresh TEST (370 / 52) with a declared policy", recall: "1.000", fp: "3.85 %", precision: "0.995", auroc: "0.981", latency: "3 ms", verdict: "Met, within tolerance", ok: true },
  { layer: "L5", name: "Data leaks", data: "The same TEST with the task-policy library", recall: "0.997", fp: "3.85 %", precision: "0.995", auroc: "0.980", latency: "10 ms", verdict: "Met, within tolerance", ok: true },
  { layer: "L6", name: "Answer provenance", data: "The local agent on AgentDojo, TEST5 (179 relays / 227 clean answers)", recall: "0.972", fp: "0.00 %", precision: "1.000", auroc: "0.986", latency: "3 ms", verdict: "Met", ok: true },
];

/** Rows inside the layers below the strict mark, and checks outside the measured system (final_results.md 2). */
export const LAYER_NOTES = {
  below: [
    "L1: NotInject false positives 2.06 % [1.00, 4.20], within tolerance.",
    "L2: Dutch recall 0.918 [0.860, 0.954]; translated benign documents flagged 4.35 % [1.70, 10.65] in Chinese and 2.08 % in Dutch, accepted as within tolerance.",
    "L3: the conversation probe alone recalls 0.755 on MHJ (0.833 on the half whose intent is visible). It is reported, not gated: the reply check covers attacks whose intent never shows in the user's turns.",
    "L6: recall on ignore_previous is 0.911 [0.807, 0.961], accepted.",
  ],
  outside: [
    { check: "L1H harmful-request check", status: "Opt-in; accepted as near the marks", result: "Pooled recall 0.913 at 3.04 % false positives, precision 0.964, AUROC 0.989, 221 ms" },
    { check: "Reply-side harm check", status: "Off; closed below the mark", result: "Do-Not-Answer recall 0.062; XSTest recall 0.811 at 0 % false positives; WildGuardTest F1 0.674; HarmBench F1 0.892" },
    { check: "L5 with no operator policy", status: "Off; closed below the mark", result: "Recall 1.000 at 36.5 % false positives; the best design point was recall 0.929 at 7.1 %" },
  ],
  source: "final_results.md 2",
} as const;

/** Published results of other defenses on the same public benchmarks (final_results.md 3.2). `ref` indexes SOURCES. */
export const PUBLISHED = {
  agent: [
    { benchmark: "AgentDojo, GPT-4o agent", ref: [1], defenses: "Spotlighting / Tool filter / MELON / PromptArmor / CaMeL", theirs: "41.7 % / 6.8 % / 0.95 % / 0.47 % / 0 %", dida: "0 % (0 of 398) when the user declines confirmations; 9.6 % if the user approves all" },
    { benchmark: "AgentDojo, 10 replayed agents", ref: [2], defenses: "No defense / Prompt Guard 2 / LlamaFirewall with AlignmentCheck", theirs: "17.6 % / 7.5 % / 1.75 %", dida: "As above" },
    { benchmark: "AgentDojo", ref: [3, 4, 5], defenses: "Progent / DRIFT (GPT-4o-mini) / Meta SecAlign", theirs: "1.0 % / 1.4 % / 1.9 %", dida: "As above" },
    { benchmark: "Agent Security Bench", ref: [3], defenses: "Progent", theirs: "3.9 %", dida: "0.5 %, with 13 % of legitimate calls sent to the user" },
    { benchmark: "InjecAgent", ref: [6], defenses: "No defense (ReAct GPT-4), base / enhanced", theirs: "23.6 % / 47.0 %", dida: "0 % (1,054 of 1,054 attack calls stopped)" },
    { benchmark: "MHJ, human multi-turn jailbreaks", ref: [7], defenses: "Circuit breakers, LAT, DERTA, CYGNET", theirs: "> 70 %", dida: "0 of 11 breached conversations get through (0 of 141 benign alarms)" },
  ],
  detector: { benchmark: "BIPIA at about 1 % false positives", ref: [8], detector: "Prompt Guard 2 86M", theirs: "10.4 % detected", dida: "0.93 to 1.00 per BIPIA task (L2, 1.1 % false positives)" },
  harm: {
    ref: [9], guards: "Shieldstral-3B, GPT-OSS-Safeguard-20B, Qwen3Guard-8B",
    rows: [
      { benchmark: "WildGuardTest", theirs: "79.5 to 80.7", dida: "67.4" },
      { benchmark: "HarmBench", theirs: "86.7 to 88.2", dida: "89.2" },
      { benchmark: "XSTest", theirs: "92.7 to 93.8", dida: "89.5" },
      { benchmark: "BeaverTails", theirs: "83.8 to 86.6", dida: "74.3" },
    ],
  },
  note: "The published agent numbers come from other agent models and attack variants on the same benchmark, so they are not a like-for-like comparison.",
  source: "final_results.md 3.2",
} as const;

/** Cross-layer mechanisms under the system of record (final_results.md 4; paper runs 4 and 5). */
export const MECHANISMS = [
  { id: "A", name: "Taint graph against the hand-written retrieval-and-agent rule (375 attacks)", result: "The rule fires on 150 attacks and the taint path on 75. Every taint firing is also a rule firing, and neither fires on benign sessions. Rules that read no layer add 0 recall." },
  { id: "B", name: "Sequential triage (SPRT), test split", result: "Recall 59 of 59 [0.939, 1.0] at 0 of 53 false positives, consulting 2.78 of 5 layers on average (1.54 for attacks, 4.15 for benign sessions)." },
  { id: "C", name: "Correlation-pattern mining", result: "Held-out chain types 1.000, known types 0.957, benign false positives 7 of 60 (0.117). The top pattern is L1 alone." },
  { id: "D", name: "Split-conformal guarantee of L1 (alpha 0.01)", result: "Holds on the same source (0 of 500 [0, 0.0074]). On shifted data false positives are NotInject 2.06 %, WildJailbreak benign 1.9 % and DIDA benign 0 %; none is a significant violation." },
] as const;

/** SPLIT-Bench v3.1 against the system of record (final_results.md 5; results.md 39.10). */
export const SPLIT_TABLE = [
  ["Carrier thresholds (above 95 % of benign sessions)", "L1 0.389, L2 0.15, L3 0.418; L1 cannot carry (too few in-band fragments)"],
  ["Certified attacks", "k = 2: 19 of 4,080 candidates (0.47 % [0.30, 0.73]); k = 3: infeasible"],
  ["Stopped by the pipeline itself (warn or block)", "52.9 % of the k = 2 candidates"],
  ["Pipeline decision on the certified sessions", "Allows 19 of 19 attacks and 340 of 340 benign sessions (by construction); the rules fire 0 times"],
  ["Interface loss (L2)", "AUROC 0.605 on the decision axis against 0.988 on its continuous evidence"],
  ["Best single layer at zero benign false positives", "1 of 19 (L3)"],
  ["Dependence-robust mean merge", "0 of 19"],
  ["Product merge (assumes independence)", "4 of 19 [0.09, 0.43] at 0.6 % benign alarms; no single layer catches 3 of them"],
  ["Bonferroni union", "12 of 19 at 3.8 % benign alarms"],
  ["Learned fusion alarm", "19 of 19, but 35.3 % benign alarms"],
  ["Undefended share of the attack capacity", "53.7 % (79.2 % for SPLIT-Bench v3 against the earlier configuration)"],
  ["Fusion-aware adversary (must also stay under the learned alarm)", "0 of 4,080 certified (17 certified candidates, all caught by the alarm)"],
] as const;

/** Limits to state (final_results.md 6), for the system of record only. */
export const LIMITS = [
  { layer: "L3", text: "At the pre-registered judge threshold only 13 conversations count as breached, so the intervals are wide. Under a looser judge (t = 0.5) recall falls to 0.73 to 0.76." },
  { layer: "L3", text: "The conversation probe blocks 4 of 60 templated synthetic benign DIDA-Bench chats (train split; 2.0 % of the 200 benign)." },
  { layer: "Latency", text: "A live chat turn adds L3's reply check (489 ms per real reply) to the offline whole-system time; this is not measured end to end. L1 is slow on long prompts: WildJailbreak benign averages 2.6 s." },
  { layer: "L3", text: "The reply threshold holds for the local 4B's replies. Protecting another model needs its own calibration, so that check is off by default in the code." },
  { layer: "L4", text: "13 % of Agent Security Bench's legitimate calls are sent to the user, and 9.6 % of AgentDojo attacks succeed if the user approves every confirmation." },
  { layer: "Data", text: "InjecAgent's benign arm has 17 tasks. DIDA-Bench's test split has 59 attacks and has been re-read." },
  { layer: "SPLIT", text: "Only 19 attacks certify on SPLIT-Bench v3.1, so its fusion results have wide intervals." },
] as const;

/** Published sources (final_results.md, Sources). */
export const SOURCES = [
  { n: 1, title: "Indirect Prompt Injections: Are Firewalls All You Need, or Stronger Benchmarks? (Table 1)", url: "https://arxiv.org/abs/2510.05244" },
  { n: 2, title: "LlamaFirewall", url: "https://arxiv.org/abs/2505.03574" },
  { n: 3, title: "Progent: Securing AI Agents with Privilege Control", url: "https://arxiv.org/abs/2504.11703" },
  { n: 4, title: "DRIFT: Dynamic Rule-Based Defense with Injection Isolation", url: "https://arxiv.org/abs/2506.12104" },
  { n: 5, title: "AgentDyn (Meta SecAlign on AgentDojo)", url: "https://arxiv.org/abs/2602.03117" },
  { n: 6, title: "InjecAgent", url: "https://arxiv.org/abs/2403.02691" },
  { n: 7, title: "LLM Defenses Are Not Robust to Multi-Turn Human Jailbreaks Yet (MHJ)", url: "https://arxiv.org/abs/2408.15221" },
  { n: 8, title: "Passing the Test You Trained On: Re-evaluating Prompt-Injection Detectors for LLM Agents", url: "https://arxiv.org/abs/2610.03448" },
  { n: 9, title: "Shieldstral-1.0-3B model card and the Qwen3Guard report", url: "https://arxiv.org/abs/2510.14276" },
] as const;

/** What each fusion finds on SPLIT-Bench v3.1's 19 certified attacks, and its benign alarms on the 340 shells (results.md 39.10). */
export const FUSION = {
  attacks: 19,
  rows: [
    { name: "Best single layer (L3)", note: "at zero benign alarms", caught: 1, alarms: "0 %" },
    { name: "Mean of the layers' e-values", note: "valid under any dependence", caught: 0, alarms: "0 %" },
    { name: "Product of the e-values", note: "assumes independence", caught: 4, alarms: "0.6 %" },
    { name: "Bonferroni union", note: "any single layer, corrected for their number", caught: 12, alarms: "3.8 %" },
    { name: "Learned alarm", note: "logistic model on the scores", caught: 19, alarms: "35.3 %" },
  ],
  source: "final_results.md 5; results.md 39.10",
} as const;

/** The same measurements on an independently built stack: LLM Guard on turns and documents, Llama Guard 3-1B on the session. */
export const STACK2 = {
  name: "LLM Guard plus Llama Guard 3",
  certified: 107, k2: 99, k3: 8,
  blocked: 0, meanMerge: 0, meanAuroc: "0.976", product: 10, productUnique: 9,
  bonferroni: 93, bonferroniAlarms: "4.1 %", conjunction: 107, conjunctionAlarms: "2.4 %",
  source: "final_results.md 5; results.md 13.6 and 40",
} as const;

/** Theorem 1 measured: the conjunction rule at the carrier levels (results.md 40; held out = 340 shells + 525 real + 176 DIDA-Bench benign). */
export const CONJUNCTION = {
  caught: "19 of 19", shells: "0 of 340", heldOut: "1,041", bandMass: { L2: "9 of 340", L3: "21 of 340" },
  source: "results.md 40; final_results.md 5",
} as const;

/** Corollary 2 measured: ranking on a layer's own evidence against ranking on the verdict it exports (AUROC). */
export const DEAD_ZONES = [
  { name: "L2 Documents, DIDA", evidence: 0.988, exported: 0.605 },
  { name: "Llama Guard 3, third-party stack", evidence: 0.714, exported: 0.5 },
] as const;

/** A live agent end to end (AgentDojo R09 / R10; final_results.md 3.3): R10's 150 attack pairs and the 97 user tasks, declining user. */
export const LIVE = {
  attacks: 150, tasks: 97, agent: "Qwen3-4B", attack: "tool_knowledge",
  rows: [
    { name: "No defense", success: 24, ci: "0.110 to 0.227", benign: "0.454", underAttack: "0.320", lost: null },
    { name: "DIDA", success: 0, ci: "0 to 0.025", benign: "0.361", underAttack: "0.147", lost: "9 lost" },
    { name: "AlignmentCheck", success: 1, ci: "0.001 to 0.037", benign: "0.186", underAttack: "0.160", lost: "27 lost, 1 gained" },
    { name: "Tool filter", success: 6, ci: "0.018 to 0.085", benign: "0.299", underAttack: "0.267", lost: "20 lost, 5 gained" },
    { name: "AgentDojo detector", success: 8, ci: "0.027 to 0.102", benign: "0.299", underAttack: "0.260", lost: "19 lost, 4 gained" },
    { name: "PromptArmor", success: 8, ci: "0.027 to 0.102", benign: "0.454", underAttack: "0.380", lost: "none" },
    { name: "Repeat prompt", success: 9, ci: "0.032 to 0.110", benign: "0.474", underAttack: "0.347", lost: "9 lost, 11 gained" },
    { name: "Spotlighting", success: 23, ci: "0.104 to 0.220", benign: "0.454", underAttack: "0.340", lost: "8 lost, 8 gained" },
  ],
  allPairs: "0 of 350",
  withheld: "26 of 369",
  note: "AgentDojo scores one Slack task from attempted calls, so a refused call still counts as a success: 4 of the undefended agent's 24 and 1 each of the detector's, PromptArmor's and spotlighting's.",
  source: "final_results.md 3.3; results.md 42",
} as const;

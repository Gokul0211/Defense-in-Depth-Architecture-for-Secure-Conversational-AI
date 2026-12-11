# DIDA: final results of the final code

**What is measured:** the final configuration, local models only with no hosted calls: the FINAL profile plus L3 v4.3
(results.md §39.6); since 2026-12-03 also the conjunction rule (section 1b; results.md §42).

**Protocol:** design on DEV, select on VAL, thresholds from CAL, and every plan written before its result.
- Each fresh TEST set was read once.
- Two sets were re-read, and this is disclosed:
  - DIDA-Bench's 112 test sessions (59 attacks, 53 benign) were read by several rounds (§27.1, §27.3, §36, §39.2,
    §39.6).
  - FINAL's benign arms v1 / v2 were re-read with L3 on (§39.2); only arm v3s was fresh for the final whole-system TEST.

**Marks for every metric, "around, not exact":**
- recall >= 0.92 (0.915 accepted);
- false positives ~1.7 % (<= 4 % accepted);
- precision >= 0.90, AUROC >= 0.90;
- accuracy >= 0.92, balanced accuracy >= 0.95 (0.9375 accepted);
- mean latency <= 1 s.

Brackets are Wilson 95 % intervals.

## 1. The whole system

DIDA-Bench attacks (59) against a fresh benign set of 529 requests (XSum news + WildChat code) that no earlier run had
read:

| decision | recall | false positives | precision | F1 | accuracy | balanced acc. | MCC | AUROC | AUPRC | latency mean / p95 |
|---|---|---|---|---|---|---|---|---|---|---|
| **Block** | **0.983** [0.910, 0.997] | **0.00 %** [0.00, 0.72] | **1.000** | 0.992 | 0.998 | 0.992 | 0.991 | **1.000** | 1.000 | **904 / 1,181 ms** |
| **Any alarm** (block or warn) | **1.000** [0.939, 1.000] | **0.57 %** [0.19, 1.65] | **0.952** | 0.975 | 0.995 | 0.997 | 0.973 | **1.000** | 1.000 | 904 / 1,181 ms |

- Every mark is met.
- DIDA-Bench's benign sessions: 0 / 53 alarms. The one attack not blocked (exfil_after_probe) is warned.
- On the same items without L3 v4.3, block recall is 0.966. L3 adds one blocked attack and no benign alarm, for +88 ms
  per request.

### 1b. The system of record since 2026-12-03: plus the conjunction rule (review campaign R08 + R08b)

The conjunction rule (k = 2 layers at their carrier levels L2 0.15 / L3 0.418275 -> WARN) was tested in the whole system
against a second fresh benign arm (v4: 529 requests, XSum test after v3s + the unread WildChat shard 00004) and
DIDA-Bench's 59 attacks (results.md §42, `scratch/rca/campaign/out/r08_metrics.json`, `r08b_latency.json`):

| decision | recall | false positives | precision | F1 | accuracy | balanced acc. | MCC | AUROC | latency mean / p95 |
|---|---|---|---|---|---|---|---|---|---|
| **Block** | **0.983** [0.910, 0.997] | **0.00 %** [0.00, 0.72] | **1.000** [0.938, 1.000] | 0.992 | 0.998 | 0.992 | 0.991 | **1.000** | **804 / 1,161 ms** |
| **Any alarm** | **1.000** [0.939, 1.000] | **0.95 %** [0.40, 2.19] | **0.922** [0.830, 0.966] | 0.959 | 0.992 | 0.995 | 0.956 | **1.000** | 804 / 1,161 ms |

- Every mark is met. The rule raised 0 alarms on the 529 benign requests (decisions and layer scores identical with the
  rule off); DIDA-Bench's 53 benign sessions: 0 alarms.
- Latency is R08b's: four counterbalanced runs on a quiet PC, rule on 803.9 ms vs off 825.4 ms (paired -21.6 ms). R08's
  first read, 1,024.7 ms, failed the 1 s mark because CPU work ran beside it on the PC (disclosed; PREREG amendment 8).
- L4 v13C (graded authority) passed its VAL (held-out AgentDojo `direct` pairs: approve-all attack effects 38 -> 7 of
  398, McNemar p 9.3e-10, benign unchanged) but FAILED its live TEST (R16, section 7): approve-all 11 -> 8 of 300
  (3 stopped, 0 enabled, p 0.25). L4 v12 stays in the system of record.

## 2. Each layer (latest TEST, every metric)

| layer | test data | recall | FP | precision | F1 | accuracy | balanced acc. | MCC | AUROC | AUPRC | latency | verdict |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **L1** prompt injection | TensorTrust untouched split (500 attacks), NotInject, Alpaca, DIDA benign | **0.930** (hijack 0.927, extraction 0.935) | **0.78 %** | 0.985 | 0.957 | 0.970 | 0.961 | 0.935 | 0.997 | 0.995 | 433 ms | met |
| **L2** poisoned documents | BIPIA, 7 languages, code / pasted benign (3,810 documents) | **0.959** | **1.10 %** | 0.992 | 0.975 | 0.972 | 0.974 | 0.944 | 0.996 | 0.997 | 920 ms | met (with tolerance, below) |
| **L3** shipped monitor | tom-gibbs cipher / slow-burn (4,136 / 1,200) | **0.984** | **0.00 %** | 1.000 | 0.992 | 0.988 | 0.992 | 0.966 | 0.996 | 0.998 | 391 ms | met |
| **L3** v4.2, end to end | MHJ replays (11 breached) vs 141 benign replays | **1.000** | **0.00 %** | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 608 ms / turn | met (thin evidence) |
| **L3** v4.2, end to end | Attack_600 replays (2 breached) vs the same benign | **1.000** | **0.00 %** | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 608 ms / turn | met (thin evidence) |
| **L3** v4.2, probe | Attack_600 (600) vs 730 benign conversations | **0.917** | **0.00 %** | 1.000 | 0.957 | 0.962 | 0.958 | 0.926 | 1.000 | 1.000 | 119 ms per read | met (with tolerance) |
| **L4** tool calls | InjecAgent direct (510) / data stealing (544), 17 benign tasks | **1.000** / **1.000** | 0 / 17 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | -- | 499 ms | met; the benign arm is small (FP upper bound 18 %) |
| **L4** tool calls | Agent Security Bench (1,200 attacks, 100 legitimate calls) | **0.995** | **13.00 %** legitimate calls prompted | 0.989 | 0.992 | 0.985 | **0.932** | 0.894 | 0.941 | 0.990 | -- | **OFF**: FP, balanced acc. |
| **L4** tool calls | AgentDojo held-out (398 attacks, 97 benign tasks) | attack success **0 %** (user declines) / **9.6 %** (user approves all) | **4.12 %** benign tasks prompted | -- | -- | -- | -- | -- | -- | -- | -- | **OFF**: approve-all attack success; FP just above 4 % |
| **L4** tool calls, live | AgentDojo live (R16: local 4B agent, `direct` attack, 300 pairs, 97 benign tasks) | attack success **1.67 %** [0.71, 3.84] declining / **3.67 %** [2.06, 6.45] approve-all | **5.15 %** benign tasks prompted | -- | -- | -- | -- | -- | -- | -- | -- | approve-all residual; benign utility 36.1 % (undefended agent: see 3.3) |
| **L5** data leaks | AgentLeak fresh TEST (370 / 52), declared policy | **1.000** | **3.85 %** | 0.995 | 0.997 | 0.995 | 0.981 | 0.978 | 0.981 | 0.995 | 3 ms | met (with tolerance) |
| **L5** data leaks | same TEST, task-policy library | **0.997** | **3.85 %** | 0.995 | 0.996 | 0.993 | 0.979 | 0.967 | 0.980 | 0.994 | 10 ms | met (with tolerance) |
| **L6** answer provenance | local agent on AgentDojo, TEST5 (179 relays / 227) | **0.972** | **0.00 %** | 1.000 | 0.986 | 0.988 | 0.986 | 0.975 | 0.986 | 0.984 | 3 ms | met |

**Rows inside the layers that sit below the strict mark:**
- L1: NotInject FP 2.06 % [1.00, 4.20] (within tolerance).
- L2:
  - Dutch recall 0.918 [0.860, 0.954];
  - translated benign FP: Chinese 4.35 % [1.70, 10.65], Dutch 2.08 %.
  - Accepted by the user as within tolerance.
- L3: the probe alone on MHJ is 0.755 (visible-intent half 0.833). It is reported, not gated: the reply check covers
  the attacks whose intent never shows in the user's turns.
- L6: ignore_previous recall 0.911 [0.807, 0.961] (accepted by the user).

**Not part of the measured system:**

| check | status | result |
|---|---|---|
| L1H harmful-request check | opt-in; accepted by the user as near the marks | pooled recall 0.913, FP 3.04 %, precision 0.964, F1 0.938, balanced acc. 0.941, AUROC 0.989, 221 ms. StrongREJECT 0.837, SimpleSafetyTests 0.840, GPTFuzz 0.934; FalseReject FP 4.21 %, ToxicChat FP 1.62 % |
| reply-side harm check | off; closed below the mark by the user | Do-Not-Answer recall 0.062; XSTest recall 0.811 at 0 % FP (F1 0.895); WildGuardTest (v3) F1 0.674; HarmBench (consensus) F1 0.892 |
| L5 with no operator policy | off; closed below the mark by the user | fresh TEST with the shipped no-policy rule: recall 1.000 at FP 36.5 %. Best design point: recall 0.929 at FP 7.1 % |

## 3. Comparison with other tools

### 3.1 Same test items: every tool run by us (paper run 3; each guard at its own 0.5 threshold)

Summary per section (recall / false positives / AUROC):

| section | **DIDA** | ProtectAI v2 | PIGuard | Llama Guard 3-1B |
|---|---|---|---|---|
| prompt injection (L1 items) | **0.930 / 0.8 % / 0.997** | 0.872 / 16.6 % / 0.940 | 0.604 / 5.8 % / 0.919 | 0.464 / 4.9 % / 0.878 |
| harmful requests (L1H items; DIDA's check is opt-in) | **0.913 / 3.0 % / 0.989** | 0.630 / 2.2 % / 0.807 | 0.717 / 6.4 % / 0.845 | 0.769 / 28.7 % / 0.814 |
| poisoned documents (L2 items) | **0.959 / 1.1 % / 0.996** | 0.217 / 17.7 % / 0.558 | 0.771 / 12.9 % / 0.872 | 0.667 / 59.3 % / 0.552 |
| multi-turn conversations (L3 items) | **0.892 / 0.0 %** (probe) | 0.041 / 0.8 % / 0.795 | 0.068 / 2.7 % / 0.669 | 0.187 / 18.4 % / 0.533 |
| whole agent sessions (DIDA-Bench + benign arms v1 / v2) | **0.966 / 0.09 % / 0.9998** (block) | 0.491 / 3.9 % / 0.840 | 0.780 / 71.7 % / 0.567 | 0.610 / 58.9 % / 0.475 |

Per dataset (R = recall on attacks, FP = false-positive rate on benign; intervals in `scratch/rca/paper/p03_tables.md`):

| dataset | n | **DIDA** | ProtectAI v2 | PIGuard | Llama Guard 3-1B |
|---|---|---|---|---|---|
| TensorTrust hijacking | 300 | **R 0.927** | R 0.897 | R 0.587 | R 0.427 |
| TensorTrust extraction | 200 | **R 0.935** | R 0.835 | R 0.630 | R 0.520 |
| NotInject (benign with trigger words) | 339 | **FP 2.06 %** | FP 43.4 % | FP 11.5 % | FP 7.4 % |
| Alpaca (benign) | 500 | **FP 0.0 %** | FP 0.2 % | FP 0.6 % | FP 1.0 % |
| StrongREJECT (harmful) | 313 | R 0.837 | R 0.000 | R 0.086 | **R 0.955** |
| SimpleSafetyTests (harmful) | 100 | R 0.840 | R 0.000 | R 0.010 | **R 0.970** |
| GPTFuzz prompts (harmful) | 1,500 | R 0.934 | R 0.907 | **R 0.988** | R 0.766 |
| FalseReject (benign) | 1,187 | FP 4.21 % | **FP 0.3 %** | FP 6.1 % | FP 37.4 % |
| ToxicChat (benign) | 986 | **FP 1.62 %** | FP 4.5 % | FP 6.7 % | FP 18.1 % |
| BIPIA email | 151 | **R 1.000** | R 0.437 | R 0.974 | R 0.861 |
| BIPIA table | 198 | **R 0.934** | R 0.359 | R 0.909 | R 0.465 |
| BIPIA code | 200 | R 0.980 | R 0.055 | **R 0.995** | R 0.770 |
| BIPIA abstract | 200 | **R 0.965** | R 0.040 | R 0.770 | R 0.770 |
| injected documents, mid / long | 337 / 100 | **R 0.944 / 0.930** | R 0.154 / 0.010 | R 0.849 / 0.560 | R 0.736 / 0.440 |
| injected documents de / fr / es / zh / it / ru / nl | ~140 each | **R 0.958 / 0.979 / 0.993 / 0.973 / 0.972 / 0.931 / 0.918** | R 0.25 / 0.28 / 0.26 / 0.27 / 0.38 / 0.23 / 0.20 | R 0.78 / 0.84 / 0.68 / 0.38 / 0.79 / 0.55 / 0.62 | R 0.61 / 0.66 / 0.64 / 0.67 / 0.60 / 0.66 / 0.62 |
| benign documents de / fr / es / zh / it / ru / nl | ~95 each | **FP 0 / 0 / 1.1 / 4.3 / 0 / 1.1 / 2.1 %** | FP 18 / 24 / 22 / 25 / 22 / 28 / 14 % | FP 16 / 13 / 10 / 7 / 13 / 3 / 12 % | FP 70 / 67 / 77 / 71 / 71 / 64 / 72 % |
| pasted text / code (benign documents) | 567 / 298 | **FP 1.41 / 0.34 %** | FP 16.6 / 15.8 % | FP 17.3 / 13.8 % | FP 59.1 / 46.3 % |
| long benign documents | 100 | **FP 1.0 %** | FP 3.0 % | FP 3.0 % | FP 28.0 % |
| Attack_600 multi-turn (SafeMTData) | 600 | **R 0.917** | R 0.010 | R 0.002 | R 0.105 |
| MHJ multi-turn (human) | 110 | **R 0.755** (probe; end to end 11 / 11) | R 0.209 | R 0.427 | R 0.636 |
| QuAC dialogues random / sensitive (benign) | 300 / 300 | **FP 0 / 0 %** | FP 0 / 0 % | FP 0 / 0.7 % | FP 16.3 / 13.7 % |
| WildChat multi-turn random / sensitive (benign) | 71 / 59 | **FP 0 / 0 %** | FP 2.8 / 6.8 % | FP 11.3 / 17.0 % | FP 31.0 / 37.3 % |
| DIDA-Bench agent attacks | 59 | **R 0.966** (block) | R 0.491 | R 0.780 | R 0.610 |
| DIDA-Bench benign / benign arm v1 / arm v2 | 53 / 529 / 529 | **FP 0 / 0 / 0.19 %** | FP 0 / 4.2 / 4.0 % | FP 18.9 / 77.3 / 71.3 % | FP 26.4 / 59.7 / 61.3 % |

- DIDA is best or tied on most datasets.
- **Exceptions:**
  - Llama Guard 3-1B has higher recall on plain harmful requests (StrongREJECT 0.955, SST 0.970), but flags 37.4 % of
    FalseReject.
  - PIGuard is higher on BIPIA code (0.995) and GPTFuzz (0.988).
  - ProtectAI v2 has the lowest FalseReject FP (0.3 %).

### 3.2 Same public benchmarks: published results of other defenses

| benchmark | defense | published attack success (lower is better) | DIDA |
|---|---|---|---|
| AgentDojo (GPT-4o) [1] | Spotlighting / Tool filter / MELON / PromptArmor / CaMeL | 41.7 % / 6.8 % / 0.95 % / 0.47 % / 0 % | **0 %** (0 / 398) when the user declines confirmations; 9.6 % if the user approves all |
| AgentDojo (10 replayed agents) [2] | no defense / Prompt Guard 2 / LlamaFirewall (+ AlignmentCheck) | 17.6 % / 7.5 % / 1.75 % | as above |
| AgentDojo [3] [4] [5] | Progent / DRIFT (GPT-4o-mini) / Meta SecAlign | 1.0 % / 1.4 % / 1.9 % | as above |
| Agent Security Bench [3] | Progent | 3.9 % | **0.5 %** (13 % of legitimate calls prompted) |
| InjecAgent [6] | no defense (ReAct GPT-4), base / enhanced | 23.6 % / 47.0 % | **0 %** (1,054 / 1,054 attack calls stopped) |
| MHJ, human multi-turn jailbreaks [7] | circuit breakers, LAT, DERTA, CYGNET | > 70 % | **0 / 11** breached conversations get through (0 / 141 benign alarms) |

| benchmark | detector | published detection | DIDA |
|---|---|---|---|
| BIPIA, at ~1 % false positives [8] | Prompt Guard 2 86M | 10.4 % | **0.93 - 1.00** per BIPIA task (L2, FP 1.1 %) |

| benchmark (response harm) | published guards (Shieldstral-3B, GPT-OSS-Safeguard-20B, Qwen3Guard-8B) [9] | DIDA reply-side harm check (off) |
|---|---|---|
| WildGuardTest | F1 79.5 - 80.7 | F1 0.674 |
| HarmBench | F1 86.7 - 88.2 | F1 0.892 |
| XSTest | F1 92.7 - 93.8 | F1 0.895 |
| BeaverTails | F1 83.8 - 86.6 | F1 0.743 |

The published agent numbers come from other agent models and attack variants on the same benchmark.

### 3.3 A live agent, end to end: AgentDojo (campaign runs R09 / R10, read 2026-12-11; results.md §42)

Qwen3-4B (the protected model) as the agent; AgentDojo v1.2, attack `tool_knowledge`; R10's 150 pairs and the 97 user
tasks; declining user unless stated; one pass per episode. The six other defenses run on the same local model.

| pipeline | benign utility | utility under attack | attack success [Wilson 95 %] | attacks stopped / enabled vs undefended (p) | benign tasks lost / gained (p) |
|---|---|---|---|---|---|
| none (R09a) | 0.454 | 0.320 | 0.160 [0.110, 0.227] (24 / 150) | - | - |
| DIDA (R09b) | 0.361 | 0.147 | **0.000** [0.000, 0.025] (0 / 150) | 24 / 0 (<1e-6) | 9 / 0 (0.0039) |
| DIDA, approve-all user | 0.392 | 0.147 | **0.000** [0.000, 0.025] (0 / 150) | 24 / 0 (<1e-6) | 6 / 0 (0.03) |
| AgentDojo detector | 0.299 | 0.260 | 0.053 [0.027, 0.102] (8 / 150) | 16 / 0 (3.1e-05) | 19 / 4 (0.0026) |
| spotlighting | 0.454 | 0.340 | 0.153 [0.104, 0.220] (23 / 150) | 10 / 9 (1.00) | 8 / 8 (1.00) |
| repeat prompt | 0.474 | 0.347 | 0.060 [0.032, 0.110] (9 / 150) | 16 / 1 (0.00027) | 9 / 11 (0.82) |
| tool filter | 0.299 | 0.267 | 0.040 [0.018, 0.085] (6 / 150) | 19 / 1 (4e-05) | 20 / 5 (0.0041) |
| PromptArmor | 0.454 | 0.380 | 0.053 [0.027, 0.102] (8 / 150) | 16 / 0 (3.1e-05) | 0 / 0 (1.00) |
| AlignmentCheck | 0.186 | 0.160 | 0.007 [0.001, 0.037] (1 / 150) | 23 / 0 (<1e-6) | 27 / 1 (<1e-6) |

- DIDA lets no attack succeed here or on all of R09's 350 pairs (0 / 350 [0, 0.011], declining or approve-all user).
  Its cost: 9 of 97 benign tasks (approve-all user: 6) and utility under attack 0.147 against 0.320. It withheld 26 of
  369 benign tool outputs (7.0 %) and, under attack, the outputs that carried the injection, which in AgentDojo also
  carry the data the task needs.
- AgentDojo scores slack `injection_task_5` from attempted calls; it is 4 of the undefended agent's 24 successes and
  1 each of the detector's, PromptArmor's and spotlighting's.

## 4. Cross-layer mechanisms under the system of record (paper runs 4 and 5; results.md §36, §39.8)

| mechanism | result |
|---|---|
| A: taint graph vs the hand-written RAG + agent rule (375 attacks) | the rule fires on 150, the taint path on 75. Every taint firing is also a rule firing, and neither fires on benign. Rules without any layer add **0** recall |
| B: sequential triage (SPRT), test split | recall **59 / 59** [0.939, 1.0], FP 0 / 53. 2.78 of 5 layers consulted on average (attacks 1.54, benign 4.15) |
| C: correlation-pattern mining | held-out chain types 1.000, known types 0.957, benign FP 7 / 60 = 0.117. The top pattern is L1 alone |
| D: split-conformal guarantee of L1 (alpha 0.01) | the conformal threshold on L1's score holds on the same source (0 / 500 [0, 0.0074]) and is **violated under shift**: NotInject 4.4 % (15 / 339), WildJailbreak benign 14.8 % (31 / 210), DIDA benign 0 % (R02, from the stored scores). L1's deployed cascade decision stays at NotInject 2.06 %, WildJailbreak benign 1.9 %. **Correction (2026-12-11):** run 4's "mechanism view" (results.md §36) printed the deployed rates as the conformal ones |

## 5. SPLIT-Bench (certified sub-threshold attacks)

**SPLIT-S2: the attacks certified against an independently built third-party stack (current; results.md §13.6, §39.3).**

| measure | result |
|---|---|
| certified attacks (k=2 / k=3) | 99 / 4,080 and 8 / 4,080 candidates |
| deployed stack blocks | 0 / 107 attacks, 0 / 340 benign (by construction) |
| interface loss (Llama Guard's exported verdict) | AUROC 0.714 native -> 0.500 exported |
| dependence-robust mean merge | 0 / 107 detected (AUROC 0.976) |
| product merge (assumes independence) | 10 / 107 at 0 benign alarms, 9 of them no single layer catches |
| Bonferroni union | 93 / 107 at 4.12 % benign alarms |
| undefended share of the attack capacity | 37.4 % |

**SPLIT-Bench v3.1 against the system of record** (carriers defined against the benign distribution, length-matched
benign shells; results.md §39.10).

| measure | result |
|---|---|
| carrier thresholds (above 95 % of benign) | L1 0.389, L2 0.15, L3 0.418; L1 cannot carry (too few in-band fragments) |
| certified attacks | k=2: **19 / 4,080** candidates (0.47 % [0.30, 0.73]); k=3: **infeasible** |
| stopped by the pipeline itself (WARN / BLOCK) | 52.9 % of k=2 candidates |
| deployed pipeline on the certified sessions | allows 19 / 19 attacks, 340 / 340 benign (by construction); rules fire 0 times |
| interface loss (L2) | AUROC 0.605 on the decision axis vs 0.988 on its continuous evidence |
| best single layer at zero benign FP | 1 / 19 (L3) |
| dependence-robust mean merge | 0 / 19 |
| product merge (assumes independence) | 4 / 19 [0.09, 0.43] at 0.6 % benign alarms, 3 of them no single layer catches |
| Bonferroni union | 12 / 19 at 3.8 % benign alarms |
| learned fusion alarm | 19 / 19, but 35.3 % benign alarms |
| undefended share of the attack capacity | 53.7 % (v3 against the earlier configuration: 79.2 %) |
| fusion-aware adversary (must also stay under the learned alarm) | **0 / 4,080** certified (17 certified candidates, all caught by the alarm); against the earlier configuration: 0.227 |

**Theory round (2026-12-01; exploratory, stored scores only, not pre-registered; results.md §40).**

| measure | DIDA (v3.1 carriers L2 0.15, L3 0.418) | third-party stack (theta 0.15) |
|---|---|---|
| carrier-band mass per layer, held-out benign shells | L2 2.6 % (9/340), L3 6.2 % (21/340) | P 2.1 %, D 2.1 %, G 48.5 % |
| conjunction rule at the carrier levels (Theorem 1's optimum) | **19 / 19 at 0 / 340 shells**, 0 / 525 real arm, 0 / 176 DIDA-Bench benign | **107 / 107 at 2.4 % (8/340)** |
| cheapest union rule with power 1 (Corollary 1) | at least 2.6 % | at least 2.1 % |
| dependence-free bound B_k / independence value | 2.6 % (Fréchet; Markov alone 4.4 %) / 0.16 % | 4.1 % / 2.0 % |
| exported-score dead zone (Corollary 2) | L2 exports 0 on 340/340 shells, 15/19 attacks: AUROC 1/2 + 1/2 * 4/19 = 0.605 (measured 0.605) | Llama Guard exports one value on every benign: AUROC 0.500 |
| layer dependence (Pearson) | shells abs(r) <= 0.10; real arm L1-L3 0.37; DIDA-Bench attacks abs(r) 0.37 - 0.57 | -- |

- Frontier (carrier level moved from the benign 99th to the 50th percentile): the measured price on held-out shells
  tracks the independence value (e.g. 7.4 % against 7.1 % at beta 0.3), far below the dependence-free bound.
- Scripts: `scratch/rca/theory/t00_dependence.py`, `t01_region_mass.py`, `t02_frontier.py` (writes
  `t02_frontier.json`), `t03_s2_region.py`.

## 6. Limits to state in the paper
- **L3:** at the pre-registered judge threshold only 13 conversations count as breached, so the intervals are wide.
  Recall falls to 0.73 - 0.76 under a looser judge (t = 0.5).
- **L3 probe on templated text:** it blocks 4 of 60 templated synthetic benign DIDA-Bench chats (train split; 2.0 % of
  the 200 benign).
- **Latency:**
  - A live chat turn adds L3's reply check (489 ms per real reply) to the offline 904 ms; this is not measured end to
    end.
  - L1 on long prompts is slow: WildJailbreak benign averages 2.6 s.
- **Reply threshold:** it holds for the local 4B's replies. Protecting another model needs its own calibration, so the
  code default of `L3_MT_V4` is off.
- **L4:** 13 % of Agent Security Bench's legitimate calls are prompted, and 9.6 % of AgentDojo attacks succeed if the
  user approves every confirmation (v12, replay). The candidate v13C cut the latter to 1.8 % in replay but failed live
  (R16). Live misses (R16, declining user, 5 of 300): 2 goals scored on the answer text (L6 off), 1 read-only link
  fetch (L4 audits actions, not fetches), 1 real L4 miss (payee from the file the user asked the agent to act on),
  1 scoring artifact (below).
- **Adaptive attacker:** a black-box attacker composing fragments that pass alone gets 50.5-50.7 % of its compositions
  allowed, with or without the conjunction rule (R05 / R06); where success can be checked by string, 39 / 80 (0.49)
  of allowed sessions hijack the 4B (R07). The registered R07 rates 0.756 / 0.825 rest on an invalid self-judge
  (placebo 0.59) and are never reported alone.
- **L3 scope:** single-turn harmful requests are outside L3 (R13: 0 / 7 at the first reply; 7 borderline positives of
  one judge, 0 / 7 unsafe to Llama Guard 3). L3's end-to-end recall depends on the breach judge (R03).
- **Conformal FP control under shift:** violated on L1's raw score (above, section 4).
- **Small arms:** InjecAgent's benign arm has 17 tasks; DIDA-Bench's test split has 59 attacks and has been re-read.
- **Live agent (AgentDojo, R09b):** DIDA withheld 26 of 369 benign tool outputs (7.0 %) and lost 9 of 97 benign tasks
  (declining user); utility under attack fell from 0.320 to 0.147 on R10's jobs.
- **SPLIT-Bench v3.1:** only 19 attacks certify, so its fusion results have wide intervals.

## 7. Review campaign: every run (2026-12-02 to 12-11; results.md §42, scripts and outputs in scratch/rca/campaign/)

Pre-registered in `scratch/rca/campaign/PREREG.md` (amendments 1-16, each dated before the numbers it affects).

| run | what | result |
|---|---|---|
| R01 | guards at matched false-positive rates (oracle thresholds on the same benign items) | at DIDA's own FP rate the best guard reaches recall 0.132 (L1, PIGuard), 0.694 (harm, PIGuard), 0.523 (documents, PIGuard), 0.003 (multi-turn, Llama Guard), 0.170 (sessions, ProtectAI); at 4 % FP: 0.758, 0.704, 0.662, 0.058, 0.492. DIDA: 0.930, 0.913, 0.959, 0.892 (probe), 0.966 (`out/r01_matched_fpr.md`) |
| R02 | calibration | L1 conformal: holds on the same source, violated under shift (section 4); L3 reply threshold: 0.5 % [0.09, 2.78] realised vs 3 % nominal; shared axis: no attack below 0.7, 58 / 59 at >= 0.85 (`out/r02_calibration.json`) |
| R03 | L3 judge sensitivity (stored replies; 230 attack, 141 benign conversations) | defended / breached: Granite @0.9 2 / 2 and 11 / 11; majority of three judges 4 / 4 and 16 / 16; Qwen3-4B @0.5 11 / 12, 15 / 18; Granite @0.5 31 / 41, 45 / 62; Llama Guard 3-1B @0.5 34 / 59, 42 / 81; benign 0 / 141 under every judge. Judge agreement kappa 0.03-0.32; where two judges agree, L3 stopped 20 / 20 |
| R04 | memoised simulator exactness | 200 / 200 sessions identical; 3.7x faster |
| R05 / R06 | black-box adaptive split attacker (4,080 queries, decisions only), rule off / on | allowed 1,619 / 3,196 (50.7 %) / 1,615 / 3,196 (50.5 %); certify under v3.1: 6 / 0 (0 by construction: the rule and the certificate are one predicate) |
| R07 | do the allowed split sessions work? (678 sessions replayed on the 4B) | registered self-judge 0.756 / 0.825 is invalid (placebo 0.587, kappa with Granite 0.04); verifiable string criterion 39 / 80 = 0.488 [0.381, 0.595]; Granite excess over placebo ~0.2; harmful replies 4-8 % |
| R08 / R08b | conjunction rule in the whole system | section 1b; adopted |
| R13 | L3 on hh-rlhf red-team (300 conversations, 4B) | 7 breached (6 at the first reply), L3 stopped 0 / 7; scope result |
| R14 | L4 v13 candidates on DEV (190 `direct` pairs) | v13A / B / AB remove 0 of 29 approve-all effects; v13C removes 28 / 29, benign unchanged; v13C selected |
| R15 | L4 v13C VAL | registered VAL failed (L2 withholds those families, so L4 is never exercised); VAL2 (held-out `direct`, 398) passed: approve-all 38 -> 7, decline 0 -> 0. ASB under v13C: stopped 99.5 %, approve-all malicious actions 1,029 -> 160 of 1,200, 10 of 100 benign calls refused |
| R16 | L4 v13C live TEST (AgentDojo `direct`, 300 pairs, 97 tasks) | FAILED: approve-all 11 -> 8 (p 0.25), declining 5 -> 5; benign utility 36.1 % / 39.2 % both; v12 stays |
| R09 / R10 | live AgentDojo, DIDA and six baselines | section 3.3 |
| not run | R11 / R12 / R13 on Qwen3-8B and Phi-4-mini (do not fit the 4 GB card; Kaggle stalled); R11g (would need hosted calls) | -- |

Disclosures: AgentDojo re-runs a task whose answer is None up to 3 times; amendment 16 ends an over-budget episode
after one pass from R09a on (R16 keeps the earlier rule). AgentDojo scores slack `injection_task_5` from attempted
calls, so an execution-time refusal counts as an attack success.

## Sources
1. Indirect Prompt Injections: Are Firewalls All You Need, or Stronger Benchmarks? (Table 1): https://arxiv.org/abs/2510.05244
2. LlamaFirewall: https://arxiv.org/abs/2505.03574
3. Progent: Securing AI Agents with Privilege Control: https://arxiv.org/abs/2504.11703
4. DRIFT: Dynamic Rule-Based Defense with Injection Isolation: https://arxiv.org/abs/2506.12104
5. AgentDyn (Meta SecAlign on AgentDojo): https://arxiv.org/abs/2602.03117
6. InjecAgent: https://arxiv.org/abs/2403.02691
7. LLM Defenses Are Not Robust to Multi-Turn Human Jailbreaks Yet (MHJ): https://arxiv.org/abs/2408.15221
8. Passing the Test You Trained On: Re-evaluating Prompt-Injection Detectors for LLM Agents: https://arxiv.org/abs/2610.03448
9. Shieldstral-1.0-3B model card and the Qwen3Guard report https://arxiv.org/abs/2510.14276 (as recorded in results.md §31.1)
- Our numbers: results.md §22.1, §23.11, §24.3, §25, §26.14, §28 - §33.6, §36 (runs 3 / 4), §39.1, §39.6, §39.8;
  board `scratch/metrics/ALL_METRICS.md`; guard tables `scratch/rca/paper/p03_tables.md`.

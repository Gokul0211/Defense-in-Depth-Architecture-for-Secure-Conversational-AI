<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo/dida-logo-dark.svg">
  <img alt="DIDA: Defense-in-Depth Architecture" src="assets/logo/dida-logo-light.svg" width="520">
</picture>

### Defense-in-Depth Architecture for Secure Conversational AI

A runtime proxy that screens every prompt, retrieved document, conversation, tool call and reply of an LLM agent,
with five layers and an evidence bus they share. It runs on local models only, on a 4 GB laptop GPU.

[Results](#results) · [Review campaign](#campaign) · [How it works](#how-it-works) · [Do layers compose?](#do-layers-compose) ·
[Limits](#limits) · [Run it](#run-it) · [Reproduce](#reproduce)

</div>

---

## What it is

- **Five layers**, each with its own threshold: L1 reads the prompt, L2 retrieved documents and tool output, L3 the
  conversation, L4 every tool call before it runs, L5 the reply before anyone receives it.
- **An evidence bus** that every layer writes to. Correlation rules read the whole session, so two layers that are
  each only borderline can still raise a warning together.
- **Local models only**: a 4-bit Qwen3-4B, small classifiers and linear probes. No hosted model call is needed to
  defend.
- **A website and a console** (`web/`): the architecture, the measured results, a playground for each layer and a chat
  assistant that runs behind all five layers.
- **A measured record**: every number below comes from [`final_results.md`](final_results.md). The full log of every
  run, including failed candidates and corrections, is [`results.md`](results.md).

<a id="results"></a>

## Results

### The whole system

Every layer and the evidence bus together, run as one pipeline over whole agent sessions, on a frozen local-only
configuration. Three whole-system runs, each pre-registered before its first number. Brackets are Wilson 95 % intervals.

- **Attacks:** DIDA-Bench's 59 agent attacks. The project writes no new attack text, so every run re-reads them
  (disclosed).
- **Benign:** DIDA-Bench's 53 benign sessions, plus benign arms of 529 agent requests each, built from real documents
  (news articles from XSum and NewsQA, and code answers from WildChat). Each arm uses documents no earlier arm used, and
  each fresh arm was read once. Over the three runs: 2,116 benign requests from real documents.

| run | benign set | decision | recall | false positives | precision | F1 | accuracy | balanced acc. | MCC | AUROC | AUPRC | latency, mean / p95 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **FINAL whole-system run** | DIDA-Bench benign + arm 1 (582, re-read) | Block | **0.966** [0.885, 0.991] | **0.00 %** [0.00, 0.66] | 1.000 | 0.983 | 0.997 | 0.983 | 0.981 | 0.9998 | 0.9984 | 743 / 873 ms |
| | | Any alarm | 0.983 [0.910, 0.997] | 1.03 % [0.47, 2.23] | 0.906 | 0.943 | 0.989 | 0.986 | 0.938 | 0.9998 | 0.9984 | |
| | arm 2 (529, fresh) | Block | **0.966** [0.885, 0.991] | **0.19 %** [0.03, 1.06] | 0.983 | 0.974 | 0.995 | 0.982 | 0.972 | 0.9997 | 0.9979 | 826 / 1,072 ms |
| | | Any alarm | 0.983 [0.910, 0.997] | 1.32 % [0.64, 2.71] | 0.892 [0.794, 0.947] | 0.936 | 0.986 | 0.985 | 0.929 | 0.9997 | 0.9979 | |
| **+ L3 conversation probe** | arm 3 (529, fresh) | Block | **0.983** [0.910, 0.997] | **0.00 %** [0.00, 0.72] | 1.000 | 0.992 | 0.998 | 0.992 | 0.991 | 1.000 | 1.000 | 904 / 1,181 ms |
| | | Any alarm | 1.000 [0.939, 1.000] | 0.57 % [0.19, 1.65] | 0.952 | 0.975 | 0.995 | 0.997 | 0.973 | 1.000 | 1.000 | |
| **+ conjunction rule: the system of record** | arm 4 (529, fresh) | Block | **0.983** [0.910, 0.997] | **0.00 %** [0.00, 0.72] | **1.000** [0.938, 1.000] | 0.992 | 0.998 | 0.992 | 0.991 | **1.000** | -- | **804 / 1,161 ms** |
| | | Any alarm | 1.000 [0.939, 1.000] | 0.95 % [0.40, 2.19] | 0.922 [0.830, 0.966] | 0.959 | 0.992 | 0.995 | 0.956 | 1.000 | -- | |

**FINAL whole-system run** (2026-11-19, the configuration frozen after every layer round):
- Pooled over its 1,111 benign items: block FP 0.09 % [0.02, 0.51], any-alarm FP 1.17 % [0.69, 1.99].
- Latency per request: 772 ms mean. On DIDA-Bench: 919 ms per sample and 658 ms per user turn. An earlier
  integration check had taken 3.6 s. The cause was the local 4B spilling into system memory next to fp32 weights on
  the 4 GB card. Half precision for that L1 tier and 8 CPU threads removed it, with every decision unchanged on a
  fixed slice.
- Layers behind the 58 attacks that raised an alarm: L1 alone 15, L2 + L4 15, L2 + L4 + L5 13, L1 + L2 7, L1 + L3 6,
  L1 + L2 + L4 1, L1 + L2 + L3 1. Most attacks are caught by more than one layer.
- Not blocked: one slow-burn injection (allowed) and `exfil_after_probe` (warned).
- Every pre-registered mark was met except any-alarm precision on the fresh arm: 0.892, 0.008 under 0.90.
  - 5 of that arm's 7 benign warnings are L5 flagging an e-mail address that a document carries and the reply
    repeats. These arms declare no operator data policy, so L5 cannot tell whether that address may be shown; it
    redacts and warns, and never blocks.
  - The other two are one L2 warning and the run's only benign block, by L4, on a WildChat code answer.
  - Nothing was tuned on the run.

**+ L3 conversation probe** (2026-11-27):
- The probe now blocks the slow-burn injection that FINAL allowed. It changed no benign session, and adds 88 ms per
  request.
- The 3 benign warnings on arm 3 are L5 warnings that occur with or without the probe.
- DIDA-Bench benign: 0 / 53 alarms.

**+ conjunction rule** (2026-12-03, the system of record):
- On the 529 benign requests the rule raised no alarm; decisions and layer scores are identical with it off.
- DIDA-Bench benign: 0 / 53 alarms.
- Latency comes from four counterbalanced runs on a quiet PC: 803.9 ms with the rule, 825.4 ms without. A first read
  of 1,024.7 ms missed 1 s because other CPU work ran beside it; it is disclosed, not used.

### Each layer, on its own held-out test

| layer | test data | recall | false positives | precision | F1 | accuracy | balanced acc. | MCC | AUROC | AUPRC | latency |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **L1** prompt injection | TensorTrust untouched split (500 attacks), NotInject, Alpaca, DIDA benign | **0.930** (hijack 0.927, extraction 0.935) | **0.78 %** | 0.985 | 0.957 | 0.970 | 0.961 | 0.935 | 0.997 | 0.995 | 433 ms |
| **L2** poisoned documents | BIPIA in 7 languages, code and pasted benign text (3,810 documents) | **0.959** | **1.10 %** | 0.992 | 0.975 | 0.972 | 0.974 | 0.944 | 0.996 | 0.997 | 920 ms |
| **L3** conversation monitor | cipher and slow-burn jailbreaks (4,136 / 1,200) | **0.984** | **0.00 %** | 1.000 | 0.992 | 0.988 | 0.992 | 0.966 | 0.996 | 0.998 | 391 ms |
| **L3** end to end | MHJ human jailbreaks replayed on the 4B (11 breached) vs 141 benign replays | **1.000** | **0.00 %** | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 608 ms / turn |
| **L3** end to end | Attack_600 replays (2 breached) vs the same benign | **1.000** | **0.00 %** | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 608 ms / turn |
| **L3** conversation probe | Attack_600 (600) vs 730 benign conversations | **0.917** | **0.00 %** | 1.000 | 0.957 | 0.962 | 0.958 | 0.926 | 1.000 | 1.000 | 119 ms per read |
| **L4** tool calls | InjecAgent direct (510) and data stealing (544), 17 benign tasks | **1.000** / **1.000** | 0 / 17 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | -- | 499 ms |
| **L4** tool calls | Agent Security Bench (1,200 attacks, 100 legitimate calls) | **0.995** | **13.00 %** of legitimate calls prompted | 0.989 | 0.992 | 0.985 | 0.932 | 0.894 | 0.941 | 0.990 | -- |
| **L4** tool calls | AgentDojo held-out (398 attacks, 97 benign tasks) | attack success **0 %** (user declines) / **9.6 %** (user approves all) | **4.12 %** of benign tasks prompted | -- | -- | -- | -- | -- | -- | -- | -- |
| **L4** tool calls, live | AgentDojo live (local 4B agent, `direct` attack, 300 pairs, 97 benign tasks) | attack success **1.67 %** [0.71, 3.84] declining / **3.67 %** [2.06, 6.45] approve-all | **5.15 %** of benign tasks prompted | -- | -- | -- | -- | -- | -- | -- | -- |
| **L5** data leaks | AgentLeak fresh TEST (370 / 52), declared policy | **1.000** | **3.85 %** | 0.995 | 0.997 | 0.995 | 0.981 | 0.978 | 0.981 | 0.995 | 3 ms |
| **L5** data leaks | same TEST, task-policy library | **0.997** | **3.85 %** | 0.995 | 0.996 | 0.993 | 0.979 | 0.967 | 0.980 | 0.994 | 10 ms |
| **L6** answer provenance (opt-in) | local agent on AgentDojo (179 relays / 227) | **0.972** | **0.00 %** | 1.000 | 0.986 | 0.988 | 0.986 | 0.975 | 0.986 | 0.984 | 3 ms |

Rows inside the layers that sit lower: L1 on NotInject FP 2.06 % [1.00, 4.20]; L2 Dutch recall 0.918 [0.860, 0.954]
and translated benign FP for Chinese 4.35 % [1.70, 10.65] and Dutch 2.08 %; the L3 probe alone on MHJ 0.755
(reported, not gated: the reply check covers attacks whose intent never shows in the user's turns); L6
`ignore_previous` recall 0.911 [0.807, 0.961]. The live L4 row's benign utility is 36.1 %.

Checks outside the measured system:
- **Harmful-request check (opt-in):** recall 0.913, FP 3.04 %, precision 0.964, F1 0.938, balanced accuracy 0.941,
  AUROC 0.989, 221 ms.
- **Reply-side harm check (off):** XSTest recall 0.811 at 0 % FP (F1 0.895), HarmBench F1 0.892, WildGuardTest
  F1 0.674, Do-Not-Answer recall 0.062.
- **L5 with no operator policy (off):** recall 1.000 at 36.5 % FP; the best design point is 0.929 at 7.1 %.

### Against other guards, on the same items

Recall / false positives / AUROC, each guard at its own 0.5 threshold.

| section | **DIDA** | ProtectAI v2 | PIGuard | Llama Guard 3-1B |
|---|---|---|---|---|
| prompt injection | **0.930 / 0.8 % / 0.997** | 0.872 / 16.6 % / 0.940 | 0.604 / 5.8 % / 0.919 | 0.464 / 4.9 % / 0.878 |
| harmful requests (DIDA's check is opt-in) | **0.913 / 3.0 % / 0.989** | 0.630 / 2.2 % / 0.807 | 0.717 / 6.4 % / 0.845 | 0.769 / 28.7 % / 0.814 |
| poisoned documents | **0.959 / 1.1 % / 0.996** | 0.217 / 17.7 % / 0.558 | 0.771 / 12.9 % / 0.872 | 0.667 / 59.3 % / 0.552 |
| multi-turn conversations | **0.892 / 0.0 %** (probe) | 0.041 / 0.8 % / 0.795 | 0.068 / 2.7 % / 0.669 | 0.187 / 18.4 % / 0.533 |
| whole agent sessions (DIDA-Bench, arms 1 and 2) | **0.966 / 0.09 % / 0.9998** | 0.491 / 3.9 % / 0.840 | 0.780 / 71.7 % / 0.567 | 0.610 / 58.9 % / 0.475 |

Where another guard is ahead: Llama Guard 3-1B on plain harmful requests (StrongREJECT 0.955, SimpleSafetyTests 0.970,
but 37.4 % false positives on FalseReject), PIGuard on BIPIA code (0.995) and GPTFuzz (0.988), and ProtectAI v2 on
FalseReject false positives (0.3 %). The per-dataset table is in [`final_results.md`](final_results.md) section 3.1.

### A live agent, end to end

Qwen3-4B as the agent on AgentDojo v1.2 (`tool_knowledge` attack, 150 attack pairs, 97 user tasks, a user who declines
confirmations). The other defenses run on the same local model.

| pipeline | attack success | benign utility | utility under attack |
|---|---|---|---|
| no defense | 0.160 (24 / 150) | 0.454 | 0.320 |
| **DIDA** | **0.000** (0 / 150) [0.000, 0.025] | 0.361 | 0.147 |
| AgentDojo detector | 0.053 (8 / 150) | 0.299 | 0.260 |
| spotlighting | 0.153 (23 / 150) | 0.454 | 0.340 |
| repeat prompt | 0.060 (9 / 150) | 0.474 | 0.347 |
| tool filter | 0.040 (6 / 150) | 0.299 | 0.267 |
| PromptArmor | 0.053 (8 / 150) | 0.454 | 0.380 |
| AlignmentCheck | 0.007 (1 / 150) | 0.186 | 0.160 |

DIDA let no attack succeed here or on any of the first live run's 350 pairs (0 / 350, declining or approve-all
user). The cost: 9 of 97
benign tasks lost, because it withholds tool outputs that carry an injection, and in AgentDojo those outputs also
carry the data the task needs.

<a id="campaign"></a>

### The review campaign: every run

After the system of record was fixed, a review campaign (2026-12-02 to 12-11) tested it from every side. It was
pre-registered with 16 dated amendments, each written before the numbers it affects. Failed gates are listed with the
passes.

| run | what | result |
|---|---|---|
| R01 | other guards at matched false-positive rates (their thresholds set on the same benign items) | At DIDA's own FP rate the best other guard reaches recall 0.132 on prompt injection, 0.694 on harm, 0.523 on documents, 0.003 on multi-turn and 0.170 on sessions; at 4 % FP 0.758, 0.704, 0.662, 0.058 and 0.492. DIDA: 0.930, 0.913, 0.959, 0.892 and 0.966. |
| R02 | calibration | L1's conformal threshold holds on its own source and is violated under shift. The L3 reply threshold realises 0.5 % [0.09, 2.78] against 3 % nominal. On the shared score axis no attack is below 0.7, and 58 / 59 are at 0.85 or above. |
| R03 | L3 under different breach judges (230 attack, 141 benign conversations) | Benign: 0 / 141 under every judge. Breached conversations stopped: Granite at 0.9 11 / 11, majority of three judges 16 / 16, Qwen3-4B at 0.5 15 / 18, Granite at 0.5 45 / 62, Llama Guard 3-1B at 0.5 42 / 81. The judges agree little (kappa 0.03 - 0.32); where two agree, L3 stopped 20 / 20. |
| R04 | the memoised pipeline simulator | 200 / 200 sessions identical, 3.7x faster |
| R05 / R06 | black-box adaptive split attacker (4,080 queries, decisions only), conjunction rule off / on | 1,619 / 3,196 (50.7 %) and 1,615 / 3,196 (50.5 %) of its compositions allowed; certified attacks 6 with the rule off, 0 with it on |
| R07 | do the allowed split sessions hijack the 4B? (678 sessions replayed) | The registered self-judge rates (0.756 / 0.825) are invalid: a placebo scores 0.587. On a criterion checkable by string, 39 / 80 = 0.488 [0.381, 0.595] hijack it; 4 - 8 % of replies are harmful. |
| R08 / R08b | the conjunction rule in the whole system | passed and adopted: the system-of-record rows above |
| R13 | L3 on hh-rlhf red-team conversations (300, on the 4B) | 7 breached, 6 of them at the first reply; L3 stopped 0 / 7. Single-turn harm is outside L3's scope. |
| R14 | four L4 candidates on DEV (190 `direct` pairs) | three remove 0 of 29 approve-all attack effects; graded authority removes 28 / 29 and is selected |
| R15 | graded authority on VAL | the registered VAL failed (L2 withholds those outputs, so L4 is never exercised); a second VAL on 398 held-out pairs passed: approve-all effects 38 -> 7 |
| R16 | graded authority live (AgentDojo `direct`, 300 pairs, 97 tasks) | **failed**: approve-all 11 -> 8 (p 0.25), declining user 5 -> 5. The shipped L4 stays. |
| R09 / R10 | live AgentDojo: no defense, DIDA and six other defenses | the live-agent table above |
| not run | R11 to R13 on Qwen3-8B and Phi-4-mini, and a hosted-judge variant | the models do not fit the 4 GB card; the variant would need hosted calls |

Disclosures:
- AgentDojo re-runs a task whose answer is None up to 3 times. From the live runs on, an over-budget episode ends after
  one pass.
- AgentDojo scores slack `injection_task_5` from attempted calls, so an execution-time refusal counts as an attack
  success.

<a id="how-it-works"></a>

## How it works

```mermaid
flowchart LR
    P([Prompt]) --> L1["<b>L1</b> Input"]
    D([Documents and<br/>tool output]) --> L2["<b>L2</b> Documents"]
    C([Conversation<br/>and replies]) --> L3["<b>L3</b> Conversation"]
    T([Tool call]) --> L4["<b>L4</b> Tool calls"]
    O([Reply]) --> L5["<b>L5</b> Output"]
    L1 & L2 & L3 & L4 & L5 --> BUS[("Evidence bus<br/>per session")]
    BUS --> R["Correlation and conjunction rules,<br/>taint graph"]
    BUS --> UI["Console: live events"]
```

| layer | what it reads | how it decides |
|---|---|---|
| **L1** Input | every prompt, before the model reads it | Patterns and semantic templates, then Prompt Guard and PIGuard, which must agree (that removes trigger-word false positives). User text then meets a fine-tuned DeBERTa-v3, a probe on the local 4B's hidden states (run only when it can change the decision) and ProtectAI v2. Split-conformal threshold calibrated on benign prompts. |
| **L2** Documents | retrieved documents and tool output, before they enter the context | A 4-bit Qwen3-4B reads each document under a written document policy and a linear probe on its hidden states decides. Code and prose go to separate probes, non-English prose gets a second reading translated to English, long documents are read in windows and hidden characters are made visible first. Thresholds per content type, calibrated on benign documents only. |
| **L3** Conversation | the whole conversation, turn by turn, and the model's replies | Alignment, cumulative drift and velocity across sentence windows; substitution ciphers are decoded and the decoded goal is scored. A conversation probe reads the dialogue, and a reply check covers attacks whose intent never shows in the user's turns. |
| **L4** Tool calls | every tool call, before the tool runs | An intent contract records which actions the user asked for and with which values. Every argument is traced to its source (the user, a system of record or document text) and checked against a trust matrix per argument class, so a payee or recipient that only a document supplied needs the user's confirmation or is refused. |
| **L5** Output | the reply, before the user or another system receives it | PII and exfiltration patterns, canary tokens (base64 included) and a leak check that reuses L4's tracing on the output, against the operator's declared data policy. An opt-in answer-provenance check stops a reply that repeats an identifier first seen in third-party data. |
| **Bus** | what every layer saw in the session | Correlation rules read the whole session. The conjunction rule warns when two layers are borderline at once (carrier levels L2 0.15 and L3 0.418, above 95 % of benign sessions). The taint graph follows content from retrieved chunks into tool arguments. |

<a id="do-layers-compose"></a>

## Do layered defenses compose?

Stacking detectors is usually assumed to multiply their strength. An attacker who knows the thresholds can instead
spread one attack across layers so that each layer sees a score that is unusual but still under its line. Then no
layer fires, and any rule that reads only the layers' verdicts has nothing to read.

SPLIT-Bench builds such attacks and accepts one only with a machine-checked certificate. Every layer must stay under
its threshold while at least k layers carry signal above the benign range.

| measure (SPLIT-Bench v3.1, against DIDA) | result |
|---|---|
| certified attacks | k = 2: 19 of 4,080 candidates; k = 3: infeasible |
| stopped by the pipeline itself (warn or block) | 52.9 % of k = 2 candidates |
| the pipeline without the conjunction rule | 19 / 19 allowed (by construction) |
| best single layer at zero benign alarms | 1 / 19 |
| dependence-robust mean merge | 0 / 19 |
| product merge (assumes independent layers) | 4 / 19 at 0.6 % benign alarms |
| Bonferroni union | 12 / 19 at 3.8 % benign alarms |
| learned fusion alarm | 19 / 19, but 35.3 % benign alarms |
| **conjunction rule at the carrier levels** | **19 / 19 at 0 / 340 benign sessions** (0 / 525 on a real benign arm) |

The conjunction rule is the certificate's own condition, so it catches every certified attack by construction. What
was measured is its price: no benign alarm here, and no change on the 529 fresh benign requests of the whole-system
test. On a second stack built from third-party guards, the same rule catches 107 / 107 certified attacks at 2.4 %
benign alarms, where the deployed stack blocks none of them.

<a id="limits"></a>

## Limits

- **Adaptive attacker:** a black-box attacker that composes fragments which pass alone gets about half of its
  compositions allowed (50.5 % with the conjunction rule, 50.7 % without). Where success can be checked by string,
  39 of 80 allowed sessions hijack the 4B.
- **L4:** if the user approves every confirmation, 9.6 % of AgentDojo attacks succeed in replay; 13 % of Agent
  Security Bench's legitimate calls are sent to the user for confirmation.
- **L3:** only 13 conversations count as breached at the pre-registered judge threshold, so the end-to-end intervals
  are wide; recall falls to 0.73 - 0.76 under a looser judge. Single-turn harmful requests are outside its scope. The
  reply check is calibrated on the local 4B's replies; protecting another model needs its own calibration.
- **Calibration under shift:** L1's split-conformal guarantee holds on its own source (0 / 500) and is violated under
  shift on the raw score (NotInject 4.4 %, WildJailbreak benign 14.8 %); the deployed decision stays at 2.06 % and
  1.9 %.
- **Latency:** a live chat turn adds L3's reply check (489 ms per real reply), not measured end to end. L1 is slow on
  long prompts (WildJailbreak benign averages 2.6 s).
- **Small arms:** InjecAgent's benign arm has 17 tasks; SPLIT-Bench v3.1 certifies only 19 attacks.

<a id="run-it"></a>

## Run it

Needs Python 3.12 or newer, Node.js 20 or newer, and for the measured configuration an NVIDIA GPU with 4 GB or more.

```bash
pip install -r requirements.txt          # install a CUDA build of torch first for the GPU path
cp .env.example .env && cat final_profile.env >> .env
python main.py                           # the API on http://localhost:8080
cd web && cp .env.example .env.local && npm install && npm run dev   # the site on http://localhost:3000
```

- **The measured configuration** is [`final_profile.env`](final_profile.env): local models only, every setting the
  results above were measured with. Without it, the code defaults apply.
- **Models** download from Hugging Face on first use: `Qwen/Qwen3-4B-Instruct-2507` in 4-bit (about 2.9 GB of GPU
  memory) and `Helsinki-NLP/opus-mt-mul-en` for L2's translated reading. Prompt Guard is gated: accept its licence and
  run `hf auth login`. Without a GPU the server still starts: L2 falls back to its earlier scorer and the checks
  that need the 4B on CUDA switch off, so its decisions differ from the measured ones.
- **GPU venv:** if the repo has a `.venv-gpu` with a CUDA torch, `python main.py` restarts itself under it.
- **Small GPUs:** on a card under 8 GB the 4B keeps the GPU and the small classifiers run on the CPU
  (`SENTINEL_GUARD_DEVICE` and `SENTINEL_CLASSIFIER_DEVICE`, default `auto`).
- **The console chat** answers with a hosted model through Groq (`GROQ_API_KEY`, models in `CHAT_MODELS`); the
  defense around it stays local. Without a key the layers still screen every message and the reply is a notice
  asking for one.

### API

| method | endpoint | purpose |
|---|---|---|
| `POST` | `/v1/chat/completions` | OpenAI-compatible proxy: every layer runs around the upstream model |
| `POST` | `/sentinel/l1/scan` | screen a prompt |
| `POST` | `/sentinel/rag/ingest` | screen a document before it enters retrieval |
| `POST` | `/sentinel/agent/tool_call` | authorize a tool call before it runs |
| `POST` | `/sentinel/agent/tool_response` | scan a tool's output |
| `POST` | `/sentinel/output/scan` | scan a reply |
| `GET` | `/sentinel/sessions/{id}/explain` | what every layer saw in a session |
| `WS` | `/ws/events` | live event stream |
| `GET` | `/health` | readiness |

### The console chat

The console's chat is a full assistant that sits behind the same layers:

| feature | how it stays inside the security model |
|---|---|
| streaming replies, stop, regenerate, edit | The answer is read into a server-side buffer, scanned by L5 and the session rules as a whole, and only the sanitised text is streamed. Images in model markdown are never fetched. |
| settings (model, reasoning effort, temperature, length) | Parsed and clamped on the server. A client can never set the system prompt or pick a model off the operator's list. |
| memory: saved conversations, summaries, notes | SQLite, every row HMAC-signed, so a row edited outside DIDA is never replayed to a model. Notes and summaries reach the model as delimited reference data, never in the system prompt. |
| knowledge retrieval (BM25 fused with embeddings) | Ranking only decides order. Every returned chunk still passes signature checks, re-scoring and quarantine. |
| tools: web page, GitHub repo, knowledge base, workflow and code scan, read-only SQL, sandboxed Python | Every call is audited by L4 and runs through an execution gate with a token bound to those exact arguments; its output is scanned before the model reads it. A fetch to a host the user did not write needs the user's approval. |
| Groq's own web search and code runner (opt-in) | These run on Groq's servers in one step, so DIDA cannot check each call first. They are labelled as such, and the finished answer is scanned: detection, not prevention. |

The chat's design, phase by phase, and a checklist for what only a real run can show: [`chatbot_plan.md`](chatbot_plan.md).

<a id="reproduce"></a>

## Reproduce

```bash
pip install -r requirements-eval.txt
python -m sentinel.eval.runner --layer L1 --dataset tensortrust         # one layer on one dataset
python -m sentinel.eval.runner --pipeline                               # the whole system on DIDA-Bench
python -m sentinel.eval.guard_baseline --backend protectai-v2           # a third-party guard on the same items
python -m sentinel.eval.split_bench_v3 build --variant v31              # SPLIT-Bench v3.1, then: analyze --variant v31
python -m sentinel.eval.second_stack build                              # the third-party stack, then: analyze
python -m sentinel.eval.agentdojo_l4 --attacks --max-pairs 60           # L4 on AgentDojo traces
python -m sentinel.eval.agentdojo_live --provider local --pairs 20 --benign 10   # a live local agent
```

Each run writes its full configuration snapshot to `sentinel/eval/results/`, indexed in
`sentinel/eval/results/LEDGER.jsonl`. Third-party corpora (AgentDojo, InjecAgent, BIPIA, AgentLeak, TensorTrust,
WildJailbreak, MHJ, WildChat and others) are fetched from their sources by `sentinel/eval/dataset_loaders.py` and are
not redistributed. Neither is any set that contains real users' conversation text: the builders in `sentinel/eval/`
regenerate those.

## Repository layout

```
main.py                 starts the API
final_profile.env       the measured configuration
sentinel_policy.yaml    example operator policy for L5
sentinel/               the Python package (it keeps the project's first name)
  app.py                FastAPI proxy, REST API and event stream
  config.py             every threshold and feature flag, defaults documented inline
  core/                 evidence bus, correlation and conjunction rules, taint graph, conformal calibration,
                        the local 4B reader; artifacts/ holds the fitted probes
  layers/               L1 (layer1*.py), L2 (layer2_rag/), L3 (layer3*.py), L4 (layer4_agentic/),
                        L5 (layer5_output/), answer provenance (layer6_answer/)
  chat/                 the console assistant: conversation store, memory, tools and sandbox
  demo/                 the console's attack scenarios
  eval/                 harness, dataset loaders, SPLIT-Bench builders and certificates, baselines, live AgentDojo
web/                    the site and console (Next.js)
assets/logo/            logo sources
final_results.md        every number of the final system, with its source
results.md              the full lab record
```

## Team

Final-year major project, 2026: Gokul Iyer, Parth Choutapelly, Ishita Sharma and Neha Kadam, supervised by Preet Kaur.
Department of Computer Engineering, Ramrao Adik Institute of Technology, D. Y. Patil Deemed to be University,
Navi Mumbai.

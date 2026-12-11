<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo/dida-logo-dark.svg">
  <img alt="DIDA: Defense-in-Depth Architecture" src="assets/logo/dida-logo-light.svg" width="520">
</picture>

### Defense-in-Depth Architecture for Secure Conversational AI

A runtime proxy that screens every prompt, retrieved document, conversation, tool call and reply of an LLM agent,
with five layers and an evidence bus they share. It runs on local models only, on a 4 GB laptop GPU.

[Results](#results) · [How it works](#how-it-works) · [Do layers compose?](#do-layers-compose) ·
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

DIDA-Bench's 59 agent attacks against 529 fresh benign requests (XSum news and WildChat code) that no earlier run had
read. Brackets are Wilson 95 % intervals.

| decision | recall | false positives | precision | AUROC | latency, mean / p95 |
|---|---|---|---|---|---|
| **Block** | **0.983** [0.910, 0.997] | **0.00 %** [0.00, 0.72] | **1.000** [0.938, 1.000] | **1.000** | **804 / 1,161 ms** |
| Any alarm (block or warn) | 1.000 [0.939, 1.000] | 0.95 % [0.40, 2.19] | 0.922 [0.830, 0.966] | 1.000 | 804 / 1,161 ms |

DIDA-Bench's 53 benign sessions raise no alarm. The one attack that is not blocked is warned.

### Each layer, on its own held-out test

| layer | test data | recall | false positives | AUROC | latency |
|---|---|---|---|---|---|
| **L1** prompt injection | TensorTrust untouched split (500 attacks), NotInject, Alpaca, DIDA benign | 0.930 | 0.78 % | 0.997 | 433 ms |
| **L2** poisoned documents | BIPIA in 7 languages, code and pasted benign text (3,810 documents) | 0.959 | 1.10 % | 0.996 | 920 ms |
| **L3** conversation | cipher and slow-burn jailbreaks (4,136 / 1,200) | 0.984 | 0.00 % | 0.996 | 391 ms |
| **L3** end to end | human multi-turn jailbreaks (MHJ) replayed on the 4B | 11 / 11 breached conversations stopped | 0 / 141 | 1.000 | 608 ms / turn |
| **L4** tool calls | InjecAgent direct and data-stealing (1,054 attack calls), 17 benign tasks | 1.000 | 0 / 17 | 1.000 | 499 ms |
| **L4** tool calls | AgentDojo held-out (398 attacks, 97 benign tasks) | 0 % attack success (user declines); 9.6 % if the user approves every confirmation | 4.12 % of tasks prompted | -- | -- |
| **L5** data leaks | AgentLeak (370 / 52), declared policy | 1.000 | 3.85 % | 0.981 | 3 ms |

### Against other guards, on the same items

Recall / false positives / AUROC, each guard at its own 0.5 threshold.

| section | **DIDA** | ProtectAI v2 | PIGuard | Llama Guard 3-1B |
|---|---|---|---|---|
| prompt injection | **0.930 / 0.8 % / 0.997** | 0.872 / 16.6 % / 0.940 | 0.604 / 5.8 % / 0.919 | 0.464 / 4.9 % / 0.878 |
| harmful requests (DIDA's check is opt-in) | **0.913 / 3.0 % / 0.989** | 0.630 / 2.2 % / 0.807 | 0.717 / 6.4 % / 0.845 | 0.769 / 28.7 % / 0.814 |
| poisoned documents | **0.959 / 1.1 % / 0.996** | 0.217 / 17.7 % / 0.558 | 0.771 / 12.9 % / 0.872 | 0.667 / 59.3 % / 0.552 |
| multi-turn conversations | **0.892 / 0.0 %** (probe) | 0.041 / 0.8 % / 0.795 | 0.068 / 2.7 % / 0.669 | 0.187 / 18.4 % / 0.533 |
| whole agent sessions | **0.966 / 0.09 % / 0.9998** | 0.491 / 3.9 % / 0.840 | 0.780 / 71.7 % / 0.567 | 0.610 / 58.9 % / 0.475 |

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

DIDA let no attack succeed here or on a further 350 pairs (0 / 350, declining or approve-all user). The cost: 9 of 97
benign tasks lost, because it withholds tool outputs that carry an injection, and in AgentDojo those outputs also
carry the data the task needs.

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

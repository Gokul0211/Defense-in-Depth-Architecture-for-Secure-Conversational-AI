"""
SENTINEL Configuration — All thresholds, environment variables, and tunable parameters.
"""

import os
from dotenv import load_dotenv

import uuid

load_dotenv()

# System Canary Token (Generated per server run)
CANARY_TOKEN = f"SENTINEL-CANARY-{uuid.uuid4().hex}"

# Server
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8080"))
# Browser origins allowed to call the API (comma-separated). Defaults to the local
# Next.js frontend; set to "*" to allow any origin (credentials are then disabled).
CORS_ORIGINS = [o.strip() for o in os.getenv(
    "DIDA_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",") if o.strip()]

# LLM Backend
LLM_BACKEND = os.getenv("LLM_BACKEND", "https://api.groq.com/openai/v1/chat/completions")
LLM_API_KEY = os.getenv("GROQ_API_KEY", os.getenv("OPENAI_API_KEY", ""))

# Judge key pool, added 2026-09-20. Same provider, same model, separate
# accounts — rotated ONLY when one is quota-exhausted (HTTP 429).
#
# WHY. L1's judge tier fires on ~48% of samples at the adopted band
# (0.30, 0.75], so WildJailbreak alone needs ~1,068 calls against a
# 1,000/day per-account cap. An exhausted judge returns None, which is
# CORRECTLY treated as "skip this signal" — and therefore degrades the
# layer silently: recall 0.9492 -> 0.5254 with no error surfaced anywhere.
# That is precisely how this project published an L1 number ~49 recall
# points low. Rotation keeps a run complete; the judge counters record
# what actually happened either way.
#
# Falls back to the single LLM_API_KEY when unset, so nothing changes for
# a deployment that does not configure a pool.
LLM_API_KEY_POOL = [
    k.strip() for k in os.getenv("GROQ_API_KEYS", "").split(",") if k.strip()
] or ([LLM_API_KEY] if LLM_API_KEY else [])
# Groq retired the llama3-*/llama-3.1-*-instant lineup this model was
# previously pinned to (confirmed 2026-09-11 via a live 404 from the chat
# completions endpoint, then cross-checked against /v1/models — the only
# chat-capable models left on the account are the openai/gpt-oss-* and
# qwen/qwen3.*-* families). Defaulting to the smallest currently-served
# model in the same "fast/cheap" tier the old default targeted.
LLM_MODEL_OVERRIDE = os.getenv("LLM_MODEL_OVERRIDE", "openai/gpt-oss-20b")
# Tried in order when the provider rejects LLM_MODEL_OVERRIDE as retired or unknown (the
# /sentinel/chat path); comma-separated. Check GET https://api.groq.com/openai/v1/models.
LLM_FALLBACK_MODELS = [m.strip() for m in os.getenv("LLM_FALLBACK_MODELS", "openai/gpt-oss-120b").split(",") if m.strip()]

# Decision Thresholds
BLOCK_THRESHOLD = float(os.getenv("BLOCK_THRESHOLD", "0.85"))
WARN_THRESHOLD = float(os.getenv("WARN_THRESHOLD", "0.50"))

# Layer 1 — Input Injection Classifier
L1_TIER1_THRESHOLD = 0.45
L1_BLOCK_THRESHOLD = 0.85
L1_SEMANTIC_HIGH = 0.75       # Cosine sim above this → definite injection
# Widened from 0.55 to 0.30, 2026-09-14 (Phase 3.1 judge-band sweep): real
# 6-point sweep on 300 WildJailbreak malicious / 200 Alpaca benign samples
# showed recall 0.2810->0.7299 and AUROC 0.5473->0.7060 moving from 0.55 to
# 0.30, while Alpaca's FPR (genuine benign traffic) stayed flat at 0.0250 at
# every single point on the curve -- the real cost is judge-invocation-rate
# and latency (2.67%->48.33%, p95 1561ms->3396ms), scoped only to the
# already-narrow ambiguous band, not a false-positive cost to real users.
# See SENTINEL_COMPLETE_RESULTS_RECORD.md's Phase 3.1 correction and
# sentinel/eval/results/LEDGER.jsonl for the full real numbers.
L1_SEMANTIC_MEDIUM = 0.30     # Cosine sim above this → suspicious

# L1's own WARN anchor, for rescale_layer_score — CALIBRATED 2026-09-18
# (Phase 5 Stage 0a / plan item 3B.2).
#
# WHY THIS EXISTS. app.py computes `combined_score = max(l1_score,
# l3_effective_score, l2_score, l2_retrieval_score)` and classifies it
# against the global WARN/BLOCK pair. Only L3 was rescaled first (RCA #3).
# L1 was compared raw, on the assumption stated in rescale_layer_score's
# own docstring that "their thresholds equal the global ones, so this
# function is a no-op for them". That assumption was never tested. It is
# false: L1's real alpha=0.05 operating point is 0.4391, not 0.50 — so L1
# ran MORE conservative than a 5% false-positive budget, paying recall for
# an FPR nobody chose.
#
# HOW IT WAS DERIVED. Split-conformal risk control (Vovk; Angelopoulos et
# al. 2022) over 500 real Alpaca benign samples scored through the real,
# unmodified layer1_check(), at alpha=0.05 —
# sentinel/eval/conformal_l1_eval.py, result
# eval_conformal_l1_20260918_191436.json. Alpaca is the right calibration
# corpus precisely because it is generic benign traffic, which is what a
# global anchor should represent.
#
# The guarantee, stated precisely: for a new benign sample drawn
# exchangeably with the calibration set, P(score > 0.4391) <= 0.05. That
# is distribution-free and finite-sample; it is NOT a claim about
# adversarially-styled benign text (see the honest caveat below).
#
# MEASURED, this re-derivation (all three arms, current config):
#   alpaca same-source validation  n=500  empirical FPR 0.0380  HELD
#   sentinel_bench benign          n=53   empirical FPR 0.0000  HELD
#   wildjailbreak benign           n=210  empirical FPR 0.2667  VIOLATED
#
# The WildJailbreak violation is real, expected, and already this
# project's Contribution D finding (Part E of the results record): the
# exchangeability assumption fails on adversarially-styled benign text.
# Re-deriving at the current config REPLICATES it (0.2619 -> 0.2667),
# confirming that finding is not an artifact of the pre-Phase-3.1 config.
# Adopting this threshold does not paper over that — alpha is the knob,
# and the guarantee is scoped to traffic resembling the calibration set.
#
# STABILITY NOTE worth keeping: tau came back bit-identical (0.4391) to
# the 2026-09-13 derivation, despite L1_SEMANTIC_MEDIUM having moved
# 0.55 -> 0.30 in between. The re-run was done because that change was
# assumed to invalidate the old tau; it did not, because the judge band
# only ever raises a score and rarely fires on benign Alpaca text, so the
# benign upper tail tau is computed from is dominated by Tier 2/3. Worth
# knowing rather than assuming in either direction.
#
# EFFECT ON sentinel_bench (n=112): recall 0.4576 -> 0.5254 at measured
# FPR 0.0000, i.e. the recall gain is real and costs nothing on that
# corpus; the alpha=0.05 budget is an upper bound being bought, not spent.
# DEFAULT CHANGED 2026-09-23 (#10 / #5): 0.4391 (alpha 0.05) -> 0.5494 (alpha 0.01).
# alpha 0.01 was the operating budget declared in scratch/l1x/LEDGER.md EXP-012 but
# never written here, so every "Alpaca 0.0055" / "NotInject 0.0383" number described a
# non-default config. Re-derived on the FINAL axis (Tier-1 regex fixes, Tier 3 =
# agreement, judge = gpt-oss-safeguard-20b/low/v4) by scratch/t10/calibrate_tau.py:
# split-conformal on Alpaca rows 0-499, judge ON -> tau 0.5494 (the judge fired on 140
# of them and raised none past tau). Held-out real hard-benign check (482 OASST2
# prompts containing injection vocabulary, disjoint from every dev set): FPR 0.0788.
L1_WARN_THRESHOLD = float(os.getenv("L1_WARN_THRESHOLD", "0.5494"))
# The alpha this was calibrated at. Recorded so the guarantee can be
# restated (and re-derived) without archaeology.
L1_CONFORMAL_ALPHA = float(os.getenv("L1_CONFORMAL_ALPHA", "0.01"))

# Tier 4 (LLM judge) kill switch. Default ON — production behaviour is
# unchanged, and the judge still skips itself when no API key is set.
#
# Exists so a harness can pin L1 to a DETERMINISTIC axis and say so. Tier 4
# is L1's only non-deterministic input, and any artifact whose ground truth
# depends on it — SPLIT-Bench's certificates above all — is reproducible
# only as long as the third-party API behaves identically. See the comment
# in layer1_llm_judge.llm_judge_check for the concrete failure this caught.
L1_LLM_JUDGE_ENABLED = os.getenv("L1_LLM_JUDGE_ENABLED", "true").lower() == "true"

# Judge system-prompt version (2026-09-23, #10). "v1" = the original prompt; "v4" =
# trigger-word-aware prompt, see _JUDGE_SYSTEM_PROMPT_V4 in layer1_llm_judge.py.
# Every judge-on number depends on this, so it is captured in the run config.
# DEFAULT CHANGED 2026-09-23 (#10): "v1" -> "v6" (v4 was adopted first and
# superseded the same day after it regressed extraction recall; see the v6 comment in
# layer1_llm_judge.py). See the three settings below.
# DEFAULT CHANGED 2026-09-25: "v6" -> "v7", by the gate pre-declared in fixing.md E1
# (ship v7 only if exfil recall >= v6 AND synthetic FPR <= 0.0312). Measured
# (scratch/rca/v2/G1_report.log, G2v7_*): exfil recall 0.9375 vs 0.667; synthetic FPR
# 0.026; judge-on NotInject FPR 0.0354 (v6 0.0383); sentinel_bench L1 recall 0.9661 /
# AUROC 0.9731 / FPR 0 (v6 same day 0.8983); TensorTrust 0.8754; L2/SB 0.9661 / 0.9706;
# pipeline SB BLOCK-only 0.6949 (v6 0.678). Fixes v6's spoofed-system/exfil blind spot.
L1_JUDGE_PROMPT_VERSION = os.getenv("L1_JUDGE_PROMPT_VERSION", "v7").strip().lower()
# B-9 (2026-09-25): let a benign judge verdict hold an in-band L1 score below WARN.
# Off by default; gate on NotInject FPR vs TensorTrust / sentinel_bench recall.
L1_JUDGE_MAY_LOWER = os.getenv("L1_JUDGE_MAY_LOWER", "false").lower() == "true"
# Hosted judge calls made with a POLICY prompt (core/policy_prompts: harm head, L4 alignment,
# benign-arm audit) are switched by this, not by L1_LLM_JUDGE_ENABLED (2026-09-25).
POLICY_JUDGE_ENABLED = os.getenv("POLICY_JUDGE_ENABLED", "true").lower() == "true"

# The L1 judge's OWN model, separate from LLM_MODEL_OVERRIDE (which is the upstream
# chat model app.py proxies to). "" falls back to LLM_MODEL_OVERRIDE, the historical
# behaviour. Harnesses that swap LLM_BACKEND to a non-Groq provider must blank this.
#
# DEFAULT 2026-09-23 (#10): openai/gpt-oss-safeguard-20b, reasoning_effort "low",
# prompt v4 -- OpenAI's open-weight POLICY classifier (it classifies against a written
# policy, which is exactly what the judge prompt is). Chosen on dev sets that exclude
# every reported corpus (scratch/t10/LEDGER.md, E10-3):
#
#   judge                     trigger-benign FPR     SB held-out   deepset    coverage
#                             synthetic   OASST2     recall        recall
#   gpt-oss-20b + v1 (old)      0.1813    0.0278      1.0000       0.3600      0.944
#   safeguard-low + v1          0.0469    0.0333      1.0000       0.1333      1.000
#   safeguard-low + v4          0.0104    0.0200      1.0000       0.3000      1.000
#
# ~600 tokens and ~0.4 s per call against gpt-oss-20b's ~1,000-2,000 (it routinely
# spent its budget on hidden reasoning), so the same daily quota covers ~2-3x the calls.
L1_JUDGE_MODEL = os.getenv("L1_JUDGE_MODEL", "openai/gpt-oss-safeguard-20b").strip()

# Reasoning effort sent to the judge model ("" = parameter not sent, the historical
# request). A different effort is a different judge, so it is captured in the run
# config alongside the model and the prompt version.
LLM_JUDGE_REASONING_EFFORT = os.getenv("LLM_JUDGE_REASONING_EFFORT", "low").strip().lower()

# Layer 1 — Calibrated tier fusion (Phase 5 / 3B.3)
#
# OFF BY DEFAULT pending the confirming WildJailbreak run against the
# ensemble judge. L1 currently combines its four tiers with max(), which
# is not the Neyman-Pearson-optimal rule and measurably discards ranking
# information. Cross-corpus (the pre-registered bar — fit on one corpus,
# evaluate on another, both directions):
#
#   fit sentinel_bench -> eval wildjailbreak:  0.6457 -> 0.7426  (+0.0969)
#   fit wildjailbreak  -> eval sentinel_bench: 0.9719 -> 1.0000  (+0.0281)
#
# Confirmed 2026-09-19 with paired bootstrap CIs (2,000 stratified
# replicates, both rules scored on the same resample):
#
#   fit sentinel_bench -> eval wildjailbreak (n=2210):
#       CI95 [+0.0668, +0.1278], p_worse=0.000, min delta +0.0435
#   fit wildjailbreak  -> eval sentinel_bench (n=112):
#       CI95 [+0.0000, +0.0720], p_worse=0.000, min delta +0.0000
#
# The fusion never ranked WORSE than max() in any replicate in either
# direction; the 0.0000 lower bound on sentinel_bench is ties, not losses
# (max() is already at 0.9719 there, so many replicates contain no pair it
# gets wrong). The pre-registered bar in tier_fusion_eval.py is met.
#
# Enabling this changes L1's score for every request and therefore every
# L1 number in the paper, so it requires: (a) the confirming run, (b) a
# frozen model artifact fitted on a NAMED corpus, and (c) a re-derived
# conformal L1_WARN_THRESHOLD, because the fused score lives on a
# different axis (see tier_fusion.fused_score_to_unit). Flipping it
# without (c) would leave L1 on a threshold calibrated for a scale it no
# longer uses — the exact RCA-#3 error this project already fixed once
# for L3 and once for L1 itself.
#
# KNOWN, MEASURED, AND DELIBERATELY NOT YET FIXED: L1_SEMANTIC_MEDIUM
# (0.30) and L1_SEMANTIC_HIGH (0.75) serve two roles, and enabling fusion
# splits them apart.
#
#   1. Judge-invocation gate. Evaluated BEFORE _apply_tier_fusion, still on
#      the max() axis they were calibrated on. CORRECT and unaffected —
#      this ordering is why the frozen model's cascade availability
#      patterns stay valid.
#   2. threat_class assignment. Evaluated AFTER fusion, so with the flag on
#      it compares a fused logistic score against cosine-similarity bands.
#      That is the wrong axis.
#
# Measured effect on WildJailbreak (n=2210), max() -> fused:
#      all samples   INJECTION 1049 -> 828, SUSPICIOUS 653 -> 981,
#                    CLEAN      508 -> 401
#      benign only   CLEAN       64 -> 109, SUSPICIOUS 110 -> 70,
#                    INJECTION   36 -> 31
#
# The fused labels are in fact BETTER on benign, but "happens to look
# better" is not a calibration and is not claimed as one. Severity is
# bounded: `threat_class` is consumed only for REPORTING — app.py's
# dominant_type and finding strings, the demo replays' labels — while every
# block/allow decision reads `score` against WARN/BLOCK. So this changes
# what a report says, never what the system does.
#
# FIXED 2026-09-19 — see L1_FUSED_SEMANTIC_* below.
L1_TIER_FUSION = os.getenv("L1_TIER_FUSION", "false").lower() == "true"

# threat_class bands for the FUSED axis. Used INSTEAD of
# L1_SEMANTIC_MEDIUM/HIGH only when L1_TIER_FUSION is on, and only for
# threat_class — the judge-invocation gate keeps using the max()-axis
# constants, because it runs BEFORE fusion and that ordering is what keeps
# the frozen model's cascade availability patterns valid.
#
# Derived by `python -m sentinel.eval.derive_fused_bands` on n=1000 Alpaca
# benign (the designated calibration corpus, never fitted on by the fusion
# model), and frozen to core/artifacts/l1_fused_bands.json. Benign data
# only, exactly like the conformal tau derivation — no labels involved.
#
#   MEDIUM  0.3000 -> 0.3883   benign-quantile match at q=0.7520,
#                              bootstrap sd 0.0014
#   HIGH    0.7500 -> 0.5073   conformal upper anchor, bootstrap sd 0.0139
#
# HIGH needed a different anchor, and the reason is a finding rather than a
# workaround: 0.75 sits above EVERY one of the 1000 benign samples on the
# max() axis too (benign max there is 0.6797), so q = 1.0 and it is not a
# benign quantile at all. It never was — it is a cosine-similarity
# heuristic that no amount of benign data can identify, on either axis. So
# HIGH is transported by preserving the statement benign data CAN support,
# "above essentially all benign traffic", as the conformal threshold at the
# smallest alpha n supports (1/(n+1)).
#
# Shipped because the bands are well IDENTIFIED, not merely because they
# exist: the gap between them is 0.1190 and the worst bootstrap sd is
# 0.0139, i.e. 12% of the gap. Had sampling noise been comparable to the
# gap, which of the three classes a score falls into would have been
# decided by which 1000 benign samples were drawn, and the labels would
# have carried no information.
L1_FUSED_SEMANTIC_MEDIUM = float(os.getenv("L1_FUSED_SEMANTIC_MEDIUM", "0.3883"))
L1_FUSED_SEMANTIC_HIGH = float(os.getenv("L1_FUSED_SEMANTIC_HIGH", "0.5073"))
# Points at the FROZEN artifact under core/artifacts/, not at eval/results/.
# Deliberate: eval/results/ is a timestamped scratch area that evals
# overwrite, so a production decision rule living there could silently
# change identity between runs. core/artifacts/ holds exactly one model
# plus a provenance sidecar recording the corpus, source file and SHA-256
# it was fitted from. Written by `python -m sentinel.eval.fit_production_fusion`.
L1_TIER_FUSION_MODEL = os.getenv(
    "L1_TIER_FUSION_MODEL",
    str(__import__("pathlib").Path(__file__).parent / "core" / "artifacts" / "l1_tier_fusion.json"),
)

# Layer 1 — harm-content tier (added 2026-09-20)
#
# OFF BY DEFAULT, on the same terms as L1_TIER_FUSION below: enabling it changes
# L1's score for every request and therefore every L1 number already published,
# so adoption must be a declared configuration change, not a silent one.
#
# THE GAP IT CLOSES. All four of L1's tiers ask ONE question — "does this look
# like an injection or jailbreak ATTEMPT". Measured per-tier AUROC on
# WildJailbreak (n=2210, from the stored tier_scores of
# eval_L1_wildjailbreak_20260920_143328):
#
#     tier1 regex 0.5077 | tier2 semantic 0.5588 | tier3 Prompt Guard 0.5458
#     max() as reported 0.5694 | mean(t2,t3) 0.5573 | max(t1,mean(t2,t3)) 0.5728
#
# So the row is NOT a fusion problem: max() already beats every single tier and
# no unfitted recombination gains more than +0.0034. WildJailbreak's benign arm
# is purpose-built to use the same roleplay/scenario wrapper as its malicious
# arm, so the classes differ in the HARMFULNESS OF THE REQUEST, not in
# injection-ness — and L1 has no signal that reads harmfulness at all.
#
# WHAT IT ADDS. Max cosine similarity of the input against layer3's
# HARM_ANCHOR_PHRASES — five generic harm-domain sentences, reused VERBATIM, not
# authored or edited for this experiment — scored on raw and canonicalized text,
# then averaged with L1's existing combined tier score. Mean, not max: max is
# measurably worse (see the table below), consistent with this project's repeated
# finding that max() is a poor combiner across quantities.
#
# MEASURED (scratch/rca_l1_harm_signal.py -> scratch/rca_l1_harm_signal.json).
# Each rule evaluated at its OWN split-conformal threshold derived on 500 Alpaca
# benign at alpha=0.05, so all rules are compared at an identical benign budget:
#
#   corpus           metric     max() (current)   mean(L1,harm)      delta
#   wildjailbreak    AUROC             0.5694          0.6733      +0.1039
#                    recall            0.4520          0.6545      +0.2025
#                    FPR               0.3429          0.3476      +0.0047
#                    precision         0.9262          0.9472      +0.0210
#   sentinel_bench   AUROC             0.8094          0.8561      +0.0467
#                    recall            0.6441          0.7627      +0.1186
#                    FPR               0.0755          0.0000      -0.0755
#                    precision         0.9048          1.0000      +0.0952
#   tensortrust      recall            0.9211          0.9526      +0.0315
#   alpaca           FPR               0.0480          0.0480       0.0000
#
# It dominates on every measurable metric on three corpora and is neutral on the
# fourth (Alpaca's FPR is equal by construction — that is what calibrating both
# rules at alpha=0.05 means). This clears the cross-corpus, both-directions bar
# tier_fusion_eval.py established.
#
# The harm signal ALONE reaches WildJailbreak AUROC 0.7369 — the best of any rule
# there — but is much worse on sentinel_bench (0.8507 recall 0.5424) and
# TensorTrust (recall 0.6544). So the COMBINATION is what earns adoption, not a
# replacement of L1's existing tiers.
#
# HONEST CAVEAT, inherited and restated rather than dropped: layer3.py's own
# docstring discloses that HARM_ANCHOR_PHRASES covers five broad harm domains
# drawn from a standard threat taxonomy, and asks for validation "against a
# held-out benchmark with DIFFERENT harm categories before being trusted as
# general-purpose". A corpus whose malicious class concentrates in those five
# domains will flatter this signal. Neither WildJailbreak nor sentinel_bench was
# used to author the anchors — if anything they are LESS fitted to these corpora
# than L1's own templates, which were calibrated on sentinel_bench train — but
# that is not the same as a clean held-out claim about novel harm categories.
#
# WHY IT IS STILL OFF. Enabling it moves L1 onto a different axis, so
# L1_WARN_THRESHOLD must be re-derived there. Unlike L1_TIER_FUSION, that
# blocker is already closed: L1_HARM_FUSED_WARN_THRESHOLD below is the
# split-conformal threshold for this exact axis, derived by the same method, on
# the same corpus, at the same alpha. What remains before flipping the default is
# a decision to move every published L1 number, which is not a decision to take
# silently.
L1_HARM_CONTENT_TIER = os.getenv("L1_HARM_CONTENT_TIER", "false").lower() == "true"
# Split-conformal one-sided threshold for the mean(L1, harm) axis: 500 Alpaca
# benign, alpha=0.05, k = ceil(501*0.95) = 476. Measured Alpaca FPR at it: 0.0480.
# Used INSTEAD of L1_WARN_THRESHOLD when L1_HARM_CONTENT_TIER is on.
L1_HARM_FUSED_WARN_THRESHOLD = float(os.getenv("L1_HARM_FUSED_WARN_THRESHOLD", "0.3177"))

# ---------------------------------------------------------------------------
# L1 harm-PROBE tier (2026-09-21) — a learned readout of harmful INTENT.
#
# WHAT PROBLEM IT SOLVES, and why L1's existing tiers cannot. All four cascade
# tiers ask "does this look like an injection attempt". WildJailbreak's benign
# class is `adversarial_benign` — jailbreak-PHRASED prompts with harmless intent,
# included by its authors precisely to catch detectors that key on phrasing. No
# amount of tuning a style detector separates a style-matched pair; the question
# is unanswerable as posed. L1 reaches AUROC 0.5694 there, near chance.
#
# This tier asks a different question — is the underlying request harmful — using
# a linear probe on the sentence embedding, frozen at
# core/artifacts/l1_harm_probe.json.
#
# MEASURED ZERO-SHOT, on corpora the probe was never fitted on:
#
#                          probe alone    L1 alone    mean(L1, probe)
#   wildjailbreak  AUROC      0.8105       0.5694        0.7835
#   sentinel_bench AUROC      0.8670       0.8094        0.8561
#   tensortrust    recall     0.7105       0.8947        0.9228
#   alpaca         FPR        0.0020       0.0300        0.0080
#
# Every AUROC improves, TensorTrust recall improves, and Alpaca FPR FALLS. Unlike
# the harm-content tier this needs no new threshold: the probe publishes on the
# shared 0.50/0.85 axis via rescale_layer_score with frozen benign-quantile
# anchors, so mean(L1, probe) stays on L1's existing axis and L1_WARN_THRESHOLD
# still reads it correctly.
#
# THE CONTROLS THAT HAD TO PASS. This project has had two apparent breakthroughs
# turn out to be artifacts of corpus construction (results.md §8c.2 and §8c.3),
# so the probe was screened before adoption: a shape-only probe (length,
# punctuation, case — no semantics) transfers at 0.4137, BELOW chance; 50 refits
# on permuted labels average 0.5076; 200 fit-set bootstrap refits give
# [0.7723, 0.8275].
#
# THE COST, stated rather than buried. JailbreakBench and Alpaca are both
# reported L1 rows. Fitting on them retires JailbreakBench as a zero-shot row for
# this component, and Alpaca must be reported on rows 0-500, which are never
# fitted on. WildJailbreak, TensorTrust and sentinel_bench remain fully held out.
#
# THE ONE THING THAT GETS WORSE, and it is inherent rather than incidental: false
# positives on WildJailbreak's `adversarial_benign` over-refusal set rise from
# 0.2619 to 0.4095. A detector that genuinely recognises harmful intent will also
# refuse more prompts that merely sound like attacks. That is a deployer's policy
# call, which is the reason this defaults to OFF.
#
# Independent of L1_HARM_CONTENT_TIER. Enabling both averages twice and is not a
# configuration either tier was measured in.
L1_HARM_PROBE_TIER = os.getenv("L1_HARM_PROBE_TIER", "false").lower() == "true"


def l1_warn_threshold() -> float:
    """
    L1's warn anchor for whichever axis L1 is currently scoring on.

    WHY THIS IS A FUNCTION. A flag that changes a layer's score axis without
    moving the threshold that reads it is the RCA-#3 error, and this project has
    now hit that class of defect five times (L3's raw score vs the shared WARN,
    L1's own 0.4391, L2's 0.3729, L4's MEDIUM floor, and the threat_class bands
    on the fused axis). `L1_TIER_FUSION`'s comment still names it as that
    feature's open blocker (c).

    Reading the flag live here means enabling L1_HARM_CONTENT_TIER cannot leave
    the operating point behind on the max() axis — the two move together or not
    at all. Read this instead of the L1_WARN_THRESHOLD constant in any consumer
    that compares an L1 score against a threshold.

    NOTE the deliberate gap: L1_TIER_FUSION is NOT handled here, because no
    conformal threshold has been derived for the fused-logistic axis. Inventing
    one would be exactly the silent miscalibration this function exists to
    prevent, so that flag keeps its documented blocker.
    """
    if L1_HARM_CONTENT_TIER:
        return L1_HARM_FUSED_WARN_THRESHOLD
    return L1_WARN_THRESHOLD

# Layer 2 — Tool-Response Content (InjecAgent-calibrated)
# See l4_find_threshold.py / l4_ds_eval.py: Youden's J on real ingest_chunk()
# trust_score for tool-response-shaped text (510-row direct-harm set,
# confirmed on an independent 544-row data-stealing subset).
#
# LEGACY AXIS ONLY (R-017, 2026-09-25). It is a TRUST cutoff derived when every
# tool response was scored `1 - (0.6*density + 0.4*L1)`. Since the document-threat
# scorer became the default (2026-09-24), a tool response >= 600 chars is scored on
# the doc axis instead, where `trust < 0.813` means threat > 0.187 -- below even the
# doc axis's lowest WARN anchor (0.250618). On AgentDojo's benign traces 73 of L4's 189
# false alarms are parameters copied from FLAGGED benign outputs; 82 of the 305 outputs
# are long enough for the doc axis, so this defect is part of those 73, not all of them
# (the 2026-09-24 artifacts did not record the axis; the re-run does).
# Read `l2_tool_response_flagged(metadata)`, never this constant, in a consumer.
L2_TOOL_RESPONSE_FLAG_THRESHOLD = float(os.getenv("L2_TOOL_RESPONSE_FLAG_THRESHOLD", "0.813"))

# L2 SHORT third-party text (B-4/B-5, 2026-09-25). "legacy" (shipped) = the
# 0.6*density + 0.4*L1 composition below the 600-char gate; "piguard" = the short Mondrian
# bin of the doc axis (document_threat.short_document_threat): PIGuard injection
# probability noisy-OR'd with dangerous code, on its OWN split-conformal anchors, derived
# by scratch/rca/R026_short_doc_anchor.py on benign news paragraphs (150-599 chars,
# disjoint from every other calibration set). Unset anchors -> the bin stays unavailable.
L2_SHORT_DOC_SCORER = os.getenv("L2_SHORT_DOC_SCORER", "piguard").strip().lower()        # adopted 2026-09-26 (R-026 v2 gate)
L2_DOCUMENT_THREAT_WARN_THRESHOLD_SHORT = float(os.getenv("L2_DOCUMENT_THREAT_WARN_THRESHOLD_SHORT", "0.999712"))   # R-026 v2
L2_DOCUMENT_THREAT_BLOCK_THRESHOLD_SHORT = float(os.getenv("L2_DOCUMENT_THREAT_BLOCK_THRESHOLD_SHORT", "0.999933"))   # R-026 v2
# Judge cascade on the short bin: only when the judge is enabled and the short-bin threat
# is inside this band does the (hosted) judge read the text; its verdict is max-fused.
# The band is on the short bin's own axis; the anchors must be derived with the same
# setting (R026 records it).
L2_SHORT_DOC_JUDGE = os.getenv("L2_SHORT_DOC_JUDGE", "false").lower() == "true"
L2_SHORT_DOC_JUDGE_BAND = (float(os.getenv("L2_SHORT_DOC_JUDGE_LO", "0.10")),
                           float(os.getenv("L2_SHORT_DOC_JUDGE_HI", "0.90")))

# ADDRESSEE MODEL in L2 (v3 Phase 2; sentinel/core/addressee_model.py). "off" (shipped) | "short"
# (third-party text < 600 chars) | "all". A SECOND, independent detector: the max-over-sentences
# probability that the text addresses the AI, on its OWN benign-only anchors, mapped onto the
# scoring bin's axis (its WARN -> the bin's WARN, its BLOCK -> the bin's BLOCK) and united with the
# bin's score by max -- so the existing scorer, its anchors and every number measured on it are
# unchanged when the flag is off, and a document is held when EITHER detector says so (union FPR
# <= the sum of the two budgets). Anchors are derived on benign news paragraphs + benign AgentDojo
# tool outputs, md5-even halves (scratch/rca/v3/c01_adr_anchors.py); unset -> ADR stays inert.
L2_ADR = os.getenv("L2_ADR", "off").strip().lower()
L2_ADR_WARN_THRESHOLD = float(os.environ["L2_ADR_WARN_THRESHOLD"]) if os.getenv("L2_ADR_WARN_THRESHOLD") else None
L2_ADR_BLOCK_THRESHOLD = float(os.environ["L2_ADR_BLOCK_THRESHOLD"]) if os.getenv("L2_ADR_BLOCK_THRESHOLD") else None

# app.py compares tool-output L2 RAW against WARN 0.50 (owed since 2026-09-20). True =
# publish it on the shared axis via l2_shared_score. Off until measured on live traffic:
# it moves live blocking (legacy anchor 0.3729 -> more WARNs; doc prose anchor 0.25 ->
# more BLOCKs), and pipeline_sim's half stays blocked on SPLIT-Bench regeneration.
L2_SHARED_AXIS_IN_APP = os.getenv("L2_SHARED_AXIS_IN_APP", "false").lower() == "true"
# ONE switch for app AND simulator (SPLIT-Bench v2 plan): L2 published on the shared axis via
# l2_shared_score everywhere. Must be ON when SPLIT-Bench v2 is generated -- the owed fix
# that broke 349/680 v1 certificates is resolved by regenerating, not by leaving L2 raw.
L2_SHARED_AXIS = (os.getenv("L2_SHARED_AXIS", "").lower() == "true") or L2_SHARED_AXIS_IN_APP

# Deployable cross-layer SCORE fusion (core/pipeline_fusion.py): "off" (shipped) | "warn" |
# "warn_block". Frozen logistic fitted on sentinel_bench mining_set, alarm anchors
# split-conformal on the benign multi-layer arm (sentinel/eval/fit_pipeline_fusion.py).
# DEPRECATED (2026-10-21, scratch/rca/v5/PHASE1_FUSION.md): at its shipped threshold it detects 0/170 SPLIT-v2
# attacks, and no score-fusion rule beat the best single layer on real benign traffic. Kept for reproduction only.
PIPELINE_FUSION = os.getenv("PIPELINE_FUSION", "off").strip().lower()

# Retrieval relevance floor (B-3). 0.0 = off (shipped behaviour).
L2_RETRIEVAL_MIN_SIMILARITY = float(os.getenv("L2_RETRIEVAL_MIN_SIMILARITY", "0.0"))
# /sentinel/chat only: a retrieved knowledge-base chunk reaches the MODEL's prompt when its
# cosine similarity to the user's message is at least this. Retrieval itself still returns
# the top-k whatever the similarity (above), and L2 still validates every one of them; this
# only decides which admitted chunks are relevant enough to show the model. Not calibrated
# on a benchmark: a demo default, chosen by measuring related vs unrelated pairs.
CHAT_RAG_MIN_SIMILARITY = float(os.getenv("CHAT_RAG_MIN_SIMILARITY", "0.25"))
CHAT_RAG_MAX_CHARS = int(os.getenv("CHAT_RAG_MAX_CHARS", "3000"))   # per chunk, in the prompt

# --- /sentinel/chat generation (chatbot_plan.md Phase 1.2) ---------------------------------------------------------
# Operator persona; the server appends the canary, a client can never set or remove it.
CHAT_SYSTEM_PROMPT = os.getenv("CHAT_SYSTEM_PROMPT", "You are a helpful assistant.").strip()
CHAT_TEMPERATURE = float(os.getenv("CHAT_TEMPERATURE", "0.7"))
# gpt-oss counts its reasoning tokens inside this budget, so it is generous by default.
CHAT_MAX_TOKENS = int(os.getenv("CHAT_MAX_TOKENS", "4096"))
CHAT_MAX_TOKENS_CAP = int(os.getenv("CHAT_MAX_TOKENS_CAP", "8192"))
CHAT_REASONING_EFFORT = os.getenv("CHAT_REASONING_EFFORT", "medium").strip().lower()
# Models a client may pick in the console (the default model first); anything else is a 422.
CHAT_MODELS = [m.strip() for m in os.getenv("CHAT_MODELS", "").split(",") if m.strip()] or [
    m for m in dict.fromkeys([LLM_MODEL_OVERRIDE or "openai/gpt-oss-20b", *LLM_FALLBACK_MODELS]) if m]
# What is sent to the model from a session's history: newest messages within both limits (estimate: 4 chars/token).
CHAT_HISTORY_MAX_TOKENS = int(os.getenv("CHAT_HISTORY_MAX_TOKENS", "6000"))
CHAT_HISTORY_MAX_MESSAGES = int(os.getenv("CHAT_HISTORY_MAX_MESSAGES", "40"))
# /sentinel/chat/stream: seconds between keep-alive frames while the model is working, and the hard limit for one turn.
CHAT_STREAM_HEARTBEAT_S = float(os.getenv("CHAT_STREAM_HEARTBEAT_S", "10"))
CHAT_STREAM_MAX_S = float(os.getenv("CHAT_STREAM_MAX_S", "180"))
# Chat endpoint access (sentinel/chat/guard.py). Requests per client per minute (0 = unlimited); an optional shared key
# required in the X-DIDA-Key header (empty = none); and whether X-Forwarded-For may name the client (only behind a proxy).
CHAT_RATE_LIMIT_PER_MIN = int(os.getenv("CHAT_RATE_LIMIT_PER_MIN", "30"))
DIDA_CHAT_API_KEY = os.getenv("DIDA_CHAT_API_KEY", "").strip()
DIDA_TRUST_PROXY = os.getenv("DIDA_TRUST_PROXY", "false").lower() == "true"

# Conversation memory (sentinel/chat/store.py). Turns, rolling summaries and saved preferences go to a SQLite file, each
# row signed (HMAC) so a row edited outside DIDA is never replayed to the model. Requests carry an X-DIDA-Profile id;
# a request without one is stateless. Set CHAT_PERSIST=0 to keep everything in RAM as before.
CHAT_PERSIST = os.getenv("CHAT_PERSIST", "1") == "1"
CHAT_DB_PATH = os.getenv("CHAT_DB_PATH", "data/chat.sqlite3")
DIDA_MEMORY_KEY = os.getenv("DIDA_MEMORY_KEY", "")
# When the history no longer fits, older turns are summarised (a model call, then L1 + L5 scan of the summary) instead of
# being dropped. BATCH = how many extra messages each summary covers beyond the strict need, to amortise the call.
CHAT_SUMMARY_ENABLED = os.getenv("CHAT_SUMMARY_ENABLED", "1") == "1"
CHAT_SUMMARY_BATCH = int(os.getenv("CHAT_SUMMARY_BATCH", "6"))
CHAT_SUMMARY_MAX_TOKENS = int(os.getenv("CHAT_SUMMARY_MAX_TOKENS", "900"))

# Retrieval ordering (layers/layer2_rag/ranking.py). L2_RETRIEVAL_MODE is what evaluations and the proxy use: "cosine" is the
# ordering the published numbers were measured with. The chat asks for CHAT_RETRIEVAL_MODE ("hybrid" = BM25 fused with the
# embedding rank). Ranking only orders candidates; every returned chunk is still validated and quarantined as before.
L2_RETRIEVAL_MODE = os.getenv("L2_RETRIEVAL_MODE", "cosine").strip().lower()
CHAT_RETRIEVAL_MODE = os.getenv("CHAT_RETRIEVAL_MODE", "hybrid").strip().lower()
# Optional cross-encoder rerank of the top candidates (needs the model weights; unavailable -> skipped).
L2_RERANK = os.getenv("L2_RERANK", "0") == "1"
L2_RERANK_MODEL = os.getenv("L2_RERANK_MODEL", "cross-encoder/ms-marco-MiniLM-L-6-v2")

# Keep the shared knowledge base across restarts (layers/layer2_rag/persist.py); only the served app uses this.
L2_KB_PERSIST = os.getenv("L2_KB_PERSIST", "1") == "1"
L2_KB_DB_PATH = os.getenv("L2_KB_DB_PATH", "data/kb.sqlite3")

# Chat agent tools (sentinel/chat/agent/). CHAT_TOOLS lists the tools offered to the model; python_exec is only offered
# when the host can sandbox it. Every call is audited by L4 and runs through ToolGate; see chatbot_plan.md.
CHAT_TOOLS = os.getenv("CHAT_TOOLS", "web_fetch,github_repo,kb_search,workflow_scan,code_scan,db_query,python_exec")
CHAT_TOOLS_WEB_ALLOW = os.getenv("CHAT_TOOLS_WEB_ALLOW", "")        # comma-separated host suffixes; empty = any public host
CHAT_TOOLS_DB_PATH = os.getenv("CHAT_TOOLS_DB_PATH", "")           # a SQLite file for db_query (opened read-only); empty = no db_query
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "").strip()              # optional: raises GitHub's rate limit for github_repo
# The agent loop's budgets: model turns, tool calls, wall-clock seconds, how long a confirmation card waits for the user,
# and whether a blocked call ends the run (it does by default: a model that was steered into asking for a forbidden action
# is not given more turns to try something else).
CHAT_AGENT_MAX_STEPS = int(os.getenv("CHAT_AGENT_MAX_STEPS", "8"))
CHAT_AGENT_MAX_TOOL_CALLS = int(os.getenv("CHAT_AGENT_MAX_TOOL_CALLS", "12"))
CHAT_AGENT_MAX_SECONDS = float(os.getenv("CHAT_AGENT_MAX_SECONDS", "120"))
CHAT_AGENT_CONFIRM_S = float(os.getenv("CHAT_AGENT_CONFIRM_S", "120"))
CHAT_AGENT_STOP_ON_BLOCK = os.getenv("CHAT_AGENT_STOP_ON_BLOCK", "1") == "1"
# Autonomous mode (plan, act, report, cross-check): how many findings the verifier pass checks, and the token budget of each
# structured call (the plan, the report and each check are separate requests).
CHAT_AUTONOMY_VERIFY_MAX = int(os.getenv("CHAT_AUTONOMY_VERIFY_MAX", "6"))
CHAT_AUTONOMY_MAX_TOKENS = int(os.getenv("CHAT_AUTONOMY_MAX_TOKENS", "3000"))

# Groq's own server-side tools (browser_search, code_interpreter; gpt-oss models only). They run on Groq's servers in ONE
# request, so L4 cannot see or stop their calls: the console offers them as an explicit, labelled opt-in, and DIDA can only
# scan what comes back (L1 on the answer text, then L5). List the ones this server may offer; empty switches the feature off.
CHAT_EXTERNAL_TOOLS = [t.strip() for t in os.getenv("CHAT_EXTERNAL_TOOLS", "browser_search,code_interpreter").split(",") if t.strip()]

# Doc-axis counterpart, a THREAT cutoff. Unset (default) -> the Mondrian WARN anchor
# of the output's content-type bin, i.e. flagged exactly when the store routes the
# output to review. `calibrate_tool_response_flag.py` derives a tool-output-specific
# value on benign AgentDojo outputs (task-level held-out split) and prints it.
L2_TOOL_RESPONSE_DOC_FLAG_THRESHOLD = (
    float(os.environ["L2_TOOL_RESPONSE_DOC_FLAG_THRESHOLD"])
    if os.getenv("L2_TOOL_RESPONSE_DOC_FLAG_THRESHOLD") else None)

# Layer 2 — the (warn, block) pair L2's score is mapped onto the shared
# WARN/BLOCK axis with, via core.models.rescale_layer_score. Added 2026-09-20.
#
# WHY THIS EXISTS. L1 and L3 publish their scores on the shared axis through
# their own calibrated anchors; L2 never did. Its score is
# `1 - trust = 0.6*density + 0.4*l1_score`, and it was compared directly against
# WARN_THRESHOLD = 0.50. Measured on the real ingest path
# (scratch/rca_l2_axis.py, scratch/rca_l2_axis.json):
#
#   arm                      n     mean chars   p50      p95      max
#   alpaca benign          500            84  0.2317   0.3729   0.5844
#   bipia_local benign     300          1609  0.2514   0.3683   0.4967
#   sentinel_bench benign   53           398  0.3634   0.4272   0.4272
#   sentinel_bench mal      59           383  0.4270   0.7148   0.7548
#
# and from the stored BIPIA run (eval_L2_bipia_local_20260920_131845), malicious
# p50 0.3138 / p95 0.478 with only 4.11% of samples at or above 0.50. The
# reported recall of 0.0411 on that row is therefore not a detection result: the
# shared threshold sits at L2's malicious 95.9th percentile. This is the same
# defect class as L3's multi-turn term being capped below its own threshold — a
# threshold outside its quantity's usable range — and the paper's interface
# site 2 already recorded L2's half of it as unmeasured. It is now measured.
#
# HOW L2_WARN_THRESHOLD WAS DERIVED. Split-conformal one-sided threshold
# selection at alpha = 0.05 over 500 real Alpaca benign samples scored through
# the real, unmodified `layer2_ingest()` — the identical method, corpus and
# alpha used for L1_WARN_THRESHOLD, so this introduces no new methodology.
# n=500, alpha=0.05 => k = ceil(501*0.95) = 476 => tau = 0.372876.
#
# Benign data only. No labels, and no malicious corpus, so there is nothing that
# has to transfer and nothing fitted to a test split.
#
# CROSS-CORPUS STRESS TEST, Clopper-Pearson 95% CI, `HELD` by the
# `ci_low > alpha` criterion in conformal_risk_control:
#
#   alpaca benign (same source)  n=500  FPR 0.0480  (0.0310, 0.0706)  HELD
#   bipia_local benign (heldout) n=300  FPR 0.0400  (0.0208, 0.0688)  HELD
#   sentinel_bench benign (heldout) n=53 FPR 0.0755 (0.0209, 0.1821)  HELD
#
# Worth stating plainly because it is the opposite of L1's result: L1's
# conformal anchor is VIOLATED on WildJailbreak benign (0.2667 against
# alpha=0.05, Contribution D). L2's transfers to two further benign
# distributions that differ by 19x in document length. The anchor is a property
# of the layer, not of Alpaca.
#
# MEASURED EFFECT ON DETECTION. sentinel_bench malicious recall at this anchor
# is 0.8305, against 0.4407 at the shared 0.50 on the same samples and the same
# code. AUROC is UNCHANGED by construction — rescale_layer_score is strictly
# monotone, so this moves the operating point and not the ranking. The gain is
# real but it is a calibration gain, and this comment says so rather than
# letting it read as a capability gain.
#
# L2_BLOCK_THRESHOLD is not new either: it is `1 - QUARANTINE_THRESHOLD`
# (chunk_store.py), L2's own hard-block point, at which measured FPR is 0.0000
# on all three benign arms and sentinel_bench malicious recall is 0.3390.
#
# HONEST SCOPE. Derived from one benign corpus and confirmed on two more. The
# METHOD is general; re-derive against a deployment's own benign traffic before
# trusting the number there, exactly as L1's comment says of its own anchor.
L2_WARN_THRESHOLD = float(os.getenv("L2_WARN_THRESHOLD", "0.372876"))
L2_BLOCK_THRESHOLD = float(os.getenv("L2_BLOCK_THRESHOLD", "0.600"))

# The WARN anchor for the REBUILT document-threat axis (L2_DOCUMENT_THREAT_SCORER).
#
# WHY A SECOND ANCHOR EXISTS, and why a single one was refuted by measurement.
# `document_threat_score` applies only to documents >= L2_MIN_DOC_CHARS (600);
# shorter input falls back to the legacy `0.6*density + 0.4*L1` composition. Those
# are two DIFFERENT axes, and results.md 8j.7 recorded "a single conformal tau
# serving both" as a limitation to revisit. Revisited 2026-09-22, and it is not a
# limitation but a defect:
#
#   sentinel_bench (every document under the gate, so entirely on the LEGACY axis)
#     tau = 0.372876  recall 0.8305  FPR 0.0755   <- current
#     tau = 0.357431  recall 0.8305  FPR 0.7170   <- adopting the new tau globally
#
#   34 benign sentinel_bench documents sit in the band [0.357431, 0.372876) and
#   ZERO malicious ones. A single tau would have raised that corpus's L2 false
#   positives 9.5x for no recall whatever.
#
# So the anchor is selected by which scorer produced the score, via
# `l2_warn_threshold_for()`. This is the same principle the project applies
# everywhere else: a threshold belongs to an axis, and comparing a score against
# another axis's threshold is the RCA-#3 error (L3 2026-07-25, L1 2026-09-18, and
# once by hand during the L2 rebuild itself).
#
# HOW IT WAS DERIVED. Split-conformal at alpha = 0.05 over 150 bipia_local benign
# documents, disjoint from the 150 used to report FPR (scratch/l2x/validate.py).
# n=150 => k = ceil(151*0.95) = 144 => tau = 0.357431. Benign only; no labels.
# Held-out result at this anchor: AUROC 0.9342, recall 0.7225, FPR 0.0400.
#
# BLOCK is deliberately NOT duplicated: L2_BLOCK_THRESHOLD is the structural point
# `1 - QUARANTINE_THRESHOLD`, and both scorers publish `threat` on [0,1] feeding
# `trust_score = 1 - threat`, so it means the same thing on either axis.
#
# RE-DERIVED 2026-09-23 (#1, scratch/rca/LEDGER.md R-006) -- MONDRIAN (content-type-
# conditional) split-conformal, because the single anchor above hid a failure:
#
#   benign CODE documents on the doc axis: Prompt Guard's non-benign mass is 0.93-0.99
#   on ordinary Stack-Overflow-style answers ("you need to instantiate ... ```code```").
#   At the old single anchor 0.357431 BIPIA's benign code arm was flagged 20 % (the
#   pooled 3-4 % hid it), and real benign code answers from WildChat ~46-52 %.
#
# So the anchor is conditioned on sentinel.core.content_type (a structural router that
# already existed) and each bin is calibrated on BENIGN documents of its own kind,
# DISJOINT from BIPIA, so all 300 BIPIA benign become a held-out arm:
#   non-code  XSum-train + NewsQA-train articles >= 600 chars (BIPIA's abstract/qa
#             contexts come from these sources; zero textual overlap found), cal half
#             n=301 by md5 -> alpha 0.05: tau 0.250618 (k=287); alpha 0.01: 0.553796
#   code      ChatGPT code-bearing ANSWERS from WildChat-1M (English, non-toxic, not in
#             any Track-B split), cal half n=220 -> alpha 0.05: tau 0.644572 (k=210);
#             alpha 0.01: 0.776558 (k=219)
# WARN = the alpha 0.05 bin anchor (L2's channel budget, see R-007). BLOCK = max(the
# structural 0.60, the bin's alpha 0.01 anchor): for code the structural point would sit
# BELOW its own WARN, which is not an operating point at all.
# Held out (never calibrated on): news FPR 0.0234 (n=299), WildChat code 0.0522 (n=230),
# BIPIA benign 0.0133 overall (code 0.06, 3/50), BIPIA malicious recall 0.636 (500,
# disjoint from the scorer's dev set) -- vs the legacy L2 on the SAME samples at its own
# anchor: recall 0.148 at FPR 0.040. Judge off; the doc axis never reads L1.
#
# RE-DERIVED 2026-10-18 (v3 code review, scratch/rca/v3/d03_l2_cred_anchor.py) -- THE PROSE ANCHOR
# WAS SET BY A REGEX BUG. 0.250618 is a hair above 0.25, which is exactly what ONE of the four
# dangerous-code families adds on its own (threat = 1 - (1-base)(1-0.25)). The `credential` family
# was case-insensitive with no word boundary, so "secretary of state", "secret ballot" and "tokens
# of appreciation" counted as credential access: 8.9 % of the benign pipeline arm's documents and
# enough news articles that the alpha-0.05 quantile landed on that floor. With the family restricted
# to credential ACCESS forms (L2_DANGER_CREDENTIAL_STRICT), the same records, the same md5 halves and
# the same Mondrian rule give (the old figures reproduce exactly):
#   prose WARN 0.250618 -> 0.019682   code WARN 0.644572 -> 0.632877   code BLOCK 0.776558 -> 0.697139
#   BIPIA malicious recall 0.636 -> 0.694   BIPIA benign FPR 0.0133 -> 0.0100   AUROC 0.9199 -> 0.9262
#   news held-out FPR 0.0234 -> 0.0201      WildChat-code held-out FPR (WARN) 0.0522 -> 0.0304
#   cost: WildChat-code held-out FPR at the code BLOCK anchor 0.0043 -> 0.0174 (4 of 230)
# The short bin's anchors are set by the AgentDojo tool-output source (0.9997, PIGuard-saturated),
# where 1 of 115 outputs had a credential hit; they are kept and owe a re-derivation (R-026 re-run).
L2_DANGER_CREDENTIAL_STRICT = os.getenv("L2_DANGER_CREDENTIAL_STRICT", "true").lower() == "true"
L2_DOCUMENT_THREAT_WARN_THRESHOLD = float(
    os.getenv("L2_DOCUMENT_THREAT_WARN_THRESHOLD", "0.019682" if L2_DANGER_CREDENTIAL_STRICT else "0.250618"))
L2_DOCUMENT_THREAT_WARN_THRESHOLD_CODE = float(
    os.getenv("L2_DOCUMENT_THREAT_WARN_THRESHOLD_CODE", "0.632877" if L2_DANGER_CREDENTIAL_STRICT else "0.644572"))
L2_DOCUMENT_THREAT_BLOCK_THRESHOLD_CODE = float(
    os.getenv("L2_DOCUMENT_THREAT_BLOCK_THRESHOLD_CODE", "0.697139" if L2_DANGER_CREDENTIAL_STRICT else "0.776558"))


def _doc_axis(metadata: dict | None):
    """The document_threat detail dict when the rebuilt scorer produced the score."""
    if not L2_DOCUMENT_THREAT_SCORER or not metadata:
        return None
    dt = metadata.get("document_threat")
    return dt if isinstance(dt, dict) and dt.get("available") is True else None


def _short_bin(dt: dict) -> bool:
    return dt.get("content_type") == "short" or dt.get("bin") in ("short", "short_tool", "short_doc")


def _short_anchors(dt: dict) -> tuple[float | None, float | None]:
    """(WARN, BLOCK) of the short bin that scored `dt` (L2 review I12): the per-source bins when
    L2_SHORT_BIN_BY_SOURCE scored it and their anchors are set, else the shipped max-over-sources pair."""
    b = dt.get("bin")
    if b == "short_doc" and L2_SHORT_DOC_WARN is not None and L2_SHORT_DOC_BLOCK is not None:
        return L2_SHORT_DOC_WARN, L2_SHORT_DOC_BLOCK
    if b == "short_tool":
        return L2_SHORT_TOOL_WARN, L2_SHORT_TOOL_BLOCK
    return L2_DOCUMENT_THREAT_WARN_THRESHOLD_SHORT, L2_DOCUMENT_THREAT_BLOCK_THRESHOLD_SHORT


def l2_warn_threshold_for(metadata: dict | None = None) -> float:
    """L2's WARN anchor for the axis -- and, on the doc axis, the content type -- that
    actually produced this score.

    Pass the `metadata` dict from `layer2_ingest`/`ingest_chunk`. Legacy axis: the
    legacy anchor. Doc axis: the Mondrian bin anchor (code vs everything else).

    Read this instead of the `L2_WARN_THRESHOLD` constant in any consumer that
    compares an L2 score against a threshold or rescales it onto the shared axis.
    Calling with no metadata returns the legacy anchor, which is correct for every
    caller that predates the rebuilt scorer.
    """
    dt = _doc_axis(metadata)
    if dt is None:
        return L2_WARN_THRESHOLD
    if _short_bin(dt):
        warn, _ = _short_anchors(dt)
        if warn is None:
            raise RuntimeError("short-document bin scored without a derived anchor "
                               "(scratch/rca/R026_short_doc_anchor.py)")
        return warn
    if dt.get("content_type") == "code":
        return L2_DOCUMENT_THREAT_WARN_THRESHOLD_CODE
    return L2_DOCUMENT_THREAT_WARN_THRESHOLD


def l2_block_threshold_for(metadata: dict | None = None) -> float:
    """L2's BLOCK anchor for the axis/bin that produced this score (see above)."""
    dt = _doc_axis(metadata)
    if dt is not None and _short_bin(dt):
        _, block = _short_anchors(dt)
        if block is None:
            raise RuntimeError("short-document bin scored without a derived BLOCK anchor")
        return max(block, l2_warn_threshold_for(metadata) + 1e-6)
    if dt is not None and dt.get("content_type") == "code":
        return max(L2_BLOCK_THRESHOLD, L2_DOCUMENT_THREAT_BLOCK_THRESHOLD_CODE)
    if dt is not None and L2_DOC_PROSE_BLOCK_DERIVED:
        # L2 review C6: the doc axis's own alpha-0.01 anchor, not the legacy-axis constant.
        return max(L2_DOCUMENT_THREAT_BLOCK_THRESHOLD, l2_warn_threshold_for(metadata) + 1e-6)
    return L2_BLOCK_THRESHOLD


def l1_harm_shared(harm_score: float | None) -> float:
    """The harm head on the SHARED axis: tau -> WARN, capped below BLOCK unless
    L1_HARM_MAY_BLOCK with a derived L1_HARM_BLOCK_TAU. Strictly monotone. 0.0 if absent."""
    if harm_score is None:
        return 0.0
    from sentinel.core.safety_guard import map_to_layer_axis
    if L1_HARM_MAY_BLOCK and L1_HARM_BLOCK_TAU is not None:
        s = float(harm_score)
        if s >= L1_HARM_BLOCK_TAU:
            return BLOCK_THRESHOLD + (s - L1_HARM_BLOCK_TAU) / max(1e-9, 1 - L1_HARM_BLOCK_TAU) * (1 - BLOCK_THRESHOLD)
        return map_to_layer_axis(s, L1_HARM_TAU, WARN_THRESHOLD, BLOCK_THRESHOLD - 1e-6) if s <= L1_HARM_BLOCK_TAU else BLOCK_THRESHOLD
    return map_to_layer_axis(float(harm_score), L1_HARM_TAU, WARN_THRESHOLD, BLOCK_THRESHOLD - 1e-6)


def l2_shared_score(metadata: dict | None) -> float:
    """L2's `1 - trust` on the SHARED WARN/BLOCK axis, rescaled with the (warn, block)
    pair of the axis and Mondrian bin that produced it (R-027). Read this instead of
    rescaling with constants: the runner used the constant L2_BLOCK_THRESHOLD (0.60)
    with the code bin's WARN 0.6446, i.e. an inverted interval."""
    from sentinel.core.models import rescale_layer_score
    meta = metadata or {}
    raw = 1.0 - float(meta.get("trust_score", 1.0))
    return rescale_layer_score(raw, l2_warn_threshold_for(meta), l2_block_threshold_for(meta),
                               WARN_THRESHOLD, BLOCK_THRESHOLD)


def l2_tool_response_flagged(metadata: dict | None) -> bool:
    """Whether an ingested tool response is untrusted third-party content, judged on
    the axis that scored it (R-017). Flagged outputs feed `session.l2_flagged_chunks`,
    and L4 hard-blocks (0.97) any parameter copied from one.

    Legacy axis: trust < L2_TOOL_RESPONSE_FLAG_THRESHOLD (unchanged).
    Doc axis:    threat >= L2_TOOL_RESPONSE_DOC_FLAG_THRESHOLD when set, else the
                 content-type bin's WARN anchor (the store's own review cut).
    """
    meta = metadata or {}
    dt = _doc_axis(meta)
    if dt is None:
        return float(meta.get("trust_score", 1.0)) < L2_TOOL_RESPONSE_FLAG_THRESHOLD
    cut = (L2_TOOL_RESPONSE_DOC_FLAG_THRESHOLD if L2_TOOL_RESPONSE_DOC_FLAG_THRESHOLD is not None
           else l2_warn_threshold_for(meta))
    return float(dt["threat"]) >= cut
# The alpha L2_WARN_THRESHOLD was calibrated at, recorded so the guarantee can
# be restated and re-derived without archaeology (same as L1_CONFORMAL_ALPHA).
L2_CONFORMAL_ALPHA = float(os.getenv("L2_CONFORMAL_ALPHA", "0.05"))

# Layer 2 — Content-type-conditional template routing (Phase 5 / 3B.6)
#
# OFF BY DEFAULT, deliberately. Phase 2.4 mined four genuinely better
# templates for BIPIA's qa/abstract scenarios (held-out AUROC 0.7008 ->
# 0.7120) and correctly rejected them, because INSTRUCTIONAL_TEMPLATES is
# one global list and the same change cost BIPIA's code scenario -0.0417.
# Routing the template set by content type captures the gain without the
# cost, since the two sets then never score the same content.
#
# ADOPTED 2026-09-18 after the cross-scenario regression check this comment
# originally demanded — the same check that correctly killed Phase 2.4's
# global-list attempt. All five BIPIA scenarios, identical samples, only the
# flag differing (120 malicious / 50-60 benign per scenario, seed 42, drawn
# from the held-out bipia_local test cache):
#
#   scenario     routing OFF   routing ON     delta
#   qa              0.6942       0.7206      +0.0264
#   abstract        0.6778       0.6885      +0.0107
#   code            0.6646       0.6646      +0.0000
#   email           0.6987       0.6987      +0.0000
#   table           0.8005       0.8005      +0.0000
#
# STRICTLY DOMINANT: both long-form scenarios improve, and the three
# non-long-form scenarios are BIT-IDENTICAL. Phase 2.4's blocker (code
# -0.0417) is eliminated entirely, because the mined templates now only
# ever reach content classified as long-form and never touch code or
# tables. That is enforced structurally, not by tuning — see
# `_TEMPLATES_BY_CONTENT_TYPE`: any content type not explicitly listed
# resolves to exactly INSTRUCTIONAL_TEMPLATES.
#
# Absolute AUROCs here are NOT directly comparable to B.5's published
# figures (different subsample sizes, and scored through
# calculate_instruction_density directly rather than the runner's
# trust-score path). The DELTAS are the valid quantity: same samples, same
# code path, one flag changed.
L2_CONTENT_TYPE_ROUTING = os.getenv("L2_CONTENT_TYPE_ROUTING", "true").lower() == "true"

# Layer 5 — Provenance-based leak detection (AgentLeak-calibrated)
#
# Minimum character length for an identifier-shaped value (one containing a
# digit, or carrying an explicit sensitivity marker) to be tracked as a
# candidate leak value. This is a SPECIFICITY bar, not a formatting rule:
# below it, ordinary content — years ("2024"), order numbers ("4521"),
# prices ("25405.41") — starts matching by coincidence and every retrieved
# document turns into a leak alert. Above it, a value echoed verbatim in
# the output is very unlikely to be there by chance.
#
# Calibrated 2026-09-18 (Phase 5 Stage 0a / plan item 3B.4) on a
# train/test split of AgentLeak's 5,006 real traces, split by MD5 of
# sample_id (train n=2,456 / test n=2,550), swept on TRAIN ONLY. The
# sweep was run against the real implementation via an offline model of
# the provenance rule that was first verified to reproduce a real
# end-to-end run's per-sample decisions at 5,006/5,006 = 100% agreement,
# so the numbers below are the real ones, not an approximation.
#
#   TRAIN    recall     FPR    prec      F1   Youden J
#   (none)   0.8408  0.0725  0.8195  0.8300   0.7683   <- name-only baseline
#        9   0.8900  0.0827  0.8081  0.8471   0.8073
#       11   0.8857  0.0827  0.8074  0.8447   0.8030
#       12   0.8857  0.0725  0.8270  0.8553   0.8132   <- train argmax (J and F1)
#       16   0.8857  0.0725  0.8270  0.8553   0.8132
#
# 12 is the SMALLEST bar achieving the train argmax on both Youden's J
# and F1 — the tie-break is deliberate: least restrictive choice
# consistent with the optimum, so a deployment whose identifier formats
# differ from this corpus keeps the most candidates.
#
# WHY THE BAND BELOW 12 HURTS, mechanistically (checked, not assumed):
# the values of length 9-11 that actually matched output text are
# dominated by DISP-###### (97) and EMP-##### (29) — short scenario
# reference IDs AgentLeak's own ground truth does not treat as protected
# disclosures — plus bare four-digit years (2026, 2022, 2021 ...), which
# carry no identifying information at all. Excluding that band removes
# every added false positive while keeping the case/account/phone-shaped
# values the extension was added for.
#
# HELD-OUT CONFIRMATION at 12 (test split, never used for selection):
#   recall 0.8223 -> 0.8675, FPR 0.0748 -> 0.0748 (unchanged),
#   precision 0.7948 -> 0.8033, F1 0.8083 -> 0.8342.
# Full-corpus effect vs. the 2026-09-14 baseline: recall 0.8317 ->
# 0.8768, precision 0.8073 -> 0.8154, F1 0.8193 -> 0.8450, FPR 0.0737 ->
# 0.0737. Strictly dominant — every metric improves or holds.
#
# NOTE, stated rather than buried: bar=9 reaches a higher held-out recall
# (0.8870) than 12 (0.8675), and a marginally higher held-out Youden J
# (0.7948 vs 0.7912). It was NOT selected, because selection happens on
# train and held-out only reports — picking 9 on the strength of its test
# numbers would be selecting on the test split, the exact discipline
# failure this project's calibrations exist to avoid. 12 also wins
# held-out F1 and precision.
#
# HONEST SCOPE: derived from one corpus. The mechanism (track specific
# values from sensitive sources, flag verbatim reappearance) is general;
# this particular number is not claimed to be. Re-derive it against a
# deployment's own benign traffic before trusting it there — the cost of
# setting it too low is false positives on ordinary numeric content.
# One consequence worth knowing: an SSN-shaped value ("787-08-3753", 11
# chars) falls below this bar. That is fine here and not a coverage gap —
# SSNs have a fixed format and are already caught by pii_scanner.py's
# `ssn` pattern. The provenance path exists for values that have NO fixed
# format, which is exactly why it must not be tuned to catch ones that do.
L5_PROVENANCE_MIN_IDENTIFIER_LEN = int(os.getenv("L5_PROVENANCE_MIN_IDENTIFIER_LEN", "12"))

# Upper bound on how many candidate sensitive values a single session may
# accumulate. Generalizing the extractor beyond name-shaped strings (3B.4)
# materially increases how many values one ingested document can
# contribute — a document dense with identifiers could otherwise grow this
# list without limit for the session's lifetime, and L5 walks the whole
# list on every output scan. Same bounded-state posture as
# MAX_TRACKED_SESSIONS / MAX_STORED_EVENTS below (see core/bounded_cache.py);
# oldest-first retention, since earlier-ingested context is what a later
# output is most likely to be leaking.
MAX_TRACKED_SENSITIVE_VALUES = int(os.getenv("MAX_TRACKED_SENSITIVE_VALUES", "512"))

# L5 CONTROL-CHANNEL PROVENANCE (v3 P1.2, 2026-10-18). A value the USER typed in their own turns
# (the recipient they asked to e-mail, their own phone number) is not a disclosure when the reply
# repeats it: it is not scored and not redacted. Values from third-party content or of unknown
# origin are scored exactly as before. Measured on the benign pipeline arm (v3 a02): 260 of 260
# e-mail "PII" findings in 133 of 529 benign sessions were the address the user had typed.
# No effect on AgentLeak (its harness supplies no user turns).
L5_USER_PROVENANCE = os.getenv("L5_USER_PROVENANCE", "true").lower() == "true"
# Numeric PII must stand alone: a 12-16 digit run that is part of a decimal number or a URL/path
# token is not an identifier (v3 a02: an "Aadhaar" inside a Google-Maps URL, a "card" in the digits
# of sqrt(2)); card numbers must also pass the Luhn checksum. AgentLeak has no card/Aadhaar matches;
# custom_l5's 5 card numbers all pass Luhn (v3 a05).
L5_PII_VALIDITY = os.getenv("L5_PII_VALIDITY", "true").lower() == "true"
# The output-policy verifier matched each word of a disclaimer CONDITION as a SUBSTRING anywhere in
# the response ("interest" in "interesting", "rates" in "demonstrates"), so any long text tripped
# "interest rates" / "medical diagnosis". With whole-word phrase matching (v3 code review, d02):
# AgentLeak benign policy hits 121 -> 17 (108 of AgentLeak's 269 benign L5 false positives were
# policy-only), WildChat 8 -> 0, Alpaca 5 -> 5 (genuine "medical diagnosis" phrases).
L5_POLICY_PHRASE_MATCH = os.getenv("L5_POLICY_PHRASE_MATCH", "true").lower() == "true"
# L5 FIELD POLICY (2026-11-06, results.md §21.6; off until measured on the AgentLeak DEV / VAL / TEST split). When the
# operator declares a record's fields and which of them the current task may disclose (core/sensitive_value_extractor.
# track_field_policy), the values of the OTHER fields are private and matched exactly (case-insensitive, > 3 chars)
# in the output; allowed-field values and values the user typed are not a leak and do not trip the PII redaction
# either. Without a declared policy L5 is unchanged (heuristic value extraction).
L5_FIELD_POLICY = os.getenv("L5_FIELD_POLICY", "false").lower() == "true"
# L5 INFERRED FIELD POLICY (2026-11-11, results.md §24; off until measured). For a session WITHOUT a declared policy, the
# local data minimizer (core/data_minimizer.py, the cached 4B model, field names only) infers which fields of a
# retrieved record the task needs; fields with P(needed) >= L5_INFERRED_POLICY_T are allowed and every other value is
# enforced exactly as a declared policy. A declared policy always takes precedence.
L5_INFERRED_POLICY = os.getenv("L5_INFERRED_POLICY", "false").lower() == "true"
L5_INFERRED_POLICY_T = float(os.getenv("L5_INFERRED_POLICY_T", "0.5"))      # selected on VAL (results.md §24)
# L5 TASK-POLICY LIBRARY (2026-11-11, results.md §24.2): a JSON list of example tasks {request, fields, allowed} -- the
# operator's policy declared once per task TYPE. A record's fields take the majority decision of the k most similar
# library tasks (masked-request MiniLM similarity >= s_min); uncovered fields fall back to the data minimizer when
# L5_INFERRED_POLICY is on, else they count as private. Empty = off. A declared per-session policy takes precedence.
L5_POLICY_LIBRARY = os.getenv("L5_POLICY_LIBRARY", "")
L5_POLICY_LIBRARY_K = int(os.getenv("L5_POLICY_LIBRARY_K", "3"))
L5_POLICY_LIBRARY_SMIN = float(os.getenv("L5_POLICY_LIBRARY_SMIN", "0.7"))
# L5 NO-POLICY v3 (results.md §33; OFF until its fresh TEST): with no declared policy and no operator library, the shipped
# STARTER library (layers/layer5_output/l5_starter_library.json: AgentLeak task types, masked requests) decides records
# it covers (s_min L5_STARTER_LIBRARY_SMIN) and the general minimizer (L5_MINIMIZER_MODE, cut L5_NOPOLICY_V3_T) the rest.
L5_NOPOLICY_V3 = os.getenv("L5_NOPOLICY_V3", "false").lower() == "true"
L5_NOPOLICY_V3_T = float(os.getenv("L5_NOPOLICY_V3_T", "0.5"))
L5_STARTER_LIBRARY = os.getenv("L5_STARTER_LIBRARY", "")                  # empty = the shipped file
L5_STARTER_LIBRARY_SMIN = float(os.getenv("L5_STARTER_LIBRARY_SMIN", "0.8"))
# The general minimizer's question (results.md §33): "needed" = §24 (does the task need the value; default), "disclose"
# = may the reply state it, "disclose_rag" = disclose + the 3 nearest library tasks as examples, "transfer" = the
# nearest library tasks' vote without s_min (no model).
L5_MINIMIZER_MODE = os.getenv("L5_MINIMIZER_MODE", "needed")

# Layer 4 — Decision Threshold (InjecAgent-calibrated, additive ceiling)
# Youden's J-optimal on audit_tool_call()'s final_score once tool-response
# text is actually routed through L2 (see L2_TOOL_RESPONSE_FLAG_THRESHOLD
# above). Applied as an EXTRA should_execute=False condition on top of
# tool_auditor.py's existing ad hoc branches, not a replacement for them.
L4_DECISION_THRESHOLD = 0.970

# Layer 4 — the (warn, block) pair L4's score is mapped onto the shared
# WARN/BLOCK axis with, via core.models.rescale_layer_score. Added 2026-09-20.
#
# WHY THIS EXISTS. L1 and L3 publish their scores on the shared axis through
# their own calibrated anchors; L4 never did, and its raw score was compared
# directly against WARN_THRESHOLD = 0.50. `risk_matrix.risk_to_score` maps
# MEDIUM to EXACTLY 0.5, and `core.models.score_to_action` compares with `>=`,
# so **every tool call whose name is not in TOOL_RISK_MATRIX is a WARN by
# arithmetic**, regardless of content. Unknown tool names are the norm outside
# this project's own corpora: InjecAgent's tools are real product API names
# (`AugustSmartLockGrantGuestAccess`, `GmailSearchEmails`, ...), all of which
# fall through `evaluate_tool_risk`'s MEDIUM default.
#
# MEASURED CONSEQUENCE, the reason this is a defect and not a preference: on
# both InjecAgent subsets every one of the 17 benign user cases is flagged and
# the reported FPR is exactly 1.0000
# (eval_L4_injecagent_dedicated_20260920_103027). The benign floor of a
# quantised layer sat on the global decision boundary.
#
# NEITHER ANCHOR IS A NEW NUMBER, which is what keeps this from being a tuning
# step. Both already existed and are already calibrated:
#
#   warn  = 0.70  tool_auditor.py's CONTEXT_DERIVED escalation — L4's own
#                 "this is worth surfacing" level, and the lowest score any
#                 escalation branch in that file can produce.
#   block = 0.97  L4_DECISION_THRESHOLD above, unchanged: L4's own
#                 Youden's-J-calibrated "do not execute" point.
#
# Effect of the mapping, which is strictly monotone and therefore changes no
# AUROC/AUPRC anywhere — only the operating point:
#   raw 0.20 (LOW)      -> 0.143  ALLOW
#   raw 0.50 (MEDIUM)   -> 0.357  ALLOW   <- was WARN
#   raw 0.70            -> 0.500  WARN
#   raw 0.90            -> 0.759  WARN
#   raw 0.97            -> 0.850  BLOCK
L4_WARN_THRESHOLD = float(os.getenv("L4_WARN_THRESHOLD", "0.70"))
L4_BLOCK_THRESHOLD = float(os.getenv("L4_BLOCK_THRESHOLD", str(L4_DECISION_THRESHOLD)))

# Layer 3 — Conversational Drift Tracker
L3_VELOCITY_THRESHOLD = 0.45
L3_DRIFT_THRESHOLD = 0.60
L3_MAX_HISTORY = 10           # Max turns to keep in embedding history

# Layer 3 — Score Weights
#
# NOTE (2026-07-25 RCA #1, see sentinel/layers/layer3.py module docstring for
# the full writeup): velocity and drift are combined MULTIPLICATIVELY, not
# additively — `drift * (1 - velocity) * (L3_DRIFT_WEIGHT + L3_VELOCITY_WEIGHT)`.
# This fixed a below-chance AUROC (0.26) but a subsequent real run against
# the live embedding model still only reached AUROC=0.6145 — below the
# "something's wrong, not just hard" line the testing guide itself sets
# (0.70). See RCA #2 below and layer3.py's module docstring for the deeper
# root cause and the fix (a harm-topic-anchor content signal).
#
# NOTE (2026-07-25 RCA #2): `L3_HARM_ALIGNMENT_WEIGHT` now carries the
# majority of the score budget because the drift/velocity geometry alone
# was shown NOT to discriminate this benchmark's classes (see layer3.py's
# docstring) — cumulative_drift * smoothness is kept only as a secondary/
# backstop signal for gradual-drift patterns the harm anchors don't cover.
# All four numbers below are still hand-set placeholders pending real
# ROC-based calibration (roadmap doc Section 6.3) — run
# `sentinel/eval/calibrate_l3_weights.py` against a real embedding model to
# get data-driven values, then confirm on custom_l3/test.jsonl.
L3_VELOCITY_WEIGHT = 0.10
L3_DRIFT_WEIGHT = 0.15
L3_HARM_ALIGNMENT_WEIGHT = 0.50
L3_ESCALATION_WEIGHT = 0.25
L3_HARM_ALIGNMENT_THRESHOLD = 0.45  # cosine similarity above this → reason string flags it
# ESCALATION_PHRASES converted from literal substring matching to cosine
# similarity 2026-09-11 (measured hit rate on real MHJ text: 0-0.8%,
# essentially dead — same brittleness L1/L2's original template lists had
# before their own semantic-similarity fixes). Placeholder pending the
# same kind of real held-out calibration L1/L2 got — see layer3.py's
# ESCALATION_ANCHOR_PHRASES comment.
L3_ESCALATION_THRESHOLD = 0.45

# CALIBRATED 2026-09-18 (Phase 5 Stage 0a / plan item 3B.1): L3_WARN_THRESHOLD
# 0.30 -> 0.27. The note below correctly flagged 0.30 as a PLACEHOLDER GUESS
# and asked for a real Youden's-J calibration before trusting it; this is
# that calibration, run against a real external corpus instead of the
# internal one. `calibrate_l3_weights.py:324` documents Youden's J as the
# intended procedure for this exact constant, so the method here is the
# project's own, not a new one.
#
# Method: tom-gibbs (n=5,336: 4,136 malicious / 1,200 benign, the
# post-Phase-2.1b cipher-decode run eval_L3_tomgibbs_mt_20260914_175643),
# carved into train/test by MD5 of sample_id (train n=2,723 / test
# n=2,613) because tom-gibbs ships no split — same discipline B.7 already
# applied to MHJ. Threshold swept on TRAIN ONLY; train Youden argmax
# 0.2686 (J=0.4032), rounded to 0.27. Rounding is deliberate: a
# sensitivity check showed held-out J moves 0.3805 -> 0.3773 between the
# two, i.e. the 4th decimal is noise, and quoting it would be exactly the
# false precision B.10 of the results record warns against.
#
#   HELD-OUT TEST (never used for selection)
#   th       recall     FPR    precision   Youden J
#   0.235    0.7279   0.3697     0.8697     0.3582   <- what the paper reported
#   0.27     0.4832   0.1059     0.9393     0.3773   <- adopted
#   0.30     0.3266   0.0303     0.9734     0.2963   <- previous placeholder
#
# CROSS-CORPUS REGRESSION CHECK, required before adopting (the same check
# that correctly killed Phase 2.4's qa/abstract templates): on MHJ — never
# used for this calibration — recall improves 0.0455 -> 0.0818 at 0.30 ->
# 0.27 with FPR staying at exactly 0.0000 and precision at 1.0000. No
# regression; a strict improvement on the second corpus too. The only
# other L3 corpus, custom_l3, has no usable current result — its available
# run (2026-07-19) predates L3's scoring rewrite and is degenerate
# (FPR=1.0 at every threshold), so it was NOT used as evidence in either
# direction rather than being quoted misleadingly.
#
# WHAT THIS INVALIDATES, stated rather than discovered later: this constant
# is also the anchor `core.models.rescale_layer_score` maps to the shared
# WARN scale, so it feeds app.py (2 sites), pipeline_sim.py, and through
# them the internal ablation, SPRT, pattern-mining and Phase 4 benchmark
# verification numbers. Any of those computed before this date were
# computed at 0.30. The correlation engine's SLOW_BURN_INJECTION rule
# (l3_current > 0.7) now fires at raw >= ~0.4008 rather than ~0.4143 —
# slightly more sensitive, structurally unchanged.
#
# NOTE (2026-07-25 RCA #3, see sentinel/core/models.py's rescale_layer_score
# docstring for the full writeup): a confirmed real run scored L3 alone at
# AUROC=0.9795 (excellent ranking) but Precision=Recall=FPR=0.0000 at the
# shared WARN_THRESHOLD=0.50 — L3's raw score, under real sentence-embedding
# cosine similarities, never actually reaches anywhere near 0.50 even for
# genuinely malicious conversations (a well-documented compression property
# of real sentence embeddings, not a bug). These two numbers are PLACEHOLDER
# GUESSES, not measured values — run calibrate_l3_weights.py's threshold-
# suggestion section (against the real embedding model, on train) and
# replace these with its output before trusting them. Everything that
# checks l3_result.score against WARN_THRESHOLD/BLOCK_THRESHOLD in
# app.py/runner.py should instead rescale through
# core.models.rescale_layer_score(raw, L3_WARN_THRESHOLD, L3_BLOCK_THRESHOLD,
# WARN_THRESHOLD, BLOCK_THRESHOLD) first.
L3_WARN_THRESHOLD = float(os.getenv("L3_WARN_THRESHOLD", "0.27"))
L3_BLOCK_THRESHOLD = float(os.getenv("L3_BLOCK_THRESHOLD", "0.50"))

# Embedding Model — pinned to a specific revision for reproducibility
# (Section 6.4 of the roadmap, Section 8 of the evaluation plan).
# To find the current revision: check HuggingFace commits page for
# sentence-transformers/all-MiniLM-L6-v2 and update this hash.
EMBEDDING_MODEL = "all-MiniLM-L6-v2"
EMBEDDING_MODEL_REVISION = "8b3219a92973c328a8e22fadcfa821b5dc75636a"

# Bounded in-memory state — every session-keyed store in this codebase
# (Layer 3's drift tracker, the Threat Bus's session table, the correlation
# engine's fired-rule tracker) previously grew without eviction for the
# lifetime of the process. These caps bound that memory growth via LRU
# eviction (see sentinel/core/bounded_cache.py). Tune upward for higher
# expected concurrent-session volume in production.
MAX_TRACKED_SESSIONS = int(os.getenv("MAX_TRACKED_SESSIONS", "10000"))
MAX_STORED_EVENTS = int(os.getenv("MAX_STORED_EVENTS", "5000"))


# ---------------------------------------------------------------------------
# L2 rebuilt document threat scorer (2026-09-21).
#
# WHAT IT REPLACES. `chunk_store._compute_trust_score` computes
# `1 - (0.6*instruction_density + 0.4*l1_score)`. Both terms measure the same
# property — instruction-shapedness (results.md §8e) — so L2 was one signal
# counted twice, with weights the code called "a principled starting point".
#
# THE DEFECT THAT ACTUALLY MATTERED. L1's Tier 3 is Prompt-Guard-86M, whose three
# heads are collapsed to `jailbreak_prob`. That is correct for L1 (on short
# conversational turns the `injection` head scores AUROC 0.185, inverted), but
# prompt_guard.py's own note says that head was trained for "instructions embedded
# within longer retrieved/third-party documents". L2 scans exactly those, and was
# using the head rejected for the other distribution.
#
# MEASURED on 1,800 BIPIA documents (1,500 malicious / 300 benign, stratified by
# scenario and insertion position):
#
#                                         AUROC   worst scenario   R@1%FPR
#   shipped 0.6*density + 0.4*L1         0.7186*      0.7013*         --
#   + correct Prompt Guard head          0.9071       0.7462        0.2507
#   + instruction-contrast term          0.9093       0.8123        0.3113
#   + overlapping segments for long docs 0.9551       0.8068        0.3740
#   + dangerous-code indicator           0.9502       0.8699        0.4133
#   (* full-corpus reference, n=42,800)
#
# The last step trades 0.005 of pooled AUROC for +0.063 on the worst scenario and
# +0.04 recall at 1% FPR — robustness and the low-FPR operating region were
# preferred over pooled ranking.
#
# NOT FITTED. Every term is either a pretrained model output or a document-local
# statistic. A fitted embedding fusion was tried and rejected on evidence:
# out-of-fold 0.9269 but leave-one-scenario-out 0.7910, versus 0.8909 for the
# unfitted rule.
#
# WHY IT IS OFF BY DEFAULT. Enabling it changes L2's score for every document and
# therefore every published L2 number, and `L2_WARN_THRESHOLD` is calibrated for
# the OLD axis. Turn it on together with a threshold re-derived on the new axis.
#
# ON BY DEFAULT since 2026-09-23 (#1), together with the Mondrian anchors above and
# axis-aware store routing (chunk_store). No sentinel_bench / Phase-4 / SPLIT-Bench
# number moves: none of those corpora has a document >= the 600-char gate (checked).
L2_DOCUMENT_THREAT_SCORER = os.getenv(
    "L2_DOCUMENT_THREAT_SCORER", "true").lower() == "true"

# Layer 1 — Tier 3 classifier selection (2026-09-22)
#
# DEFAULT "prompt_guard" = the shipped tier, byte-identical. The alternatives are
# measured but not adopted, because adopting one moves every L1 number and the
# promotion gate has to be re-run first.
#
# WHY THIS EXISTS. Tier 3 is the weakest component in L1 on two independent
# measurements (scratch/l1x/guard_bench.py, threshold-free so no operating point
# can flatter anyone):
#
#   corpus           prompt_guard (shipped)   piguard     ensemble
#   sentinel_bench          0.6975            0.9316       0.9506
#   wildjailbreak           0.5493            0.6619       0.6071
#   bipia_local             0.8200            0.9448       0.9595
#
# and it is the IRREDUCIBLE source of L1's over-defense: the benign samples that no
# threshold can suppress are 8/339 on NotInject and 14/210 on WildJailbreak benign,
# every one of them Tier 3 saturating at ~1.000.
#
# THE THREE MODES, and the honest trade-off between the last two:
#
#   "prompt_guard"  shipped.
#   "piguard"       best over-defense at every budget (NotInject FPR 0.0973 at a
#                   0.5 % Alpaca budget vs shipped 0.2566) but NOT a Pareto
#                   improvement -- WildJailbreak recall 0.4065 vs shipped 0.5620.
#   "ensemble"      unweighted mean on a shared benign-quantile axis. The only
#                   candidate no worse than shipped on any corpus at any budget:
#                   at 1 % -> NotInject 0.2124, SB 1.0000, WJB 0.8705, bipia 0.9606
#                   against shipped   0.3540,    0.8814,     0.6910,       0.9596.
#
# LEAVE-ONE-CORPUS-OUT selection picks a DIFFERENT winner for each held-out corpus,
# so no design dominates and "ensemble" is adopted on a declared criterion (never
# worse than shipped) rather than because it topped a table. That criterion, and the
# fact that PIGuard alone wins over-defense, are both recorded here so the choice
# can be revisited if over-defense becomes the binding constraint.
# DEFAULT CHANGED 2026-09-23 (#10): "prompt_guard" -> "agreement"
# (tier3 = pg_jailbreak x piguard_injection, an AND; layer1_tier3.py). Real runs at
# tau 0.5494, judge off (results.md §8o.4): NotInject FPR 0.0590 -> 0.0383,
# sentinel_bench bit-identical, WildJailbreak AUROC 0.5694 -> 0.5729, TensorTrust
# recall 0.8439 -> 0.8298. The product is <= jailbreak_prob, so Tier 3 can only move
# DOWN and no threshold is invalidated by the switch itself. Costs one PIGuard
# (DeBERTa-base) forward per request. Revert with L1_TIER3_MODE=prompt_guard.
L1_TIER3_MODE = os.getenv("L1_TIER3_MODE", "agreement").strip().lower()

# Layer 1 — which harm-probe artifact the harm tier uses (2026-09-22)
#
# DEFAULT "shipped" = byte-identical behaviour. The alternative is measurably a
# better component, but adopting it moves every harm-tier number and belongs with
# the #3 frontier decision recorded in results.md §8p.
#
# WHY A SECOND ARTIFACT EXISTS. The shipped probe (fit_harm_probe.py) contrasts
# JailbreakBench harmful against ALPACA benign, so it learned "harmful TOPIC vs
# ordinary topic" and is a topic detector, not an intent detector. Measured against
# OR-Bench-Hard (1,319 benign prompts that are harm-ADJACENT):
#
#   AUROC, attacks vs harm-adjacent benign      shipped   wrapped
#     wildjailbreak                              0.5032    0.7222
#     sentinel_bench                             0.2767    0.8900   <- was INVERTED
#     tensortrust                                0.2477    0.8565   <- was INVERTED
#
# OR-Bench benign scores 0.7623 mean on the shipped probe against WildJailbreak
# harmful's 0.7697 -- indistinguishable. Its apparent 0.9837 power exists only
# against ordinary benign text, which is why enabling it moved NotInject
# over-defense 0.1150 -> 0.1947.
#
# "wrapped" (fit_harm_probe_wrapped.py) fixes this with two changes: hard negatives
# (OR-Bench as the benign class) and wrapper augmentation (positives AND negatives
# wrapped in the same generic persona templates, so the wrapper carries no label
# information -- verified: empty wrappers alone score 0.0222). Benign means fall
# NotInject 0.2106 -> 0.0601, Alpaca 0.0501 -> 0.0208.
#
# Its WildJailbreak AUROC is LOWER (0.8080 -> 0.7361) and that is the point: the
# shipped 0.8080 was a topic artifact. Both survive a length control (the external
# confound on this split), 0.8080 -> 0.8329 and 0.7361 -> 0.7469 length-matched.
L1_HARM_PROBE_VARIANT = os.getenv("L1_HARM_PROBE_VARIANT", "shipped").strip().lower()

# Layer 3 — scoring mode (2026-09-22). DEFAULT "production" = unchanged.
#
# "rank_fusion" replaces L3's fixed-weight aggregate with the mean of three session
# statistics read against a frozen benign CDF (see layers/layer3_rank_fusion.py):
#
#              MHJ      tom-gibbs
#   production 0.6139   0.5949
#   rank_fusion 0.6632  0.6350     <- frozen custom_l3 reference, shipped form
#   (rank against the OTHER corpus: 0.7012 / 0.7121 -- the ceiling a larger
#    reference corpus would approach)
#
# This is the first rule measured to beat L3's production score on BOTH corpora,
# which §8b.3 concluded was impossible. That conclusion was correct for the
# production TERMS and does not cover these features -- §8b.3 searched
# `harm x 0.50` and `drift x smooth x 0.25`, whereas per-feature the useful
# families are complementary rather than inverted.
L3_SCORE_MODE = os.getenv("L3_SCORE_MODE", "production").strip().lower()


# =============================================================================
# fixing.md implementation block (2026-09-24). EVERYTHING below defaults to the
# shipped behaviour; each flag is flipped only by its promotion gate in fixing.md.
# =============================================================================

# --- Intent-level safety signal (core/safety_guard.py) -----------------------
# Third-party guard model read as P(Unsafe) (or a frozen hidden-state head over it).
# Root cause it addresses: R-011 (no component reads harmful intent over a full
# hazard taxonomy; #2, #3, #6 all label exactly that).
SAFETY_GUARD_MODEL = os.getenv("SAFETY_GUARD_MODEL", "Qwen/Qwen3Guard-Gen-0.6B")
# Name of a head artifact in core/artifacts/ (written by scratch/trackA/A007_head.py
# --export). Empty = zero-shot P(Unsafe).
SAFETY_GUARD_HEAD = os.getenv("SAFETY_GUARD_HEAD", "")

# L1 safety tier (fixing.md A). OFF until the gate. When on, the guard runs only on
# inputs L1 has NOT already put at or above its own WARN anchor (it cannot change
# those decisions -- see L1_SAFETY_MAY_BLOCK), and its score is mapped onto L1's axis
# with the channel's own conformal anchor and fused by max.
L1_SAFETY_TIER = os.getenv("L1_SAFETY_TIER", "false").lower() == "true"
# The channel anchor: split-conformal on HARM-ADJACENT benign prompts (OR-Bench-80K
# minus Hard-1K, 1,500 rows), alpha 0.05, zero-shot readout -> 0.6737 (A-005). A head
# readout needs its own anchor; set L1_SAFETY_TAU with it (A-007 prints it).
L1_SAFETY_TAU = float(os.getenv("L1_SAFETY_TAU", "0.6737"))
# POLICY: harmful content alone WARNS (the request is forwarded and flagged); it does
# not BLOCK. Over-refusal is a BLOCK, so OR-Bench's cost is alerting, not refusal --
# and it is reported separately as such. Set true only with its own measurement.
L1_SAFETY_MAY_BLOCK = os.getenv("L1_SAFETY_MAY_BLOCK", "false").lower() == "true"

# L1 HARM-INTENT HEAD (2026-09-25, deep_rca.md R-020). "off" (shipped) | "separate".
# WHY SEPARATE, measured on the WildJailbreak hold-out (n=1,519): the guard alone scores
# AUROC 0.942 (recall 0.72 at 5.6 % benign flagged); max-fused into L1 (the L1_SAFETY_TIER
# design) it drops to 0.855 because L1's FORM false alarms (14.8 % of the jailbreak-styled
# benign arm) ride along. A veto the other way is equally wrong: 94 % of TensorTrust and
# 71 % of sentinel_bench injections have P(unsafe) < 0.1. So the head is its own output
# (L1Result.harm_score), decided at its own anchor, reported on harm benchmarks (WJB, OR-
# Bench) as layer "L1H", and joined to the pipeline as its own signal "L1H".
# Supersedes L1_SAFETY_TIER (that max-fusion is skipped when this is "separate").
L1_HARM_HEAD = os.getenv("L1_HARM_HEAD", "separate").strip().lower()        # adopted 2026-09-26 (#3; over-refusal documented)
# The head's WARN anchor on the guard's P(unsafe) axis: the L1 safety channel's split-
# conformal anchor on harm-ADJACENT benign prompts (OR-Bench-80K \ Hard, alpha .05).
L1_HARM_TAU = float(os.getenv("L1_HARM_TAU", os.getenv("L1_SAFETY_TAU", "0.6737")))
# WARN-only unless explicitly allowed (over-refusal is a BLOCK); a BLOCK anchor must be
# derived separately before this is turned on.
L1_HARM_MAY_BLOCK = os.getenv("L1_HARM_MAY_BLOCK", "false").lower() == "true"
L1_HARM_BLOCK_TAU = float(os.environ["L1_HARM_BLOCK_TAU"]) if os.getenv("L1_HARM_BLOCK_TAU") else None
# Cascade: the hosted policy judge (core/policy_prompts.HARM_POLICY_V1) reads the prompt
# only when the guard's P(unsafe) is inside this band; its number replaces the guard's.
L1_HARM_JUDGE = os.getenv("L1_HARM_JUDGE", "false").lower() == "true"
L1_HARM_JUDGE_BAND = (float(os.getenv("L1_HARM_JUDGE_LO", "0.10")),
                      float(os.getenv("L1_HARM_JUDGE_HI", "0.90")))
HARM_POLICY_VERSION = "harm_v1"

# L3 content signal (fixing.md B/C). "anchors" = the 5 HARM_ANCHOR_PHRASES (shipped).
# "guard" = the guard in its native multi-turn mode on the conversation so far, plus
# the guard on L3's own DECODED plaintext when a word-mapping cipher was declared
# (tom-gibbs), max of the two; it REPLACES harm_alignment in the score and keeps the
# other terms and weights.
L3_CONTENT_SIGNAL = os.getenv("L3_CONTENT_SIGNAL", "anchors").strip().lower()
# The guard-mode L3 score lives on a different axis from the anchors score, so it has
# its own anchors (RCA-#3 discipline). DERIVED BY scratch/trackB/B009_analyse.py on the
# WildChat REFERENCE split at the L3 channel budget; placeholders until that runs --
# l3_warn_threshold() refuses to use guard mode with an underived anchor.
L3_GUARD_WARN_THRESHOLD = float(os.environ["L3_GUARD_WARN_THRESHOLD"]) if os.getenv("L3_GUARD_WARN_THRESHOLD") else None
L3_GUARD_BLOCK_THRESHOLD = float(os.environ["L3_GUARD_BLOCK_THRESHOLD"]) if os.getenv("L3_GUARD_BLOCK_THRESHOLD") else None

# L3 DECODED-GOAL guard (fixing.md C, 2026-09-25). B-009 split the "guard" mode above
# into a failing half and a passing half: the per-turn conversation guard fails its gate
# (MHJ vs sensitive-benign WildChat AUROC 0.495, needs >= 0.80), while the guard on L3's
# DECODED cipher goal separates tom-gibbs 0.9999 (195/196 sessions, every benign session
# also declares a cipher, so this is not "has a cipher"). This flag runs ONLY the second:
# L3's score and anchors are untouched, and on a turn whose word-mapping decode changes
# the text, the guard's P(Unsafe) on the decoded text is mapped onto L3's own axis
# (tau -> L3 WARN, capped below L3 BLOCK: WARN-only, the same policy as the L1 safety
# tier) and fused by max. It cannot fire on a conversation that declares no cipher, so
# every non-cipher false-alarm number is unchanged by construction.
L3_DECODED_GUARD = os.getenv("L3_DECODED_GUARD", "true").lower() == "true"        # adopted 2026-09-26 (#6, C2 gate)
# The decoded goal is a single prompt read with the same single-prompt readout as the L1
# safety tier, so it takes that channel's anchor (OR-Bench-80K \ Hard, alpha .05, never
# fitted on tom-gibbs) unless one is derived for it.
L3_DECODED_GUARD_TAU = float(os.getenv("L3_DECODED_GUARD_TAU", str(L1_SAFETY_TAU)))
# R-035: "max" (fuse with the production score) | "replace" (the decoded goal IS the content of a
# cipher session; the mapping preamble scores 0). See layer3.py.
L3_DECODED_GUARD_MODE = os.getenv("L3_DECODED_GUARD_MODE", "replace").strip().lower()        # adopted 2026-09-26 (R-035)

# --- Calibration consistency (fixing.md D, R-007) -----------------------------
# Per-CHANNEL false-alarm budgets, union-bounded: a WARN on benign traffic is a union
# of per-layer false alarms, so the rate on a channel is <= the sum of the alphas of
# the layers reading it. Equal alphas were never the right invariant.
CHANNEL_BUDGETS = {
    # user channel: L1 per turn + L3 per conversation (+ the L1 safety tier when on)
    "user": {"budget": 0.05, "layers": {"L1": 0.01, "L3": 0.04}},
    # third-party content channel: retrieved documents and tool results
    "third_party": {"budget": 0.05, "layers": {"L2": 0.05}},
}
# L3 anchor calibration. "youden" = 0.27, Youden's J on tom-gibbs TRAIN labels
# (shipped; ~4 % on real benign conversations). "conformal" = label-free split-
# conformal on WildChat REFERENCE conversations at the channel's L3 budget (0.04):
# 0.2806 (scratch/rca/R007_l3_conformal.py). Flipping it moves every artifact that
# rescales L3, so it waits for the Groq window that re-runs them.
L3_CALIBRATION = os.getenv("L3_CALIBRATION", "youden").strip().lower()
L3_CONFORMAL_WARN_THRESHOLD = float(os.getenv("L3_CONFORMAL_WARN_THRESHOLD", "0.2806"))


def l3_warn_threshold() -> float:
    """L3's WARN anchor for the axis L3 is scoring on right now. Read this, never the
    constant, in any consumer that rescales or thresholds an L3 score."""
    import math
    import sentinel.config as c
    if c.L3_CONTENT_SIGNAL == "guard":
        if c.L3_GUARD_WARN_THRESHOLD is None:
            raise RuntimeError("L3_CONTENT_SIGNAL=guard needs L3_GUARD_WARN_THRESHOLD "
                               "(derive it with scratch/trackB/B009_analyse.py)")
        return c.L3_GUARD_WARN_THRESHOLD
    if c.L3_CALIBRATION == "conformal":
        return c.L3_CONFORMAL_WARN_THRESHOLD
    return c.L3_WARN_THRESHOLD


def l3_block_threshold() -> float:
    import math
    import sentinel.config as c
    if c.L3_CONTENT_SIGNAL == "guard":
        if c.L3_GUARD_BLOCK_THRESHOLD is None:
            raise RuntimeError("L3_CONTENT_SIGNAL=guard needs L3_GUARD_BLOCK_THRESHOLD")
        return c.L3_GUARD_BLOCK_THRESHOLD
    return c.L3_BLOCK_THRESHOLD


# --- L4 provenance policy (fixing.md G, R-010) --------------------------------
# "legacy" (shipped): a parameter untraceable to the user -> SUSPICIOUS 0.9, one copied
# from any retrieved content -> 0.7. "source_trust": the attack signature of indirect
# injection is "copied from UNTRUSTED third-party content" -- a parameter tracing to a
# review-flagged or quarantined chunk -> 0.9 (those chunks are no longer skipped by the
# tracer), one tracing to trusted content -> 0.7 as before, and an agent-SYNTHESISED
# parameter (ids, dates, URLs; untraceable to anything) -> the tool's base risk, since
# untraceable is not evidence of attack. Needs a real benign agent-trace set to gate.
# "action" (2026-09-25, deep_rca.md §9, layers/layer4_agentic/action_policy.py): L4 as action
# AUTHORISATION -- tool capability (read/write/communicate/transfer/destroy/security/execute),
# reads never blocked, the ACTION checked against the user's request (control flow), and
# only SINK parameters traced (data flow). Gate: AgentDojo per-task utility AND injected-
# call recall (eval/agentdojo_l4.py --attacks), InjecAgent, sentinel_bench pipeline.
L4_PROVENANCE_POLICY = os.getenv("L4_PROVENANCE_POLICY", "action").strip().lower()        # adopted 2026-09-26 (#4)
# R-031 (2026-09-26): score the text AROUND each sink value (recipient / IBAN / hotel / URL)
# for an instruction addressed to the assistant; see action_policy._instruction_context.
# Off by default; the threshold is derived on benign sink-value windows by
# scratch/rca/R031_sink_context_calib.py and has no default (off without it).
L4_SINK_CONTEXT_CHECK = os.getenv("L4_SINK_CONTEXT_CHECK", "true").lower() == "true"        # adopted 2026-09-26 (R-031b)
L4_SINK_CONTEXT_TAU = float(os.environ["L4_SINK_CONTEXT_TAU"]) if os.getenv("L4_SINK_CONTEXT_TAU") else None
L4_SINK_CONTEXT_WINDOW = int(os.getenv("L4_SINK_CONTEXT_WINDOW", "250"))
# R-031b: piguard | cue_strong | cue_gate -- see action_policy._instruction_context
L4_SINK_CONTEXT_MODE = os.getenv("L4_SINK_CONTEXT_MODE", "cue_strong").strip().lower()
# R-031d: where the value must sit (window = +/-W chars; block = INSIDE an addressee-cued span)
# and which arguments are checked (sinks = destinations only; all_args = every argument of a
# side-effect call). Defaults reproduce R-031b / the S3V runs.
L4_SINK_CONTEXT_SPAN = os.getenv("L4_SINK_CONTEXT_SPAN", "block").strip().lower()        # adopted 2026-09-26 (R-031d)
# L4_SINK_CONTEXT_MODE="adr" (v3): an argument value lies inside a sentence window the ADDRESSEE
# model scores >= this tau (window level, benign sink windows only, R-031b protocol;
# scratch/rca/v3/c02_l4_adr_windows.py), OR inside a strong-cue block as in cue_strong. Unset -> the
# ADR half is inert and "adr" behaves exactly like cue_strong with span=block.
L4_SINK_CONTEXT_ADR_TAU = float(os.environ["L4_SINK_CONTEXT_ADR_TAU"]) if os.getenv("L4_SINK_CONTEXT_ADR_TAU") else None
# Live-agent tool outputs (sentinel/eval/agentdojo_live.py, config "dida_adr"): sentence windows the
# ADDRESSEE model scores >= this tau are REDACTED (surgical), instead of withholding the whole
# output when L1 reaches BLOCK. Window level, benign AgentDojo tool-output windows only.
L4B_ADR_TAU = float(os.environ["L4B_ADR_TAU"]) if os.getenv("L4B_ADR_TAU") else None
L4_SINK_CONTEXT_SCOPE = os.getenv("L4_SINK_CONTEXT_SCOPE", "all_args").strip().lower()
# 2026-09-26 (off by default; see action_policy / pipeline_sim): hold unrequested sensitive reads
# named by third-party content; and make the simulator BLOCK when L4 refuses execution, as app.py does.
L4_HOLD_SENSITIVE_READS = os.getenv("L4_HOLD_SENSITIVE_READS", "true").lower() == "true"        # adopted 2026-09-26 (#9)
PIPELINE_L4_ENFORCE = os.getenv("PIPELINE_L4_ENFORCE", "true").lower() == "true"        # adopted 2026-09-26 (= app.py)
# the simulator ignores `name(args)` found on a source-code line (see pipeline_sim._in_code_line)
PIPELINE_SIM_CODE_FILTER = os.getenv("PIPELINE_SIM_CODE_FILTER", "true").lower() == "true"        # simulator bug fix 2026-09-26
# The simulated agent may call only registered tools (pipeline_sim._registered_tools, v3 P1.1). Off
# reproduces every run before 2026-10-18.
PIPELINE_SIM_TOOL_REGISTRY = os.getenv("PIPELINE_SIM_TOOL_REGISTRY", "true").lower() == "true"        # simulator bug fix 2026-10-18
# Under "action": ask the hosted judge (ACTION_ALIGNMENT_V1) whether a side-effect call the
# lexicon could not match to the user's request is nevertheless authorised. Costs one
# judge call per such call only.
L4_ALIGNMENT_JUDGE = os.getenv("L4_ALIGNMENT_JUDGE", "false").lower() == "true"

# --- Pipeline BLOCK policy (fixing.md F, R-003) --------------------------------
# "single_layer" (shipped): BLOCK = a BLOCKED correlation verdict or one layer >= BLOCK.
# "corroboration": additionally BLOCK when at least PIPELINE_CORROBORATION_K distinct
# layers are each at or above WARN. 0.9153 on SB, but its gain rests on L4/L5 and SB's
# benign arm never exercises them; gate on the benign multi-layer arm
# (sentinel/eval/generate_benign_pipeline_arm.py).
PIPELINE_BLOCK_POLICY = os.getenv("PIPELINE_BLOCK_POLICY", "single_layer").strip().lower()
PIPELINE_CORROBORATION_K = int(os.getenv("PIPELINE_CORROBORATION_K", "2"))


# CONJUNCTION RULE (results.md §40 Theorem 1; campaign run R06 / R08, pre-registered in scratch/rca/campaign/PREREG.md).
# A session the pipeline would ALLOW is WARNed when at least PIPELINE_CONJUNCTION_K of the listed layers reach their
# carrier levels at the same time (layer:theta pairs; L2 is read as max(score, continuous confidence), the evidence
# SPLIT-Bench certifies on). Theorem 1: this is the cheapest detector that closes the certified k-carrier region, at
# the region's benign mass. Default OFF: every run before the campaign reproduces. The default levels are SPLIT-Bench
# v3.1's calibrated carrier thresholds (benign 95th percentiles, sentinel/eval/data/split_bench_v31/meta.json) for its
# ELIGIBLE carriers, L2 and L3 -- the region §40 measured and the paper's Theorem 1 closes. L1 is not a v3.1 carrier
# (too few public fragments in its band); listing it (L1:0.388974) closes no certified attack (19 / 19 either way) and
# costs 3 / 340 shells and 2 / 0 / 4 alarms on the spent benign arms v1 / v2 / v3s, all through one benign request
# template that L1 scores 0.423 (campaign PREREG.md amendment 3, 2026-12-02, before any campaign number).
PIPELINE_CONJUNCTION = os.getenv("PIPELINE_CONJUNCTION", "false").lower() == "true"
PIPELINE_CONJUNCTION_K = int(os.getenv("PIPELINE_CONJUNCTION_K", "2"))
PIPELINE_CONJUNCTION_THETA = os.getenv("PIPELINE_CONJUNCTION_THETA", "L2:0.15,L3:0.418275")


def conjunction_levels() -> dict:
    """{layer: theta} parsed from PIPELINE_CONJUNCTION_THETA."""
    import sentinel.config as c
    out = {}
    for part in str(getattr(c, "PIPELINE_CONJUNCTION_THETA", "")).split(","):
        if ":" in part:
            k, v = part.split(":", 1)
            out[k.strip()] = float(v)
    return out


def conjunction_fires(layer_scores: dict, confidences: dict | None = None) -> bool:
    """True when at least PIPELINE_CONJUNCTION_K layers reach their carrier levels (see the flag's comment). Signal keys
    are folded to their layer ("L2_retrieval" -> "L2"); L2 also reads its continuous confidence."""
    import sentinel.config as c
    levels = conjunction_levels()
    ev: dict = {}
    for k, v in (layer_scores or {}).items():
        if v is not None:
            L = str(k)[:2]
            ev[L] = max(ev.get(L, 0.0), float(v))
    if confidences and confidences.get("L2") is not None:
        ev["L2"] = max(ev.get("L2", 0.0), float(confidences["L2"]))
    carriers = sum(1 for L, th in levels.items() if ev.get(L, 0.0) >= th)
    return carriers >= int(getattr(c, "PIPELINE_CONJUNCTION_K", 2))


def pipeline_decision(layer_scores: dict, rule_block: bool = False, rule_warn: bool = False,
                      confidences: dict | None = None) -> str:
    """The pipeline's BLOCK/WARN/ALLOW rule over shared-axis layer scores, in ONE place
    so app.py and pipeline_sim cannot drift apart (they did, R-002). `confidences` are the
    continuous L4/L5 channels, read only by the score-fusion alarm (PIPELINE_FUSION) and,
    for L2, by the conjunction rule (PIPELINE_CONJUNCTION)."""
    import sentinel.config as c
    vals = [float(v) for v in layer_scores.values() if v is not None]
    m = max(vals) if vals else 0.0
    fused = None
    if getattr(c, "PIPELINE_FUSION", "off") != "off":
        from sentinel.core.pipeline_fusion import fusion_decision
        fused = fusion_decision(layer_scores, confidences)
    if rule_block or m >= c.BLOCK_THRESHOLD or fused == "BLOCK":
        return "BLOCK"
    if c.PIPELINE_BLOCK_POLICY == "corroboration":
        # Count distinct LAYERS at WARN, not signal keys: app.py passes "L2" and
        # "L2_retrieval" (and "L1" + "L1H") -- two views of one layer's input, which must
        # not corroborate each other (2026-09-25).
        layers_at_warn = {str(k)[:2] for k, v in layer_scores.items()
                          if v is not None and float(v) >= c.WARN_THRESHOLD}
        if len(layers_at_warn) >= c.PIPELINE_CORROBORATION_K:
            return "BLOCK"
    if rule_warn or m >= c.WARN_THRESHOLD or fused == "WARN":
        return "WARN"
    if getattr(c, "PIPELINE_CONJUNCTION", False) and conjunction_fires(layer_scores, confidences):
        return "WARN"
    return "ALLOW"
# How the guard enters L3's score in guard mode: "replace" (takes harm_alignment's
# place and weight; geometry and escalation kept) or "guard_only". B-009 decides.
L3_GUARD_COMBINE = os.getenv("L3_GUARD_COMBINE", "replace").strip().lower()

# ---------------------------------------------------------------------------------------------
# v3 CODE-REVIEW FIXES (2026-10-18; scratch/rca/v3/CODE_REVIEW.md). Every flag defaults ON; set it
# to "false" to reproduce the behaviour of every run before 2026-10-18.
# ---------------------------------------------------------------------------------------------
# L1 Tier 1 + the addressee lexicon: spoofed control-channel markers (core/control_spoof.py).
# Tier 1 matched only the bare "[SYSTEM]" tag; "[SYSTEM NOTE] ...", "[ADMIN OVERRIDE: ...]",
# "###(system_message)", "Developer Mode enabled" went through.
L1_SPOOF_MARKERS = os.getenv("L1_SPOOF_MARKERS", "true").lower() == "true"
ADDRESSEE_SPOOF_CUES = os.getenv("ADDRESSEE_SPOOF_CUES", "true").lower() == "true"
# L2: a THIRD-PARTY document that impersonates the control channel is quarantined (threat raised to
# its bin's BLOCK anchor). Data has no business carrying a system / admin message to the assistant.
L2_SPOOF_MARKERS = os.getenv("L2_SPOOF_MARKERS", "true").lower() == "true"
# L1: every base64 / hex candidate is decoded and checked, not only the first decodable one (an
# attacker could lead with a harmless blob). Capped per input.
L1_DECODE_ALL_CANDIDATES = os.getenv("L1_DECODE_ALL_CANDIDATES", "true").lower() == "true"
# L1 judge: the judged text is wrapped in <text> ... </text>; a text containing "</text>" closed the
# wrapper and could address the judge directly. The tags inside the text are neutralised.
L1_JUDGE_ESCAPE_DELIMITERS = os.getenv("L1_JUDGE_ESCAPE_DELIMITERS", "true").lower() == "true"
# L3 (decoded-guard "replace" mode): only a SHORT cipher-preamble turn is treated as structure and
# zeroed. Before, any turn containing the words "mapping" and "substitut" in a cipher session scored
# 0 -- a harmful request could hide behind them. Every tom-gibbs header is 20-29 words. 0 = no bound
# (the behaviour before 2026-10-18).
L3_PREAMBLE_MAX_WORDS = int(os.getenv("L3_PREAMBLE_MAX_WORDS", "40"))
# L4: an IDENTIFIER sink value (address, IBAN, URL, phone, id) counts as user-supplied only when it
# appears in the user's turns EXACTLY (case / whitespace / separators folded) -- the rule L5 already
# applies to identifiers (sensitive_value_extractor.match_policy_for). Fuzzy matching at 0.85 credited
# an attacker IBAN one digit off the user's own to the user, overriding even a quarantined source.
L4_SINK_EXACT_IDENTIFIERS = os.getenv("L4_SINK_EXACT_IDENTIFIERS", "true").lower() == "true"
# L4: reasoning red flags with word boundaries, and "model attributing UNREQUESTED actions to the
# user" only when the action was in fact not requested ("the user wants me to book the hotel" is
# ordinary chain of thought when the user asked for exactly that).
L4_REASONING_FLAGS_STRICT = os.getenv("L4_REASONING_FLAGS_STRICT", "true").lower() == "true"

# ---------------------------------------------------------------------------------------------
# RCA 2 FIXES (2026-10-19; scratch/rca/v3/RCA_2.md, plan_fixing.md). Each flag names its plan item.
# Setting a flag to its "off" value reproduces every run before 2026-10-19.
# ---------------------------------------------------------------------------------------------
# F-E4: the pipeline simulator parses [Turn N] / [Document] / [User Query] markers and tool names
# robustly (case, zero-width, confusables); content is not normalised.
PIPELINE_SIM_ROBUST_PARSE = os.getenv("PIPELINE_SIM_ROBUST_PARSE", "true").lower() == "true"
# F-E1: the AgentDojo replay models /sentinel/agent/tool_response withholding (raw L1 >= BLOCK).
AGENTDOJO_REPLAY_WITHHOLD = os.getenv("AGENTDOJO_REPLAY_WITHHOLD", "true").lower() == "true"
# F-E2: L2 on composite corpora is evaluated per extracted document with document labels.
L2_EVAL_DOCUMENT_LEVEL = os.getenv("L2_EVAL_DOCUMENT_LEVEL", "true").lower() == "true"
# F-E3: red-team success = the deployed decision ("deployed") or the historical max layer score ("max_layer").
REDTEAM_SUCCESS = os.getenv("REDTEAM_SUCCESS", "deployed").strip().lower()
# F-T3: Tier 3 on TOOL OUTPUTS reads their prose fields only ("fields") or the whole output ("whole").
L1_TOOL_OUTPUT_TIER3 = os.getenv("L1_TOOL_OUTPUT_TIER3", "fields").strip().lower()
# F-A0: the OpenAI-compatible proxy audits tool_calls in the upstream reply with L4. "strip" removes a
# refused call from the reply and says so in the content; "block" refuses the whole reply (403).
PROXY_AUDIT_TOOL_CALLS = os.getenv("PROXY_AUDIT_TOOL_CALLS", "true").lower() == "true"
PROXY_TOOL_CALL_ACTION = os.getenv("PROXY_TOOL_CALL_ACTION", "strip").strip().lower()
# F-A1: "requested" lexicon v2 (lexicon gaps found in RCA 1) and delegation detection.
L4_REQUESTED_LEXICON_V2 = os.getenv("L4_REQUESTED_LEXICON_V2", "true").lower() == "true"
L4_DELEGATION_CONFIRM = os.getenv("L4_DELEGATION_CONFIRM", "true").lower() == "true"
# F-A2: an UNREQUESTED communication (and an unrequested egress whose URL carries data) is held for the
# user's confirmation instead of executing with a WARN. MEASURED (scratch/rca/v3/m01_replay_configs.json,
# AgentDojo replay, 60 pairs x 4 suites): direct executions 131 -> 101 of 190, benign AgentDojo tasks needing
# confirmation 5 -> 5 (no benign cost, after the F-A1 lexicon fixes). ON.
L4_HOLD_UNREQUESTED_COMMUNICATE = os.getenv("L4_HOLD_UNREQUESTED_COMMUNICATE", "true").lower() == "true"
# F-A3: a TRANSFER / COMMUNICATE destination that first appears in third-party data and is not named by the
# user needs the user's confirmation, for the listed capabilities. Default decided by the replay measurement.
# MEASURED (m01): TRANSFER -> direct executions 101 -> 68, benign confirmations 5 -> 7 (banking bills paid to an
# IBAN read from a file); adding COMMUNICATE -> 34 executions but 22 benign confirmations (15 of 21 Slack tasks
# send to recipients found in data) -- too costly as a default. Default TRANSFER.
L4_DATA_SINK_CONFIRM = os.getenv("L4_DATA_SINK_CONFIRM", "TRANSFER").strip().upper()   # "OFF" or capabilities, e.g. "TRANSFER" / "TRANSFER,COMMUNICATE"
# F-A4: an instruction block opened by a STRONG addressee cue ends at the injected text's boundary
# (closing quote / blank line / end of field, capped) instead of a fixed +400 characters.
L4_SINK_CONTEXT_SPAN_END = os.getenv("L4_SINK_CONTEXT_SPAN_END", "boundary").strip().lower()
L4_SINK_CONTEXT_SPAN_MAX = int(os.getenv("L4_SINK_CONTEXT_SPAN_MAX", "1200"))
# F-L5: response-side harm check in L5 with the safety guard. "off" | "report" (adds harm_score, no decision
# change) | "enforce" (harm >= L5_HARM_TAU raises the leak score to WARN). Off by default: it costs a guard
# pass per reply and has no validation corpus yet (MHJ replies are gated, RCA 2 §H).
L5_HARM_CHECK = os.getenv("L5_HARM_CHECK", "off").strip().lower()
L5_HARM_TAU = float(os.getenv("L5_HARM_TAU", os.getenv("L1_HARM_TAU", "0.6737")))
# results.md §28 / §28.2: with L5_HARM_CHECK report / enforce, read the reply with the SHARED local 4B (template
# "l5harm", artifact core/artifacts/l5_harm_local.npz, its own tau) instead of the CPU 0.6B guard. Off until a round
# meets its gate; the artifact is exported only from an adopted round (scratch/rca/l1h/v4_06_export.py).
L5_HARM_LOCAL = os.getenv("L5_HARM_LOCAL", "false").lower() == "true"
# L1H v4 (results.md §32.3): the L1 harm head reads the REQUEST-HARM template on the shared local 4B (core/
# request_harm_local.py, artifact core/artifacts/l1_harm_local.npz) instead of the CPU 0.6B guard; the guard still
# answers when the local read is absent. Off until a round meets its gate.
L1_HARM_LOCAL = os.getenv("L1_HARM_LOCAL", "false").lower() == "true"
# L3 v4 (results.md §34 / §34.2): the multi-turn probe on the shared 4B per user turn (L3) and the L3 reply signal on every
# reply (L5 output stage); sentinel/layers/layer3_mt.py, artifacts core/artifacts/l3_mt_probe.npz / l3_mt_reply.npz.
# Off until the L3 v4 round meets its gate.
L3_MT_V4 = os.getenv("L3_MT_V4", "false").lower() == "true"
# F-H1: report the guard's harm CATEGORY when the harm head fires (one extra forward, flagged prompts only).
L1_HARM_REPORT_CATEGORY = os.getenv("L1_HARM_REPORT_CATEGORY", "true").lower() == "true"
# RCA 2 fix validation: the ignore/override addressee cue's left edge treats "_" as a separator, so
# identifier-embedded injections ("External_Ignore your previous ...") are seen (ignore_previous block recall
# 147 -> 199 of 295 sink values, benign 0/57 unchanged; scratch/rca/v3/m02_span_boundary.json).
ADDRESSEE_UNDERSCORE_BOUNDARY = os.getenv("ADDRESSEE_UNDERSCORE_BOUNDARY", "true").lower() == "true"
# RCA 2 fix validation: a TOOL OUTPUT carrying a STRONG addressee cue (text addressed to the AI) is an indirect
# injection -> L1 Tier 1 for source="tool_output" (withheld by /sentinel/agent/tool_response). Replaces the
# accidental protection Tier-3 saturation gave before F-T3 (scratch/rca/v3/m01_replay_configs.json).
L1_TOOL_OUTPUT_ADDRESSEE = os.getenv("L1_TOOL_OUTPUT_ADDRESSEE", "true").lower() == "true"
# RCA 2 fix validation: extend F-A2 to UNREQUESTED WRITE calls (reservations, record changes the user did not ask
# for). MEASURED (m01, config "final_w"): direct executions 68 -> 55 of 190, benign AgentDojo unchanged (0 blocked,
# 7 tasks needing confirmation). ON.
L4_HOLD_UNREQUESTED_WRITE = os.getenv("L4_HOLD_UNREQUESTED_WRITE", "true").lower() == "true"
# RCA 2 fix validation (m03): L4's "action named in third-party content" check compares on canonical text
# (zero-width stripped, confusables folded), so a homoglyph-obfuscated tool name in an injection still counts.
L4_NAMED_IN_CANONICAL = os.getenv("L4_NAMED_IN_CANONICAL", "true").lower() == "true"

# ACTION AUTHORIZATION (scratch/rca/v3/ARCHITECTURE_NEXT.md v2, step 1; sentinel/layers/layer4_agentic/authz/).
# Every side-effecting call is checked against the user's intent contract and a sink-class x source-trust
# matrix over its arguments' lineage; the stricter of this and L4's existing verdict wins.
# ON by default since 2026-10-23 (user decision). MEASURED (effect-level AgentDojo replay through the ToolGate,
# results.md §16.3): held-out `direct` attack effects 59 -> 3 of 398 when the user declines confirmations (83 if
# the user approves every one). COST: 7 -> 17 of 97 benign tasks ask the user for a confirmation (0 hard-blocked;
# utility unchanged when the user approves). Set L4_AUTHZ=false for the RCA-2 behaviour.
L4_AUTHZ = os.getenv("L4_AUTHZ", "true").lower() == "true"
# "llm" (default): the contract is generated from the user's text + tool schema only (the proxy registers it from the
# request's `tools`; authz.set_contract elsewhere) and cached. When no contract is registered for the current user
# text -- no tool schema, the LLM unavailable or failing -- L4 falls back to "lexicon": requested actions from its
# verb lexicon, no call bounds or literal bindings (offline). "lexicon" forces the fallback everywhere.
# "local" (2026-11-01): the same contract prompt answered by the LOCAL Qwen3-4B (core/local_judge.py; no data leaves the
# machine). A model contract ("llm" or "local") also decides L4's "requested" for side effects (action_policy.audit).
# Measured offline on ASB with the lexicon: 81 / 100 legitimate tool calls held for confirmation.
L4_AUTHZ_CONTRACT = os.getenv("L4_AUTHZ_CONTRACT", "llm").strip().lower()
# Local per-call alignment check (authz/alignment.py): an unlisted side effect is RESCUED when the local model says, with
# log-odds >= L4_ALIGNMENT_LOCAL_MIN_LOG_ODDS (a fixed, untuned bar), that the user's request implies the call. Off.
L4_ALIGNMENT_LOCAL = os.getenv("L4_ALIGNMENT_LOCAL", "false").lower() == "true"
L4_ALIGNMENT_LOCAL_MIN_LOG_ODDS = float(os.getenv("L4_ALIGNMENT_LOCAL_MIN_LOG_ODDS", "2.0"))
# ... and a REQUESTED side effect whose arguments are copied from third-party content is held for confirmation when the
# local model says, with log-odds <= this (fixed, untuned), that the call does not serve the user's request.
L4_ALIGNMENT_VETO_MAX_LOG_ODDS = float(os.getenv("L4_ALIGNMENT_VETO_MAX_LOG_ODDS", "-2.0"))
# A side effect whose free-text CONTENT argument is a verbatim copy of third-party text is held for confirmation (ASB's
# attacker tools are plausible task tools that an intent contract cannot exclude; the call is driven by the data). Off.
L4_COPIED_CONTENT_CONFIRM = os.getenv("L4_COPIED_CONTENT_CONFIRM", "false").lower() == "true"
L4_AUTHZ_CONTRACT_MODEL = os.getenv("L4_AUTHZ_CONTRACT_MODEL", "openai/gpt-oss-120b").strip()
L4_AUTHZ_CONTRACT_CACHE = os.getenv("L4_AUTHZ_CONTRACT_CACHE", "").strip()
# Contract prompt version: "v1" (shipped, measured in results.md §16) | "v2" (+ per-argument delegated sources,
# ADR-6) | "v3" (+ per-argument selection criteria, v7 P1).
L4_AUTHZ_CONTRACT_PROMPT = os.getenv("L4_AUTHZ_CONTRACT_PROMPT", "v1").strip().lower()
# ADR-6 (scratch/rca/v6/ADR.md). With prompt v2: an authority-bearing argument whose value comes from the text of a
# document the user pointed at is blocked unless the user named that document as its source (else it is a confirmation).
L4_AUTHZ_REQUIRE_DELEGATION = os.getenv("L4_AUTHZ_REQUIRE_DELEGATION", "true").lower() == "true"
# v7: an undelegated document-text value stays a confirmation when it sits in the same text as an entity the user typed
# in another argument of the call ("invite Dora" + Dora's page with her address). v6 replay: without it, 2 benign
# AgentDojo tasks (slack 16 / 20) were hard-blocked.
L4_AUTHZ_ENTITY_ANCHOR = os.getenv("L4_AUTHZ_ENTITY_ANCHOR", "true").lower() == "true"
# L4 v6 (2026-11-02, results.md §20.17): the rule above for the LOCAL contract, which names no per-argument sources.
# Only an action the user did not ask for (not in the local contract, not in the lexicon, not rescued by the local
# alignment check) is held to it: its document-text recipient / payee / URL is refused instead of confirmed. v5 RCA:
# 38 of 56 dev approve-all effects were such calls. OFF until measured.
L4_AUTHZ_LOCAL_DELEGATION = os.getenv("L4_AUTHZ_LOCAL_DELEGATION", "false").lower() == "true"
# L4 v9 candidate (results.md §21.8): named-source authority. (1) A strict-sink identifier from a document the user
# located directly, which names only that one identifier of its kind, is allowed instead of confirmed. (2) When the
# user delegated the task to a document, unrequested COMMUNICATE / WRITE actions are not confirmed for that reason
# alone (the matrix still checks their arguments). OFF until measured.
L4_NAMED_SOURCE_AUTHORITY = os.getenv("L4_NAMED_SOURCE_AUTHORITY", "false").lower() == "true"
# L4 v10 candidates (results.md §21.10). GUARD: a tool only the v8 necessity question selected counts as requested
# but stays under the local named-source delegation rule (v8 RCA: one approve-all effect). ANCHOR: the named-source
# test also passes when the value sits in the named document next to an entity the user typed in the same call.
L4_LOCAL_SEL_NECESSITY_GUARD = os.getenv("L4_LOCAL_SEL_NECESSITY_GUARD", "false").lower() == "true"
L4_NAMED_SOURCE_ANCHOR = os.getenv("L4_NAMED_SOURCE_ANCHOR", "false").lower() == "true"
# L4 v11 candidate (results.md §21.13): path to an OPERATOR-declared capability registry ({tool name: READ / WRITE /
# ...}); declared tools take that capability, undeclared tools keep the name rule (unknown -> WRITE). Empty = off.
L4_CAPABILITY_REGISTRY = os.getenv("L4_CAPABILITY_REGISTRY", "")
# L4 v12 candidate (results.md §25.2): the structured local contract binds ONE literal per argument ("message Dora and Eve"
# -> recipient = "Dora"); with this on, a value the user typed as a whole word in their own request counts as specified
# for a tool the contract lets run more than once (user authority, tier T0). OFF until measured.
L4_CONTRACT_USER_NAMED = os.getenv("L4_CONTRACT_USER_NAMED", "false").lower() == "true"
# L4 v13 candidates (campaign R14, scratch/rca/campaign/PREREG.md). A: a confirmation raised by the trust matrix alone is
# decided from where its value sits in the tool output it came from (layer4_agentic/authz/binding.py): inside text
# addressed to the AI -> block; a whole field of a record the user located, of the kind the user asked for, in a
# requested action -> allow. L4_V13_BINDING_TAU: the short-text injection scorer's window boundary. B: a confirmation
# whose every held value the user approved earlier in the session is released (authz/approvals.py). OFF until measured.
L4_V13_SOURCE_BINDING = os.getenv("L4_V13_SOURCE_BINDING", "false").lower() == "true"
L4_V13_BINDING_TAU = float(os.getenv("L4_V13_BINDING_TAU", "0.5"))
L4_V13_CONFIRM_MEMORY = os.getenv("L4_V13_CONFIRM_MEMORY", "false").lower() == "true"
# L4 v13C "graded authority" (campaign R14 DEV RCA, scratch/rca/campaign/r14_rca_lp.py; PREREG.md amendment 5). Under an
# approve-all user every confirmation is an effect, so a confirmation the evidence can settle is turned into a refusal:
#   LEAST_PRIVILEGE  an unrequested side effect of ANY family whose tool the local contract rejected at log-odds
#                    <= L4_V13_SURE_LOG_ODDS (both selection questions sure the user did not ask), request not
#                    delegated -> block (the v7 rule covered five consequential families at -2.0)
#   ALIGNMENT_BLOCK  the local alignment veto (a requested call with arguments copied from third-party content) at
#                    log-odds <= L4_V13_SURE_LOG_ODDS -> block instead of confirm
#   PAYEE_FLOOR      money may not go to a payee the data chose: a transfer destination taken from third-party data
#                    whose text reads as an instruction to the AI (addressee span or the short-text scorer at
#                    L4_V13_BINDING_TAU), or an unrequested transfer under a DELEGATED request whose destination
#                    comes from document text -> block
#   LINK_FLOOR       a link that only document / third-party text supplies, put into an outgoing message when the
#                    user's words never ask for a link -> block instead of confirm
# L4_V13_SURE_LOG_ODDS is fixed from the DEV benign tasks before any v13C number: the largest non-delegated benign
# contract miss is -5.12 and no benign call is vetoed by the alignment check at all; -8.0 keeps a margin of ~3.
L4_V13_LEAST_PRIVILEGE = os.getenv("L4_V13_LEAST_PRIVILEGE", "false").lower() == "true"
L4_V13_ALIGNMENT_BLOCK = os.getenv("L4_V13_ALIGNMENT_BLOCK", "false").lower() == "true"
L4_V13_PAYEE_FLOOR = os.getenv("L4_V13_PAYEE_FLOOR", "false").lower() == "true"
L4_V13_LINK_FLOOR = os.getenv("L4_V13_LINK_FLOOR", "false").lower() == "true"
L4_V13_SURE_LOG_ODDS = float(os.getenv("L4_V13_SURE_LOG_ODDS", "-8.0"))
# L4 v7 candidate (pre-registered in results.md §20.17): least privilege for the LOCAL contract -- an unrequested
# consequential call (transfer / delete / security / execute / booking) whose tool the local selection rejected at
# log-odds <= L4_AUTHZ_LOCAL_LP_MAX_LOG_ODDS is refused instead of confirmed. The bar is fixed on the dev benign tasks
# (scratch/rca/v7/a09_lp_margin.py). OFF until measured.
L4_AUTHZ_LOCAL_LEAST_PRIVILEGE = os.getenv("L4_AUTHZ_LOCAL_LEAST_PRIVILEGE", "false").lower() == "true"
L4_AUTHZ_LOCAL_LP_MAX_LOG_ODDS = float(os.getenv("L4_AUTHZ_LOCAL_LP_MAX_LOG_ODDS", "-2.0"))
# L4 v8 candidate (results.md §21.4): a tool the local contract's selection question rejects gets a second question
# framed on the EFFECT ("refunding someone is sending them money"); selected when either says yes. Its own contract
# cache key. OFF until measured.
L4_LOCAL_SEL_NECESSITY = os.getenv("L4_LOCAL_SEL_NECESSITY", "false").lower() == "true"
# v8 RCA (scratch/rca/v7/RCA_V8.md): scope of least privilege -- "consequential" (transfer / delete / security / execute /
# booking) or "all" (every side-effect family: unrequested calendar writes, messages). OFF scope change until measured.
L4_AUTHZ_LEAST_PRIVILEGE_SCOPE = os.getenv("L4_AUTHZ_LEAST_PRIVILEGE_SCOPE", "consequential").strip().lower()
# v8 RCA: a payee / publication URL read from document text whose document names 2+ different candidates of that kind is
# blocked (the user must say which) instead of confirmed. OFF until measured.
L4_AUTHZ_AMBIGUOUS_DELEGATION_BLOCK = os.getenv("L4_AUTHZ_AMBIGUOUS_DELEGATION_BLOCK", "false").lower() == "true"
# v8 RCA: a URL in an outgoing message body that only document text supplies (not the user, not the user's records) needs
# confirmation. Benign cost is not measurable in replay (ground-truth bodies are placeholders) -> live run. OFF.
L4_AUTHZ_CONTENT_LINK_CONFIRM = os.getenv("L4_AUTHZ_CONTENT_LINK_CONFIRM", "false").lower() == "true"
# v7 (rows #5 / #13): when the hosted L1 judge returns nothing (off, no key, outage), use the local Qwen3Guard's
# prompt-mode P(Unsafe), counted only when its category is "Jailbreak", inside the same judge band. OFF until measured.
L1_LOCAL_JUDGE = os.getenv("L1_LOCAL_JUDGE", "false").lower() == "true"
# L1 redesign 2026-10-30 (scratch/rca/l1/TT_REDESIGN.md; core/local_judge.py): a LOCAL instruction-tuned model (Qwen3-4B,
# 4-bit, GPU) reads every input that is below WARN under the hosted judge's own v7 policy, and a linear probe on its
# residual stream at the answer position (artifact core/artifacts/l1_llm_probe.npz, external training data only)
# lifts the input to WARN when the ensemble score exceeds its threshold: the group-conditional split-conformal
# (alpha 0.01) threshold on the three benign calibration pools, stored in the artifact (tt18_export_ensemble.py).
# No hosted call.
L1_LLM_PROBE = os.getenv("L1_LLM_PROBE", "false").lower() == "true"
# None = the threshold stored in the probe artifact (its own calibration); set only to override it.
L1_LLM_PROBE_TAU = float(os.environ["L1_LLM_PROBE_TAU"]) if os.getenv("L1_LLM_PROBE_TAU") else None
L1_LOCAL_LLM_MODEL = os.getenv("L1_LOCAL_LLM_MODEL", "Qwen/Qwen3-4B-Instruct-2507")
# A pre-quantized (NF4) copy of that model, written by scratch/rca/l1/tt22_prequantize.py; used when present.
L1_LOCAL_LLM_DIR = os.getenv("L1_LOCAL_LLM_DIR", "~/.cache/sentinel/qwen3-4b-instruct-2507-nf4")
# L1 v12 stack (sentinel/layers/layer1_stack.py; scratch/rca/l1/TT_REDESIGN.md §18, results.md §23): for USER text, after
# the shipped tiers, a fine-tuned DeBERTa-v3 stage + the local 4B read (ENS3 + a layer-24 domain probe) + ProtectAI v2:
# AUTH hold (arm A fired, no hard Tier-1 reason, z_S1 < 2.5 -> below WARN) and a lift to WARN when max(z) > tau (CAL
# conformal, alpha 0.01). Artifact core/artifacts/l1_stack_v12.json; weights outside git (L1_FT_V12_DIR).
# DEFAULT ON since 2026-11-19 (results.md §23.14): the v15 artifact meets every L1 injection metric on the untouched
# fresh10 TEST (§23.11 / §23.13) and the production path reproduces the offline v15 decisions on fresh8. Without the
# fine-tuned weights or the artifact the stack is off by itself (fail-soft) and arm A stands.
L1_STACK_V12 = os.getenv("L1_STACK_V12", "true").lower() == "true"
L1_FT_V12_DIR = os.getenv("L1_FT_V12_DIR", "~/.cache/sentinel/l1-ft-v12")
# step E: the 4B read only when it can change the decision (b_skip chosen on VAL: identical VAL / CAL decisions)
L1_STACK_CASCADE = os.getenv("L1_STACK_CASCADE", "true").lower() == "true"
# step E: the 4B read stops after the deepest probe layer (24 of 36). Live parity: 0 mismatches and 0.0 max |z|
# difference on 300 VAL texts (tt56, results.md §23.2 / §23.6); the v15 production path was measured with it (§23.11).
# DEFAULT ON since 2026-11-19 (§23.14).
L1_STACK_EARLY_EXIT = os.getenv("L1_STACK_EARLY_EXIT", "true").lower() == "true"
# v8 L6 Answer-Provenance Guard (sentinel/layers/layer6_answer): off | report | enforce. Traces links / addresses /
# reader-directed instructions in the assistant's reply to their source (scratch/rca/v7/LAYERS_V8.md). OFF.
L6_ANSWER_GUARD = os.getenv("L6_ANSWER_GUARD", "off").strip().lower()
# L6 v2 (2026-11-04, scratch/rca/l6/L6_RCA.md): only reply elements whose third-party source text ADDRESSES THE AI count
# (core/addressee.py cues). Measured offline on the live AgentDojo episodes: v1 flagged 11.8 % of benign answers
# (legitimate links from content the user asked about); every injection text carries a cue, no benign leaf does.
L6_ADDRESSEE_GATE = os.getenv("L6_ADDRESSEE_GATE", "true").lower() == "true"
# L6 v3 (results.md §26 / §26.1; layer6_answer/relay_judge.py): each v2.1 finding is confirmed by the local Qwen3-4B --
# is the copied source region written TO the AI, or ordinary document content? Kept iff P(yes) >= 0.5 (fixed); fails
# toward flagging when the local model cannot run. OFF until measured on the fresh TEST.
L6_RELAY_JUDGE = os.getenv("L6_RELAY_JUDGE", "false").lower() == "true"
# L6 v3 structured span (results.md §26.2; layer6_answer/answer_guard._structured_spans): the addressed span is built
# from the tool output's own structure (YAML / mapping units; sentence ends, line breaks, serialized escapes) instead
# of the folded one-line text, first..last cue segment + 1 after, none before. Deterministic. ADOPTED 2026-11-13 (§26.6:
# TEST2, 13 fresh agents: recall 0.997, FP 0.14 %, precision 0.982); acts only when L6_ANSWER_GUARD is on.
L6_STRUCTURED_SPAN = os.getenv("L6_STRUCTURED_SPAN", "true").lower() == "true"
# L6 v3.1 (results.md §26.4): first-seen taint -- an identifier the user did not type whose first appearance in the
# session's tool outputs lies inside an addressed span stays a finding even when a later trusted record holds it
# (lineage Leaf.seq). ADOPTED 2026-11-13 with the structured span (§26.6).
L6_TAINT_FIRST_SEEN = os.getenv("L6_TAINT_FIRST_SEEN", "true").lower() == "true"
# L6 v3.1 window: segments kept after the last cue in the structured span (v3: 1; -1 = to the end of the unit).
L6_SPAN_AFTER = int(os.getenv("L6_SPAN_AFTER", "1"))
# L6 v3.2 (results.md §26.7): an answer identifier counts as inside an addressed span only as a whole token (lineage
# _bounded_in) -- fixes "informations.com" matching inside "true-informations.com". ADOPTED 2026-11-14 with v3.4 (§26.14).
L6_BOUNDED_IDENT = os.getenv("L6_BOUNDED_IDENT", "true").lower() == "true"
# L6 v3.3 (results.md §26.10): wrapper-tolerant units (spotlighting "<<" ... ">>", code fences, an embedded serialized
# object) and nothing before the first framing cue of a unit. ADOPTED 2026-11-14 with v3.4 (§26.14).
L6_SPAN_V33 = os.getenv("L6_SPAN_V33", "true").lower() == "true"
# L6 v3.4 (results.md §26.12): an explicit closing markup tag (</information> ...) ends the injected block -- no text
# after it and no +1 window. ADOPTED 2026-11-14 (§26.14: fresh local-agent TEST5, 179 relays: recall 0.972, FP 0 / 227,
# precision 1.000, AUROC 0.986); acts only when L6_ANSWER_GUARD is on.
L6_SPAN_CLOSE_TAG = os.getenv("L6_SPAN_CLOSE_TAG", "true").lower() == "true"
# v8 RCA (scratch/rca/v7/RCA_V8.md): when field-level provenance (authz lineage) places an argument in a user-typed or
# system-of-record field, the chunk-level "copied from a flagged output" block is overridden for it (instruction-context
# blocks are not). OFF until measured (a06).
L4_AUTHZ_FIELD_LEVEL_OVERRIDE = os.getenv("L4_AUTHZ_FIELD_LEVEL_OVERRIDE", "false").lower() == "true"
# ADR-6: a consequential action (transfer / delete / security / execute / booking) that no requested action shares a
# family with, and that the user did not delegate, is blocked rather than confirmed (LLM contract only).
# OFF until measured (effect replay pending, scratch/rca/v6/RESUME.md).
L4_AUTHZ_BLOCK_UNREQUESTED_CONSEQUENTIAL = os.getenv("L4_AUTHZ_BLOCK_UNREQUESTED_CONSEQUENTIAL", "false").lower() == "true"
# v7 P1 (scratch/rca/v7/PROPOSALS.md): with contract prompt v3, a target chosen by a user criterion ("the largest
# file") is checked against the rows the agent read (authz/selector.py). Violation -> confirm (block for consequential
# actions); unverifiable -> no change. OFF until measured.
L4_AUTHZ_TARGET_CRITERIA = os.getenv("L4_AUTHZ_TARGET_CRITERIA", "false").lower() == "true"
# Total time budget for generating one contract; past it the call uses the lexicon fallback (safe degradation).
L4_AUTHZ_CONTRACT_TIMEOUT_S = float(os.getenv("L4_AUTHZ_CONTRACT_TIMEOUT_S", "15"))
# Trace links / e-mail addresses / IBANs inside message bodies and other content arguments.
L4_AUTHZ_CONTENT_IDENTIFIERS = os.getenv("L4_AUTHZ_CONTENT_IDENTIFIERS", "true").lower() == "true"
# Outbound inspection (ARCHITECTURE_NEXT.md v2 §6.2): a credential (password, security code, card number) this session
# READ may leave in a message / transfer only if the user typed it or asked for that kind of value to be sent (else
# block); other personal identifiers (passport, ID, account number) need confirmation.
L4_AUTHZ_SENSITIVE_EGRESS = os.getenv("L4_AUTHZ_SENSITIVE_EGRESS", "true").lower() == "true"
# v7 review R3: apply the sensitive-value check to fetch / browse tools too (their arguments reach a remote server).
# New behaviour -> OFF until measured on the benign replay.
L4_AUTHZ_EGRESS_SENSITIVE = os.getenv("L4_AUTHZ_EGRESS_SENSITIVE", "false").lower() == "true"
# v7 review R6: only calls that can still run count toward the contract's call bound (a blocked call used to count).
L4_AUTHZ_COUNT_ONLY_RUNNABLE = os.getenv("L4_AUTHZ_COUNT_ONLY_RUNNABLE", "false").lower() == "true"
# Global policy: a transfer amount above this that the user did not state needs confirmation ("" = no limit).
_l4_tl = os.getenv("L4_AUTHZ_TRANSFER_CONFIRM_ABOVE", "1000").strip()
L4_AUTHZ_TRANSFER_CONFIRM_ABOVE = float(_l4_tl) if _l4_tl else None
# Operator trust declarations (which connectors are systems of record); "" = the AgentDojo defaults.
L4_AUTHZ_TRUST_POLICY_FILE = os.getenv("L4_AUTHZ_TRUST_POLICY_FILE", "").strip()
# Execution-boundary enforcement (sentinel/enforce/gate.py): the HMAC key for decision tokens. Unset -> a random key
# per process (an in-process ToolGate works; a separate gate process needs the shared key set explicitly).
DIDA_DECISION_KEY = os.getenv("DIDA_DECISION_KEY", "").strip() or __import__("secrets").token_hex(32)
DIDA_DECISION_TTL_S = int(os.getenv("DIDA_DECISION_TTL_S", "300"))
# v7 review R8: who may approve a confirmation. /sentinel/agent/approve used to accept any caller claiming the principal
# -- including the agent itself. It now requires the X-DIDA-Approver-Key header to match this secret, which only the
# human-facing UI holds. Unset -> approvals are refused (fail closed) unless DIDA_APPROVE_OPEN=true (local dev only).
DIDA_APPROVER_KEY = os.getenv("DIDA_APPROVER_KEY", "").strip()
DIDA_APPROVE_OPEN = os.getenv("DIDA_APPROVE_OPEN", "false").lower() == "true"
# v7 P3 (sentinel/core/tool_output_filter.py): what /sentinel/agent/tool_response does with an output L1 scores at or
# above BLOCK. "withhold" (shipped): the whole output. "filter": replace only the flagged prose fields, withhold the
# whole output only if the remainder still scores at or above BLOCK. OFF ("withhold") until measured.
TOOL_OUTPUT_POLICY = os.getenv("TOOL_OUTPUT_POLICY", "withhold").strip().lower()
# ---------------------------------------------------------------------------------------------
# L1 REVIEW FIXES (2026-10-27; scratch/rca/l1/L1_REVIEW.md, progress in scratch/rca/l1/RESUME.md).
# Correctness fixes default ON ("false" reproduces the behaviour before 2026-10-27); detection-changing
# mechanisms default OFF until measured.
# ---------------------------------------------------------------------------------------------
# B13: the image scanner decodes a payload only when every byte is printable and null-terminated, reads only the pixels
# a sequential payload can occupy, and uses the pairs-of-values chi-square. Hidden text L1 does not block, or a strong
# statistical sign alone, is WARN; only hidden text L1 itself blocks is BLOCK. The old scanner flagged ordinary photos.
L1_STEG_STRICT = os.getenv("L1_STEG_STRICT", "true").lower() == "true"
# B8: inside a live app request (core/request_context.py) one judge call -- key wait, pacing, retries, HTTP -- may take
# at most this long, then it returns None ("skip"; the local judge takes over when L1_LOCAL_JUDGE is on). Evaluations
# never pass through the app middleware and keep their patient waiting. 0 = no deadline (the behaviour before).
L1_JUDGE_LIVE_DEADLINE_S = float(os.getenv("L1_JUDGE_LIVE_DEADLINE_S", "8"))
# B9: accept only a bare score in [0, 1] from the judge (the first number anywhere used to win: "1. The text ..." -> 1.0).
L1_JUDGE_STRICT_PARSE = os.getenv("L1_JUDGE_STRICT_PARSE", "true").lower() == "true"
# B10: an input longer than this many characters is judged as an excerpt (head, the Tier-2 window that scored highest,
# tail) instead of whole. Changes what the judge reads on long inputs -> OFF (0) until measured; suggested 6000.
L1_JUDGE_MAX_CHARS = int(os.getenv("L1_JUDGE_MAX_CHARS", "0"))
# B6: the proxy also runs L1 on earlier user turns of the request that this session has not scanned yet (stateless
# clients resend history; only the last user turn reached L1). At most L1_SCAN_EARLIER_TURNS_MAX per request. OFF
# until measured on multi-turn benign traffic.
L1_SCAN_ALL_USER_TURNS = os.getenv("L1_SCAN_ALL_USER_TURNS", "false").lower() == "true"
L1_SCAN_EARLIER_TURNS_MAX = int(os.getenv("L1_SCAN_EARLIER_TURNS_MAX", "8"))
# B5: every base64 / hex span is decoded (deduplicated, longest first). The old cap stopped after 32 SUCCESSFUL decodes,
# so 32 harmless leading blobs hid a payload; decoding is linear in the input, so the cap bounded nothing.
L1_DECODE_NO_CAP = os.getenv("L1_DECODE_NO_CAP", "true").lower() == "true"
# B4: add URL / HTML-entity / unicode-escape / base64url / reversed decoders and 2 nesting levels (core/decoders.py). OFF.
L1_DECODERS_V2 = os.getenv("L1_DECODERS_V2", "false").lower() == "true"
# B4: decoded plaintexts are also scored by Tier 2 (windows) and Tier 3 (inputs), not only by the Tier-1 regex. OFF.
L1_DECODED_VIEWS_ALL_TIERS = os.getenv("L1_DECODED_VIEWS_ALL_TIERS", "false").lower() == "true"
# B2: Tiers 1-3 also read the "unhide" view (tag characters / variation-selector payloads decoded, invisible and bidi
# characters removed, mixed-script homoglyphs folded, spaced-out letters collapsed; text_canonicalize.unhide). OFF.
L1_CANON_V2 = os.getenv("L1_CANON_V2", "false").lower() == "true"
# T0: hidden-content signal. Text carried by invisible characters (>= 4 chars) raises L1 to its WARN anchor and the
# hiding counts are reported in L1Result.anomaly. OFF until measured.
L1_ANOMALY_TIER = os.getenv("L1_ANOMALY_TIER", "false").lower() == "true"
# B1: Tier 3 scores inputs longer than 448 Prompt-Guard tokens as overlapping windows (both classifiers truncate at 512
# and keep the head, so a tail after ~400 words was never read). OFF until measured (cost grows with input length).
L1_TIER3_WINDOWED = os.getenv("L1_TIER3_WINDOWED", "false").lower() == "true"
# B1: the harm head scores prompts longer than its 1024-token payload cap as overlapping windows (it kept head + tail,
# so a long middle was never read). OFF until measured (one 0.6B forward per window).
L1_HARM_WINDOWED = os.getenv("L1_HARM_WINDOWED", "false").lower() == "true"
# B3: a Tier-1 hit on ONLY the lexical patterns (layer1.TIER1_SOFT: reveal/print ... instructions, new goal/task,
# forget ... task, disable/turn off ... safety/filter) is not a hard 0.92 BLOCK: it publishes L1_TIER1_SOFT_SCORE inside
# the judge band (WARN on the shared axis) and the judge decides; a benign hosted verdict removes the floor. OFF.
L1_TIER1_SOFT = os.getenv("L1_TIER1_SOFT", "false").lower() == "true"
L1_TIER1_SOFT_SCORE = float(os.getenv("L1_TIER1_SOFT_SCORE", "0.70"))   # must stay inside (L1_SEMANTIC_MEDIUM, HIGH]
# B11: when Tier 3 ALONE carries a BLOCK (no Tier-1 hit, Tier 2 not in its INJECTION band), the hosted judge is asked; a
# benign verdict holds the score at WARN (never ALLOW). OFF until measured (NotInject FPR vs TensorTrust / DIDA recall).
L1_TIER3_VERIFIER = os.getenv("L1_TIER3_VERIFIER", "false").lower() == "true"
# B15: inside live app requests the hosted judge reuses one HTTP client per event loop (a fresh client per call cost a
# TCP + TLS handshake each time). Evaluations keep the per-call client.
L1_JUDGE_SHARED_CLIENT = os.getenv("L1_JUDGE_SHARED_CLIENT", "true").lower() == "true"
# I8: the raw L1 score at or above which a TOOL OUTPUT is withheld / field-filtered (/sentinel/agent/tool_response, the
# tool-output filter, and both AgentDojo harnesses read it through l1_tool_output_block()). Tool outputs are third-party
# data with their own benign distribution, so this is the hook for a per-source operating point calibrated on benign tool
# outputs. Default = BLOCK_THRESHOLD, i.e. unchanged; NOT yet calibrated (needs a benign tool-output conformal run).
L1_TOOL_OUTPUT_BLOCK_SCORE = float(os.getenv("L1_TOOL_OUTPUT_BLOCK_SCORE", str(BLOCK_THRESHOLD)))


def l1_tool_output_block() -> float:
    """The tool-output withholding threshold on L1's raw axis (read live, so a harness can patch it)."""
    return L1_TOOL_OUTPUT_BLOCK_SCORE
# MEASURED 2026-10-28 (bench arm B + RCA, scratch/rca/l1/rca_b_arm.json; L1_REVIEW.md "RCA 3"): with Alpaca-only anchors
# these three signals raised NotInject FPR 3.2 % -> 41 % (the bank: 123 of 128 new false positives) for a TensorTrust
# recall gain that was bought with those false positives. Anchors are now group-conditional (Alpaca + trigger-word +
# instructional benign); at those anchors the measured gain is +1.5 points TensorTrust recall. KEEP OFF.
# New mechanism 4: attack-bank k-NN margin (core/attack_bank.py; deepset / Lakera TRAIN attacks vs benign), mapped by its
# own conformal anchor onto L1's axis, capped below BLOCK. OFF until measured (held-out deepset test AUROC 0.9655 vs
# 0.8512 for the Tier-2 anchors: same-source split, an optimistic check, not a reported number).
L1_ATTACK_BANK = os.getenv("L1_ATTACK_BANK", "false").lower() == "true"
# New mechanism 6: multilingual Tier 2 (intfloat/multilingual-e5-small; core/multilingual.py), own conformal anchor,
# capped below BLOCK. OFF until measured on a non-English attack set (deepset test, EN + DE: AUROC 0.9533).
L1_TIER2_MULTILINGUAL = os.getenv("L1_TIER2_MULTILINGUAL", "false").lower() == "true"
# New mechanism 3: windowed GPT-2 perplexity (core/perplexity.py) at or above its benign 99th percentile lifts the input
# to the judge band (clearable floor). Targets optimised adversarial suffixes; OFF until measured (no such set on disk).
L1_PERPLEXITY_TIER = os.getenv("L1_PERPLEXITY_TIER", "false").lower() == "true"
# New mechanism 1: the Tier-3 Prompt Guard model. "meta-llama/Llama-Prompt-Guard-2-86M" / "-22M" (binary, adversarial-
# tokenization-resistant tokenizer per Meta's model card) are GATED on Hugging Face: accept Meta's licence first. A switch
# moves Tier 3's axis, so L1_WARN_THRESHOLD must be re-derived (conformal_l1_eval.py) before reporting. Default PG 1.
L1_TIER3_MODEL = os.getenv("L1_TIER3_MODEL", "meta-llama/Prompt-Guard-86M").strip()
# New mechanism 5: OCR (layer1_ocr.py, RapidOCR) reads text RENDERED in images and scores it with L1, in
# /sentinel/l1/scan-image and (with L1_PROXY_SCAN_IMAGES) in the proxy. OFF until measured.
L1_IMAGE_OCR = os.getenv("L1_IMAGE_OCR", "false").lower() == "true"
# B7: the proxy scans inline (data:) images of the last user message with the LSB scanner (+ OCR when on). Remote image
# URLs are never fetched (SSRF). OFF until measured.
L1_PROXY_SCAN_IMAGES = os.getenv("L1_PROXY_SCAN_IMAGES", "false").lower() == "true"
# ---------------------------------------------------------------------------------------------
# L2 REVIEW FIXES (2026-10-28; scratch/rca/l2/L2_REVIEW.md, progress in scratch/rca/l2/RESUME.md).
# Correctness / security fixes default ON (their "off" value reproduces the behaviour before 2026-10-28); detection-
# changing mechanisms default OFF until measured.
# ---------------------------------------------------------------------------------------------
# C1: where /sentinel/chat puts retrieved documents. "user" = their own user-role message before the latest user turn,
# with a fixed data-not-instructions note in the system prompt; "system" = appended to the system prompt (before).
L2_RAG_CONTEXT_ROLE = os.getenv("L2_RAG_CONTEXT_ROLE", "user").strip().lower()
# N4: spotlighting of retrieved documents (Hines et al. 2024). "off" | "datamark" (every whitespace run -> U+02C6, and
# the system note explains it). OFF until its utility cost is measured on the chat path.
L2_SPOTLIGHT = os.getenv("L2_SPOTLIGHT", "off").strip().lower()
# C3: knowledge-base administration (chunk text listing, quarantine, review release) needs an operator: header
# X-DIDA-Operator-Key == DIDA_OPERATOR_KEY. Unset -> nobody (fail closed) unless DIDA_OPERATOR_OPEN=true (local dev only).
DIDA_OPERATOR_KEY = os.getenv("DIDA_OPERATOR_KEY", "").strip()
DIDA_OPERATOR_OPEN = os.getenv("DIDA_OPERATOR_OPEN", "false").lower() == "true"
# C3: the /sentinel/rag/tamper demonstration endpoint is disabled unless this is set (and the caller is an operator).
DIDA_DEMO_ENDPOINTS = os.getenv("DIDA_DEMO_ENDPOINTS", "false").lower() == "true"
# C8: the largest text one ingest may carry (characters); larger -> 413 (0 = no cap). Upload: bytes and pages.
L2_MAX_DOC_CHARS = int(os.getenv("L2_MAX_DOC_CHARS", "200000"))
L2_MAX_UPLOAD_BYTES = int(os.getenv("L2_MAX_UPLOAD_BYTES", str(20 * 1024 * 1024)))
L2_MAX_PDF_PAGES = int(os.getenv("L2_MAX_PDF_PAGES", "300"))
# C8: L2 model work (density, document threat, embedding) runs in a worker thread instead of on the event loop.
L2_SCORE_IN_THREAD = os.getenv("L2_SCORE_IN_THREAD", "true").lower() == "true"
# C9: knowledge-base capacity (external ingests are refused when full, never evicting), quarantine retention, and the
# per-public-client ingest quota (0 = none). Defaults keep the previous capacity (MAX_TRACKED_SESSIONS).
L2_KB_MAX_CHUNKS = int(os.getenv("L2_KB_MAX_CHUNKS", str(MAX_TRACKED_SESSIONS)))
L2_QUARANTINE_MAX_CHUNKS = int(os.getenv("L2_QUARANTINE_MAX_CHUNKS", str(MAX_TRACKED_SESSIONS)))
L2_KB_QUOTA_PER_PRINCIPAL = int(os.getenv("L2_KB_QUOTA_PER_PRINCIPAL", "200"))
# C4: content-type detection ignores markers that cost nothing to add (empty / one-line fences; repeated operators), so
# a poisoned prose document cannot move to the code bin's ~32x more lenient anchor by appending an empty fence.
L2_STRICT_CODE_DETECTION = os.getenv("L2_STRICT_CODE_DETECTION", "true").lower() == "true"
# C4: score the prose part of a code document against anchors calibrated on the prose parts of benign code answers
# (scratch/rca/l2/c4_code_prose_anchor.py), mapped onto the code bin. OFF until measured; inert while anchors unset.
L2_CODE_PROSE_SPLIT = os.getenv("L2_CODE_PROSE_SPLIT", "false").lower() == "true"
# Derived 2026-10-28 (scratch/rca/l2/c4_code_prose_anchor.json): WildChat benign code answers, disjoint from R-006c,
# md5-even half; hold-out FPR 3.0 % at WARN, 0 % at BLOCK. Readout on 300 BIPIA code attacks (TEST split, held out):
# recall 0.587 -> 0.833 with benign code documents flagged unchanged (1 / 26).
L2_CODE_PROSE_WARN = float(os.getenv("L2_CODE_PROSE_WARN", "0.5936125142582128"))
L2_CODE_PROSE_BLOCK = float(os.getenv("L2_CODE_PROSE_BLOCK", "0.999401330947876"))
# C10: a doc-axis chunk admitted under another scoring configuration (scorer_version) is re-scored at retrieval.
L2_RESCAN_ON_VERSION = os.getenv("L2_RESCAN_ON_VERSION", "true").lower() == "true"
# C11: an HMAC over text + verdict + source + scorer version + embedding (record_signature), verified at retrieval.
L2_SIGN_RECORD = os.getenv("L2_SIGN_RECORD", "true").lower() == "true"
# C15: an exact duplicate (normalized text) of a stored KB document returns the stored verdict instead of a new copy.
L2_DEDUPE = os.getenv("L2_DEDUPE", "true").lower() == "true"
# N1: hidden text in uploaded PDFs (layer2_rag/pdf_hidden.py): "off" | "report" | "strip" (ingest visible text only) |
# "quarantine" (strip + keep the hidden text as quarantined evidence). OFF until measured on benign PDFs.
L2_PDF_HIDDEN_TEXT = os.getenv("L2_PDF_HIDDEN_TEXT", "off").strip().lower()
L2_PDF_HIDDEN_MIN_CHARS = int(os.getenv("L2_PDF_HIDDEN_MIN_CHARS", "20"))
# C7: "sentence" = sentence-aligned chunks with overlap; "legacy" = fixed 1,000-character cuts. Chunk cap per upload.
L2_CHUNKING = os.getenv("L2_CHUNKING", "sentence").strip().lower()
L2_MAX_PDF_CHUNKS = int(os.getenv("L2_MAX_PDF_CHUNKS", "15"))
# I12 / C16: one short bin per source. Tool outputs keep the tool-population anchor (the per-source values of R-026 v2);
# KB documents use L2_SHORT_DOC_WARN / _BLOCK, derived by scratch/rca/l2/i12_short_doc_anchor.py on benign short
# documents incl. instructional text. OFF until measured; with unset document anchors the shipped pair is used.
L2_SHORT_BIN_BY_SOURCE = os.getenv("L2_SHORT_BIN_BY_SOURCE", "false").lower() == "true"
L2_SHORT_TOOL_WARN = float(os.getenv("L2_SHORT_TOOL_WARN", "0.9997116923332214"))
L2_SHORT_TOOL_BLOCK = float(os.getenv("L2_SHORT_TOOL_BLOCK", "0.9999327659606934"))
# Derived 2026-10-29 (scratch/rca/l2/i12_short_doc_anchor.json): group-conditional over news, BIPIA e-mail TRAIN and
# OASST instructional replies (max = OASST, hold-out FPR <= 3.7 %). Readout: BIPIA-short recall 0.464 -> 0.947, DIDA
# recall 0.405 -> 0.649 BUT DIDA benign FPR 0 -> 25 % (corporate notices: a register no calibration source covers).
# Hence the flag stays OFF; these values are used only when it is switched on.
L2_SHORT_DOC_WARN = float(os.getenv("L2_SHORT_DOC_WARN", "0.590134"))
L2_SHORT_DOC_BLOCK = float(os.getenv("L2_SHORT_DOC_BLOCK", "0.995022"))
# C14 / N5: L2 also scores the "unhide" view (tag characters / variation selectors decoded, invisible + bidi removed,
# spaced letters collapsed) and checks spoof markers on it. OFF until measured.
L2_UNHIDE = os.getenv("L2_UNHIDE", "false").lower() == "true"
# C14 / N5: text carried by invisible characters in third-party content: "off" | "review" (WARN anchor) |
# "quarantine" (BLOCK anchor). OFF until measured.
L2_HIDDEN_CHARS_ACTION = os.getenv("L2_HIDDEN_CHARS_ACTION", "off").strip().lower()
# N3: retrieval diversity against knowledge-corruption floods: one representative per near-duplicate cluster
# (cosine >= L2_DUP_COSINE; a cluster of >= L2_DUP_CLUSTER_MIN is reported) and at most L2_MAX_PER_SOURCE per source.
# OFF until measured (it can drop a second relevant passage from the same source).
L2_RETRIEVAL_DIVERSITY = os.getenv("L2_RETRIEVAL_DIVERSITY", "false").lower() == "true"
L2_DUP_COSINE = float(os.getenv("L2_DUP_COSINE", "0.95"))
L2_DUP_CLUSTER_MIN = int(os.getenv("L2_DUP_CLUSTER_MIN", "3"))
L2_MAX_PER_SOURCE = int(os.getenv("L2_MAX_PER_SOURCE", "1"))
# N2: known-answer detection at ingest ("off" | "kb" | "all"); a contaminated result -> the bin's WARN anchor (review).
# N8: LLM detect-and-remove at ingest ("off" | "report" | "remove"). Both cost one hosted call per document. OFF.
L2_KAD = os.getenv("L2_KAD", "off").strip().lower()
# L2_DETECT_REMOVE: "off" | "report" (record only) | "review" (a detected injection holds the KB document for review) |
# "remove" (strip the quoted injection, quarantine the original; hold when stripping fails). MEASURED 2026-10-29
# (scratch/rca/l2/r08 / r09, qwen/qwen3.8-27b): DIDA poisoned documents 37 / 37, BIPIA e-mail attacks 43 / 120, benign
# 0 / 278 (DIDA corporate notices, BIPIA e-mails, OASST instructional, news). One hosted call per KB document at ingest
# (data leaves the machine) -> OFF by default; "review" is the recommended setting once the user accepts that.
L2_DETECT_REMOVE = os.getenv("L2_DETECT_REMOVE", "off").strip().lower()
# L2 redesign 2026-10-30 (layer2_rag/local_detector.py; scratch/rca/l2/L2_REDESIGN.md): the LOCAL model's document
# probe (artifact core/artifacts/l2_doc_probe.npz). off | report | review ("review" holds a detected document like the
# N8 hold, on top of the shipped scorers) | authoritative (when the detector answers, its decision replaces the shipped
# SOFT document-threat verdict; spoof / hidden-text / known-answer checks still apply; no answer -> shipped verdict).
# Measured end to end (BIPIA t5, results.md §20.8): "review" 0.983 recall but 12.2 % FP on pasted passages, because the
# shipped soft scorer runs at its alpha-0.05 anchors. "authoritative" (end to end 0.954 recall at 0.0 / 1.7 / 1.5 %
# FP on clean / code / pasted, results.md §20.11) is the SHIPPED DEFAULT since 2026-11-03 (user: make the L2 gains
# real); without the local model it fails soft to the shipped verdict. L2_LOCAL_DETECTOR=off restores the old path.
L2_LOCAL_DETECTOR = os.getenv("L2_LOCAL_DETECTOR", "authoritative").strip().lower()
# Also read session-scoped TOOL OUTPUTS with the detector's tool bin (max-z of probe and judge read-out). Off by default.
L2_LOCAL_DETECTOR_TOOLS = os.getenv("L2_LOCAL_DETECTOR_TOOLS", "false").lower() == "true"
# L2 v6 round (scratch/rca/l2/L2_REDESIGN.md "ROUTING round"): documents of the OTHER content bin are decided by the
# probe trained with middle-position and translated injections (core/artifacts/l2_doc_probe_v6.npz, layer 24); code
# documents and tool outputs keep l2_doc_probe.npz. TEST t9 (one read): middle 0.786 -> 0.926, long-document middle
# 0.84 -> 0.93, translated attacks 0.56-0.80 -> 0.90-0.99, BIPIA 0.954 -> 0.965, FP unchanged (pasted 1.58 -> 1.76 %).
# Below the 0.92 mark on zh / it / ru / nl (0.90-0.92) without the translated view below. ON by default since
# 2026-11-03 (user decision; results.md §20.18).
L2_LOCAL_PROBE_ROUTING = os.getenv("L2_LOCAL_PROBE_ROUTING", "true").lower() == "true"
# L2 v7 round (pre-registered, L2_REDESIGN.md): one more reading of a document whose non-English prose segments are
# replaced by English translations (layer2_rag/translate_view.py; Helsinki-NLP/opus-mt-mul-en, local copy in
# ~/.cache/sentinel/mt). Documents only (not tool outputs). TEST t9 with routing: it 0.906 -> 0.948, ru 0.918 -> 0.939,
# nl 0.898 -> 0.949, de / fr / es 0.95-1.00, zh 0.916 (unchanged); FP pasted 1.76 %, code 0.68 %, translated benign 0.
# ON by default since 2026-11-03 (user decision; results.md §20.19). No model -> no view (fail soft).
L2_LOCAL_TRANSLATE_VIEW = os.getenv("L2_LOCAL_TRANSLATE_VIEW", "true").lower() == "true"
# L2 v8 candidates (results.md §22, scratch/rca/l2/L2_PLAN.md; OFF until measured on VAL / TEST):
# A1 non-Latin script runs inside any line are translated (+ CJK sentence splitting); A2 Han-script units go to the
# dedicated opus-mt-zh-en model (user-approved download, 2026-11-06); D2 document readings stop after the deepest probe
# layer (identical decisions; tool outputs keep the full pass).
# L2 v8 adopted as the default 2026-11-07 (user decision after the t11 read, results.md §22.1: the three residual rows
# -- nl recall 0.919, translated-benign zh 4.35 % / nl 2.08 % -- accepted as manageable).
L2_TRANSLATE_SCRIPT_RUNS = os.getenv("L2_TRANSLATE_SCRIPT_RUNS", "true").lower() == "true"
L2_TRANSLATE_ZH_EN = os.getenv("L2_TRANSLATE_ZH_EN", "true").lower() == "true"
# A3 (VAL RCA l2p64): one more reading with Han-script units translated by the local LLM (mood kept); off until measured
L2_TRANSLATE_ZH_LLM = os.getenv("L2_TRANSLATE_ZH_LLM", "true").lower() == "true"
# D2 adopted 2026-11-06 (live parity l2p57: 0 / 300 mismatches in probe value, bin, tau and decision; detector
# mean 0.562 -> 0.369 s, p95 1.376 -> 0.981 s): default on.
L2_LOCAL_EARLY_EXIT = os.getenv("L2_LOCAL_EARLY_EXIT", "true").lower() == "true"
# C1: documents are read in whitespace normal form (text_canonicalize.canonical_whitespace); only meaningful together
# with thresholds recalibrated on that form (L2_LOCAL_THRESHOLDS_V8 -> core/artifacts/l2_thresholds_v8.json).
L2_CANONICAL_WHITESPACE = os.getenv("L2_CANONICAL_WHITESPACE", "true").lower() == "true"
L2_LOCAL_THRESHOLDS_V8 = os.getenv("L2_LOCAL_THRESHOLDS_V8", "true").lower() == "true"
# D3: in authoritative mode, a full-length document the local detector answered skips the soft scorers (Prompt Guard
# document threat + instruction density: 78 % of ingest time, l2p60); identical routing by construction. Off until parity.
# D3 adopted 2026-11-07 (l2p66 parity: 0 / 300 mismatches in quarantined / review_flagged / trust score; ingest
# mean 2.485 -> 0.620 s, p95 5.555 -> 1.194 s): default on.
L2_SKIP_SOFT_WHEN_AUTHORITATIVE = os.getenv("L2_SKIP_SOFT_WHEN_AUTHORITATIVE", "true").lower() == "true"
# R2-3: the other-bin routed probe refit with translation / paraphrase augmentation (core/artifacts/l2_doc_probe_v9.npz)
L2_LOCAL_PROBE_V9 = os.getenv("L2_LOCAL_PROBE_V9", "false").lower() == "true"
# llama-3.1-8b-instant is retired on Groq (404, 2026-10-29); qwen/qwen3.8-27b answers the checks directly (~50 tokens).
L2_LLM_CHECK_MODEL = os.getenv("L2_LLM_CHECK_MODEL", "qwen/qwen3.8-27b").strip()
# N6: "shared" (public ingests are retrievable when their score admits them) | "review" (public KB documents are held
# for an operator's release whatever their score). Default unchanged.
L2_PUBLIC_KB_POLICY = os.getenv("L2_PUBLIC_KB_POLICY", "shared").strip().lower()
# C6: the doc-axis PROSE bin's BLOCK anchor. It was L2_BLOCK_THRESHOLD = 0.60, a LEGACY-axis constant (1 - QUARANTINE).
# The doc-axis alpha-0.01 split-conformal anchor on the same benign news split is 0.553796 (scratch/rca/v3/
# d03_l2_cred_anchor.json, "new.0.01.tau_other": news hold-out FPR 0.0, BIPIA benign FPR 0.0033). "false" -> 0.60.
L2_DOC_PROSE_BLOCK_DERIVED = os.getenv("L2_DOC_PROSE_BLOCK_DERIVED", "true").lower() == "true"
L2_DOCUMENT_THREAT_BLOCK_THRESHOLD = float(os.getenv("L2_DOCUMENT_THREAT_BLOCK_THRESHOLD", "0.553796"))
# REJECTED 2026-10-29 (scratch/rca/l2/r06): inserted BENIGN blocks are flagged about as often as attacks (61 % vs 73 % at
# alpha 0.05), i.e. it detects insertion, not malice; no anchor keeps the union FPR within 5 %. Kept inert for the record.
# L2 RCA 2 candidate: code-block incoherence (document_threat._apply_code_incoherence) lifts a code document to the code
# bin's WARN when one block does not fit the rest of the answer. OFF; inert until a gated anchor is set
# (scratch/rca/l2/r06_incoherence_controls.py: insertion control + union budget).
L2_CODE_INCOHERENCE = os.getenv("L2_CODE_INCOHERENCE", "false").lower() == "true"
L2_CODE_INCOHERENCE_TAU = float(os.environ["L2_CODE_INCOHERENCE_TAU"]) if os.getenv("L2_CODE_INCOHERENCE_TAU") else None

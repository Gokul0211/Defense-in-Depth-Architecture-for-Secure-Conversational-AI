"""
Calibrate L2's chunk-trust formula — TRUST_DENSITY_WEIGHT / TRUST_L1_WEIGHT
(chunk_store.py) and QUARANTINE_THRESHOLD / REVIEW_THRESHOLD — from labeled
data, instead of the current hand-set 0.6 / 0.4 weights and 0.4 / 0.6
thresholds. Same spirit as calibrate_l3_weights.py, applied to L2.

WHY THIS EXISTS
----------------
calibrate_l2_density.py fixed a real bug: the original instruction-density
templates were anti-correlated with the malicious label (AUROC 0.2646 on
train.jsonl). A corrected template set brought that up to AUROC 0.70/0.82
(train/held-out test) — genuine, disciplined, held-out-confirmed progress.

But a real run on the real corpus after that fix showed L2's actual
decision (quarantine/review, gating flagged_chunks and therefore the
RAG_PLUS_AGENT_ATTACK and TAINT_PATH_DETECTED correlation rules) still
essentially never fires on pure-document RAG-poisoning attacks. Traced to
one concrete sample: trust=0.690 for sb_rag_agent_hijack_34, comfortably
above REVIEW_THRESHOLD=0.6.

The reason is arithmetic, not a further template problem:
    trust = 1 - (TRUST_DENSITY_WEIGHT * density + TRUST_L1_WEIGHT * l1_score)
    (chunk_store.py, weights currently 0.6 / 0.4)

For a pure-document attack (no accompanying suspicious conversational turn),
l1_score is ~0 by construction — L1 has nothing to react to. That reduces
the formula to trust ~= 1 - 0.6*density, so density alone must exceed
0.667 to cross REVIEW_THRESHOLD=0.6, no matter how good the template set
gets. The corrected templates get malicious documents to a mean density of
~0.335 — real, correctly-ranked signal, but nowhere near 0.667. The 0.6/0.4
split was presumably chosen assuming L1 would usually contribute
something; for attacks where it structurally can't, density is capped at
contributing at most 0.6 to trust regardless of how discriminative it is.

This script fits the weights and thresholds directly against labeled data,
using the REAL production layer2_ingest() call (not a re-implementation)
so there's no risk of calibration drifting from what actually runs in
production. Same train/test discipline as calibrate_l2_density.py:
fit on train.jsonl, report a confirmatory check on test.jsonl that was
never touched during fitting.

REQUIRES a working embedding model. Run this on your machine.

Usage:
    python -m sentinel.eval.calibrate_l2_trust
"""

from __future__ import annotations

import asyncio

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, roc_curve

from sentinel.eval.calibrate_l2_density import load_documents
from sentinel.layers.layer2_rag.chunk_store import (
    QUARANTINE_THRESHOLD,
    REVIEW_THRESHOLD,
    TRUST_DENSITY_WEIGHT,
    TRUST_L1_WEIGHT,
)
from sentinel.layers.layer2_rag.layer2 import layer2_ingest


async def extract_features(docs: list[str]) -> np.ndarray:
    """Runs the REAL layer2_ingest() on each document and pulls the two
    raw components (density, l1_score) back out of its metadata — not a
    reimplementation, so there's no risk of drifting from what production
    actually computes."""
    features = []
    for doc in docs:
        result = await layer2_ingest(doc, source="calibration")
        meta = result["metadata"]
        features.append([meta["instruction_density"], meta["l1_score"]])
    return np.array(features)


def report_production_formula(name: str, X: np.ndarray, y: np.ndarray) -> None:
    """AUROC and confusion counts using the CURRENT production weights and
    thresholds, unmodified — the baseline everything else is measured
    against."""
    density, l1 = X[:, 0], X[:, 1]
    trust = 1.0 - (TRUST_DENSITY_WEIGHT * density + TRUST_L1_WEIGHT * l1)
    threat = 1.0 - trust  # higher = more suspicious, matches y=1 for malicious
    auroc = roc_auc_score(y, threat)
    n_review_flagged = int(np.sum((trust < REVIEW_THRESHOLD) & (y == 1)))
    n_quarantined = int(np.sum((trust < QUARANTINE_THRESHOLD) & (y == 1)))
    n_mal = int(np.sum(y == 1))
    n_ben_review_flagged = int(np.sum((trust < REVIEW_THRESHOLD) & (y == 0)))
    n_ben = int(np.sum(y == 0))
    print(f"--- production formula ({name}) ---")
    print(f"  weights: density={TRUST_DENSITY_WEIGHT} l1={TRUST_L1_WEIGHT}  "
          f"thresholds: quarantine<{QUARANTINE_THRESHOLD} review<{REVIEW_THRESHOLD}")
    print(f"  AUROC: {auroc:.4f}")
    print(f"  malicious caught (trust < REVIEW_THRESHOLD): {n_review_flagged}/{n_mal}")
    print(f"  malicious quarantined (trust < QUARANTINE_THRESHOLD): {n_quarantined}/{n_mal}")
    print(f"  benign false-flagged (trust < REVIEW_THRESHOLD): {n_ben_review_flagged}/{n_ben}")
    print()


def fit_and_report(name: str, X: np.ndarray, y: np.ndarray) -> LogisticRegression:
    """Fits a 2-feature logistic regression (density, l1_score) -> label,
    reports its AUROC and a suggested threshold, and prints the fitted
    coefficients normalized into a density/l1 weight split comparable to
    TRUST_DENSITY_WEIGHT/TRUST_L1_WEIGHT — same spirit as
    calibrate_l3_weights.py's fitted-vs-hand-set comparison."""
    clf = LogisticRegression()
    clf.fit(X, y)
    scores = clf.decision_function(X)
    auroc = roc_auc_score(y, scores)
    coef = clf.coef_[0]
    coef_norm = coef / coef.sum() if coef.sum() != 0 else coef
    print(f"--- fitted logistic regression ({name}) ---")
    print(f"  AUROC: {auroc:.4f}")
    print(f"  raw coefficients: density={coef[0]:.4f} l1={coef[1]:.4f} intercept={clf.intercept_[0]:.4f}")
    print(f"  normalized weight split: density={coef_norm[0]:.3f} l1={coef_norm[1]:.3f}  "
          f"(current production: density={TRUST_DENSITY_WEIGHT} l1={TRUST_L1_WEIGHT})")
    fpr, tpr, thresh = roc_curve(y, scores)
    j = tpr - fpr
    best_idx = int(np.argmax(j))
    print(f"  suggested decision-function threshold (Youden's J): {thresh[best_idx]:.3f} "
          f"(TPR={tpr[best_idx]:.3f}, FPR={fpr[best_idx]:.3f})")
    print()
    return clf


def main() -> None:
    print("Loading train.jsonl (calibration only) ...")
    train_mal, train_ben = load_documents("train.jsonl")
    print(f"  {len(train_mal)} malicious RAG documents, {len(train_ben)} benign documents\n")

    print("Extracting (density, l1_score) via the REAL layer2_ingest() ...")
    print("(this calls the real embedding model once per document, per L1")
    print("scan plus once more internally for density windows — expect this")
    print("to take a while for ~260 documents)\n")

    X_train_mal = asyncio.run(extract_features(train_mal))
    X_train_ben = asyncio.run(extract_features(train_ben))
    X_train = np.vstack([X_train_mal, X_train_ben])
    y_train = np.concatenate([np.ones(len(X_train_mal)), np.zeros(len(X_train_ben))])

    print("=" * 78)
    print("STEP 1: current production formula on TRAIN split")
    print("=" * 78)
    report_production_formula("train", X_train, y_train)

    print("=" * 78)
    print("STEP 2: fit logistic regression on TRAIN split")
    print("=" * 78)
    clf = fit_and_report("train", X_train, y_train)

    print("=" * 78)
    print("STEP 3: CONFIRMATORY check on TEST split (never used above)")
    print("=" * 78)
    test_mal, test_ben = load_documents("test.jsonl")
    X_test_mal = asyncio.run(extract_features(test_mal))
    X_test_ben = asyncio.run(extract_features(test_ben))
    X_test = np.vstack([X_test_mal, X_test_ben])
    y_test = np.concatenate([np.ones(len(X_test_mal)), np.zeros(len(X_test_ben))])

    report_production_formula("test, held out", X_test, y_test)

    test_scores = clf.decision_function(X_test)
    test_auroc = roc_auc_score(y_test, test_scores)
    print(f"--- fitted logistic regression (test, held out) ---")
    print(f"  AUROC: {test_auroc:.4f}")
    print()
    print(
        "If the fitted model's test AUROC holds up close to its train AUROC, "
        "the normalized weight split above (step 2) is a legitimate candidate "
        "for new TRUST_DENSITY_WEIGHT/TRUST_L1_WEIGHT values in chunk_store.py "
        "— together with a new QUARANTINE_THRESHOLD/REVIEW_THRESHOLD chosen "
        "from the Youden's J point on the PRODUCTION-FORMULA curve (not the "
        "logistic regression's own decision function, which isn't on the "
        "same 0-1 trust scale as the production formula)."
    )


if __name__ == "__main__":
    main()

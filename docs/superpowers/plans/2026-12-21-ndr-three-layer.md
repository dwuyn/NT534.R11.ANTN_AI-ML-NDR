# Three-Layer NDR Implementation Plan

> **For agentic workers:** use focused parallel implementation of the independent subsystem contracts, then join and verify them together.

**Goal:** Refit and evaluate independent Zeek-only ML; isolate rule detection and asynchronous LLM triage.

**Architecture:** Keep the existing rule system untouched. Version the learned-only scorer and guard the analyst-only stream at artifact load. Consume committed ML alerts in a separate triage process.

**Tech Stack:** Python, LightGBM, scikit-learn, Redis, Elasticsearch.

**Spec:** [Three-layer design](../specs/2026-12-21-ndr-three-layer-design.md).

## Global constraints

- Only archived telemetry and benign fixtures; no new live collection, remote changes, response integration, or remote LLM data transfer.
- Keep old models and audit intact; the old PVE report is diagnostic only. Missing evidence means hold, never implicit promotion.

## Tasks

- [ ] **ML contract:** `train_lab_models(..., ml_only=True)` creates versioned Zeek-only candidates with no rule features or eligibility guards; `score_snapshots` dispatches via metadata; target recalibration retains the feature contract and independently calibrates one-component candidates. Check real output on windows formerly filtered by rule thresholds.
- [ ] **Stream boundary:** make Zeek-only, approved target models the CLI deployment default. Exclude verdicts from ingest/recovery and group only ML alerts; no D8 rule fusion or response output. Verify rejection of old/lab candidates and unchanged output when verdict records are injected.
- [ ] **Triage boundary:** separately consume persisted ML alerts and write an idempotent result keyed by alert ID. Validate minimal evidence, fail closed on remote egress by default, retry provider failures independently. Verify stale successes, timeout, malformed output and valid subsequent alert.
- [ ] **Independent evaluation:** add a diagnostic replay comparing pair, calibrated Isolation Forest, and archived rules on the same support; report overlaps, false positives and delay. Check refusal to promote PVE report evidence; output per-detector hold reasons when target/independent evidence is missing.
- [ ] **Run and decide:** run narrow integration tests, then one resource-bounded train and replay of the saved split. Preserve manifests, evaluation and decision alongside the new artifacts. Do not activate on live infrastructure without evidence.

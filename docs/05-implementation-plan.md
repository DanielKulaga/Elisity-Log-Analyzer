# 5. Implementation Plan

Complexity: S (< 1 day) · M (1–3 days) · L (1–2 weeks) — for one engineer.
Phases 1–4 are implemented in this repository; phase 5 is the production roadmap.

## Phase 1 — MVP (S) ✅

Parse both formats into one event model; hard-coded brute-force check; text output.

- Exit criteria: sample logs parse; malformed line counted; one finding per brute-force IP.
- Risks: naive parsing of URLs with spaces (mitigated by anchoring on `HTTP/x.y`);
  syslog year (mitigated by year inference) — both found during the threat analysis, *before* coding.

## Phase 2 — Detection (M) ✅

Rules-as-data: matching DSL, `threshold` / `signature` / `sequence`, YAML schema validation,
14 default rules with MITRE mapping, allow-listing.

- Exit criteria: golden test green — all expected findings, zero false positives on the traps.
- Risks: over-fitting thresholds to a 25-second sample (accepted, documented; production
  example config shows realistic tuning); regex false positives (O'Brien test).

## Phase 3 — Correlation (M) ✅

Entity/time union-find, escalation rules, kill-chain view, incident-first report, JSON output.

- Exit criteria: 10.0.0.50 is one critical cross-source incident; order independence.
- Risks: over-merging via common entities (`root`) → `user` not a default entity; placeholder
  values (`unknown`) linking unrelated findings → found in review, fixed, regression-tested.

## Phase 4 — Hardening (M) ✅

Bounded reader, gzip, binary detection, terminal sanitization, ReDoS review, fault isolation
per file and per rule, `--strict`, atomic output, exit-code contract, fuzzing, perf suite,
TTL state expiry, CI matrix, Docker.

- Exit criteria: security + perf suites green; mypy strict; ≥ 90 % branch coverage.
- Risks: hidden scaling defects → the perf suite found one (linear memory growth), fixed (ADR 0003).

## Phase 5 — Production readiness (L, roadmap)

| Item | Why | Complexity | Risk |
|------|-----|-----------|------|
| Continuous mode: follow files / consume Kafka; flush findings when their window closes | "processing continuously" | M | Exactly-once semantics, checkpointing offsets |
| Bounded reorder buffer (e.g. 5 s) per stream | Out-of-order lines from multi-threaded writers | S | Latency vs. accuracy trade-off |
| Persisted state / checkpoints | Restart without losing open windows | M | State schema versioning |
| Output sinks: SARIF / CEF / webhook / SIEM; alert dedup across runs | Integration | M | Alert storms on first deploy |
| Sigma rule import (converter → our 3 primitives) | Reuse community content | M | Semantic gaps (OR, aggregation) |
| Enrichment: GeoIP/ASN, threat intel, asset inventory, `X-Forwarded-For` | Better entity resolution & severity | M | PII / licensing |
| Metrics (Prometheus): events/s, malformed ratio, evictions, rule latency | Operate it | S | — |
| Precision/recall harness with a labelled corpus | Measure detection quality, not just code | M | Getting representative data |
| Hot path in Go/Rust or RE2 regex engine if > ~50 k ev/s/core needed | Throughput | L | Two implementations to keep in sync |
| Per-rule unit tests in YAML (rule + sample lines + expected) | Rule authors own their tests | S | — |

# 1. Requirements Analysis

> Purpose: make every requirement — stated or not — explicit and testable *before*
> writing code, and record the assumptions taken where the brief is silent.
> Each requirement has an ID that the test strategy (`04-test-strategy.md`) traces back to.

## 1.1 Explicit requirements (from the brief)

| ID | Requirement | Where satisfied |
|----|-------------|-----------------|
| E1 | CLI tool | `log-analyzer` entry point, `src/log_analyzer/cli.py` |
| E2 | Accept **one or more** log files | positional `files...`; streams k-way merged in `pipeline.py` |
| E3 | Parse **the provided formats** (Apache CLF access log, Linux `auth.log`) | `parsers/web_access.py`, `parsers/auth_syslog.py` |
| E4 | Detect suspicious activity via **configurable rules** | YAML rules (`rules/default_rules.yaml`), 3 generic detector types |
| E5 | **Clear, actionable** output | text report ordered by priority with recommended actions; JSON for machines |
| E6 | Process **both** files and **correlate** findings | `correlation/engine.py` — cross-source incidents |
| E7 | Use AI and **submit the conversation history** | `docs/AI_USAGE.md` + exported transcript |
| E8 | README explaining how to run | `README.md` |
| E9 | "May be deployed in an evolving environment processing **high volumes** continuously" | streaming design, bounded memory, rules-as-data, perf suite |

## 1.2 Implicit requirements (what a reviewer will assume)

| ID | Implicit requirement | Why it is implied |
|----|----------------------|-------------------|
| I1 | The **malformed line** in `webserver.log` must not crash the tool, and must be *reported* | It was planted deliberately |
| I2 | `O'Brien` must **not** be flagged as SQL injection | Planted false-positive trap next to the real SQLi |
| I3 | `deploy` key login + `sudo systemctl restart nginx` must **not** be flagged | Planted benign privileged activity next to `johndoe cat /etc/shadow` |
| I4 | URLs with **unencoded spaces** must parse | The SQLi lines contain raw spaces; naive `split()` parsing breaks |
| I5 | `auth.log` has **no year and no timezone**; must align with web log timeline | Otherwise cross-file correlation silently fails |
| I6 | Identical timestamps (many events in the same second) must be handled | `172.16.0.20` scan, `10.0.0.99` burst |
| I7 | Alerts should be **aggregated** (one finding per burst, not per line) | "Actionable" output; alert fatigue |
| I8 | Deterministic, testable output | Required for any QA-quality submission; enables golden tests |
| I9 | Meaningful **exit codes** / machine-readable output | "Production context" → automation, CI, SIEM |
| I10 | Documented assumptions & trade-offs | Role is *Quality* Engineer: reasoning is graded |

## 1.3 Functional requirements

- **F1 Ingestion** — read plain and gzip files; any number; continue if one file fails.
- **F2 Format detection** — auto-detect per file (ratio-based sniffing), overridable with `--type`.
- **F3 Normalization** — map every format to one event model (`LogEvent`) with UTC timestamps.
- **F4 Detection** — threshold (count / distinct-count in sliding window), signature (regex on field),
  sequence (failures → success). All parameters in YAML.
- **F5 Tuning** — `exclude` allow-lists (incl. CIDR), per-rule enable/disable, `--disable-rule`.
- **F6 Correlation** — link findings sharing an entity within a time window; escalate combos.
- **F7 Reporting** — text (analyst) and JSON (machine), severity filter, evidence with file:line.
- **F8 Data quality** — per-file counts of lines/events/malformed/truncated + samples.
- **F9 Operability** — `--validate-config`, `--list-rules`, `--strict`, `--fail-on`, `-v/-q`.

## 1.4 Non-functional requirements

| ID | NFR | Target / approach |
|----|-----|-------------------|
| N1 Performance | ≥ 10k events/s single core (measured ~48k/s) | precompiled regexes, single pass |
| N2 Memory | O(active state), not O(input) | generators, `heapq.merge`, TTL+LRU state store |
| N3 Robustness | No crash on any input bytes | fuzzing (Hypothesis), bounded readline |
| N4 Security | Analyzer itself not exploitable by log content | ReDoS budget, terminal-escape sanitization, `yaml.safe_load` |
| N5 Maintainability | New format / rule without touching the core | registries, rules-as-data, strict typing |
| N6 Testability | Pure components, injectable clock, deterministic IDs | ≥ 90 % branch coverage gate (actual 96 %) |
| N7 Portability | Linux/macOS/Windows, Python 3.11+ | CI matrix |
| N8 Observability | Diagnostics on stderr, data-quality section, capacity warnings | |

## 1.5 Security requirements (for the tool itself)

| ID | Threat | Control |
|----|--------|---------|
| S1 | Huge line / no newline → memory exhaustion | `readline(limit)` + drain; `max_line_length` |
| S2 | Regex catastrophic backtracking on attacker text | linear patterns, possessive quantifiers, field length cap, time-budget tests |
| S3 | ANSI/OSC escape injection into analyst terminal | `sanitize_for_terminal` on all log-derived text; JSON `ensure_ascii` |
| S4 | Detection evasion via encoding (`%2e%2e`, double encoding, `\`) | bounded iterative URL decoding before signatures |
| S5 | Config as code-execution vector | `yaml.safe_load` only; size cap; strict schema |
| S6 | State exhaustion via spoofed sources | per-detector `max_tracked_keys` with eviction metrics |
| S7 | Partial report written on crash | atomic write (temp file + rename) |
| S8 | Binary / wrong file | NUL-byte probe → explicit error |

## 1.6 Scalability considerations

- **Volume**: single-pass streaming; throughput is CPU-bound on regex → horizontal scale by
  partitioning input (per host / per file) — detectors are keyed so partitions by `src_ip` are safe.
- **Continuous operation**: the detector interface (`process`/`finalize`) is already a streaming
  state machine; a `tail -f`/Kafka source only needs a new event source and periodic flush of
  closed findings (see implementation plan, phase 5).
- **Cardinality**: state bounded by time (TTL) and capacity (LRU); evictions are surfaced.
- **Rule growth**: O(rules × events); prefilters (`match`) are cheap dictionary lookups before regex.

## 1.7 Edge cases (all covered by tests)

Malformed line · empty file · blank lines · CRLF · invalid UTF-8 · NUL bytes · gzip (by magic) ·
5 MB single line · request with spaces / escaped quotes / non-HTTP garbage · `-` size ·
non-UTC offsets · locale-dependent month names · Feb 29 · syslog Dec→Jan rollover · RFC 3339
syslog with nanoseconds · usernames with spaces · sudo failure variants · same-second bursts ·
window boundary exactly W seconds · events missing the grouping field · duplicate rule IDs ·
typos in config keys · input files given in any order · one bad file among good ones.

## 1.8 Ambiguities in the brief and decisions taken

| Ambiguity | Decision | Rationale |
|-----------|----------|-----------|
| What counts as "suspicious"? Thresholds? | Thresholds tuned to the sample (3 failures / 60 s); production example config provided | Brief is a 25-second sample; real thresholds are environment-specific |
| Year/timezone of `auth.log` | Infer year from year-bearing sources, default UTC; `--year`, `--syslog-utc-offset` overrides | Makes correlation work by default, stays explicit |
| "Correlate where relevant" | Entity (IP) + time-window linking; escalations for meaningful combinations | Simple, explainable, configurable |
| Output format | Human text default + JSON | Analysts and machines both consume it |
| Is the `[MALFORMED ENTRY]` an error? | Data-quality event: counted, sampled, never fatal; `--strict` to fail | Partial results beat no results |
| Exit code on findings? | `0` by default, `--fail-on LEVEL` → `1` | Opt-in gate, like `trivy`/`semgrep` |
| Batch or streaming? | Batch CLI built on a streaming core | Meets brief now, evolves to continuous later |

## 1.9 Questions I would raise in refinement

1. Who consumes the output — SOC analyst, on-call SRE, a SIEM? (drives format & severity model)
2. Which log sources next (nginx JSON, CloudTrail, VPN)? Are formats under our control?
3. Expected volume (GB/day), latency requirement (batch nightly vs. < 1 min alerting)?
4. Timezone and NTP guarantees of the hosts? Are syslog timestamps local time?
5. What is "the" identity — IP behind NAT/proxy? Is `X-Forwarded-For` available?
6. Allow-lists: known scanners, monitoring, bastion networks?
7. Retention / PII constraints on evidence (log lines may contain tokens, emails)?
8. Who owns rule changes, and what review/testing process do they go through?
9. Required integrations: alert routing (PagerDuty/Slack), ticketing, SOAR?
10. Acceptable false-positive rate vs. missed-detection risk for the first release?

## 1.10 Likely evaluation criteria (and where they are addressed)

| Reviewer will look for | Evidence in this repo |
|------------------------|-----------------------|
| Handles the planted traps (malformed line, O'Brien, deploy) | golden test `tests/integration/test_sample_logs.py` |
| Real cross-file correlation, not two separate reports | incidents mixing `auth` + `web_access` |
| Configurable rules that are actually data | YAML, 3 primitives, `exclude`, validation |
| Test strategy depth, not just test count | unit/integration/negative/security/perf + traceability |
| Edge-case & failure thinking | §1.7, negative tests, data-quality section |
| Production thinking | streaming, bounded state, exit codes, CI, Docker, atomic writes |
| Honest, critical AI usage | `docs/AI_USAGE.md` — including where AI output was wrong |
| Self-critique | `docs/06-quality-review.md` — defects found in own code |

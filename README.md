# Security Log Analyzer

A streaming, rule-driven command-line tool that parses web-server and Linux auth logs,
detects suspicious activity using **configurable YAML rules**, and **correlates findings
across log sources** into prioritized, actionable incidents.

```text
 #1 [CRITICAL] Account takeover following credential attack  (INC-aa959ea9d7, confidence: high)
     When:       2025-07-03 10:00:03 -> 10:00:07 UTC
     Entities:   src_ip=10.0.0.50  user=admin
     Sources:    auth, web_access
     Kill chain: Credential Access -> Initial Access
```

> **Reviewers, start here:** [threat analysis of the sample logs](docs/02-threat-analysis.md) →
> [architecture](docs/03-architecture.md) → [test strategy](docs/04-test-strategy.md) →
> [QE self-review: defects I found in my own code](docs/06-quality-review.md) →
> [cost & scalability review](docs/07-cost-and-scalability.md) →
> [AI usage](docs/AI_USAGE.md).

---

## Highlights

- **Correlation, not just detection.** SSH and web brute force from `10.0.0.50` in the same seconds
  with success on both become **one critical incident**, not five alerts.
- **Rules are data.** 14 detections built from 3 generic primitives (`threshold`, `signature`,
  `sequence`). Tune, allow-list or add rules without touching code; strict schema validation
  catches typos.
- **Handles the traps.** The malformed line is reported, not fatal; `O'Brien` is not SQL injection;
  `deploy`'s routine `sudo systemctl` is not flagged; URLs with raw spaces parse correctly;
  the year-less syslog timeline is aligned with the web log automatically.
- **Built for volume.** End-to-end streaming (`heapq.merge` over generators), TTL + LRU bounded
  state, rules routed by event type: ~48k events/s per core, **6 MB → 10 MB peak memory for
  75k → 300k lines**. Cost drivers and a scaling roadmap to billions of events/day:
  [docs/07-cost-and-scalability.md](docs/07-cost-and-scalability.md).
- **Hardened against its own input.** Bounded line reads, ReDoS budgets, terminal-escape
  sanitization, encoded-payload normalization, `yaml.safe_load`, fuzzing with Hypothesis.
- **Tested like a product.** 346 tests (unit, integration, negative, security) + perf suite,
  96 % branch coverage, `mypy --strict`, ruff, CI on Linux and Windows × Python 3.11–3.13.

## Quick start

Requires Python 3.11+.

```bash
git clone <this-repo> && cd Elisity-Log-Analyzer
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

log-analyzer examples/logs/webserver.log examples/logs/auth.log
```

With [uv](https://docs.astral.sh/uv/): `uv venv && uv pip install -e ".[dev]"`.
With Docker: `docker build -t log-analyzer . && docker run --rm -v "$PWD/examples/logs:/logs:ro" log-analyzer /logs/webserver.log /logs/auth.log`

## Usage

```text
log-analyzer [options] FILE [FILE ...]
```

| Option | Purpose |
|--------|---------|
| `-f, --format text\|json` | Human report (default) or machine-readable JSON (`schema_version` 1.0) |
| `-o, --output PATH` | Write report atomically to a file |
| `-c, --config PATH` | Use a custom rule file instead of the built-in rules |
| `--min-severity LEVEL` | Hide results below `info\|low\|medium\|high\|critical` |
| `--fail-on LEVEL` | Exit `1` if any result ≥ LEVEL (CI / automation gate) |
| `--type FORMAT` | Force `web_access` or `auth_syslog` instead of auto-detection |
| `--year YYYY`, `--syslog-utc-offset +HH:MM` | Override syslog year / timezone (default: inferred / UTC) |
| `--disable-rule ID` | Disable a rule for this run (repeatable) |
| `--strict` | Exit `3` on any data-quality problem (malformed lines, failed files) |
| `--list-rules`, `--validate-config` | Inspect / validate rules and exit |
| `-v` / `-vv` / `-q` | Diagnostics on stderr (report stays clean on stdout) |

```bash
# Machine-readable output for a SIEM or jq
log-analyzer webserver.log auth.log -f json | jq '.incidents[] | {title, severity}'

# Gate a pipeline: non-zero exit on anything high or worse
log-analyzer /var/log/nginx/access.log* /var/log/auth.log* --fail-on high -q

# Rotated logs are fine (gzip detected by magic bytes)
log-analyzer access.log.2.gz auth.log.1

# Only the most important results
log-analyzer webserver.log auth.log --min-severity high
```

**Exit codes:** `0` completed · `1` findings ≥ `--fail-on` · `2` usage/config error ·
`3` no usable input or `--strict` violation · `130` interrupted.

## Sample output

Full outputs from the provided logs: [`examples/sample-report.txt`](examples/sample-report.txt),
[`examples/sample-report.json`](examples/sample-report.json). Summary:

| # | Severity | Incident / finding | Entity | Sources |
|---|----------|--------------------|--------|---------|
| 1 | CRITICAL | Account takeover following credential attack (SSH + web brute force, both succeeded) | 10.0.0.50 / admin | auth + web |
| 2 | HIGH | Multi-vector attack: SSH user enumeration + admin probing + path traversal | 203.0.113.5 | auth + web |
| 3 | MEDIUM | Reconnaissance / vulnerability scanning (`/phpmyadmin`, `/.env`, …) | 172.16.0.20 | web |
| 4 | MEDIUM | Automated API abuse: 5 POSTs in 2 s, 4 accepted before HTTP 429 | 10.0.0.99 | web |
| – | HIGH | SQL injection (`UNION SELECT`, `DROP TABLE`) — returned **200**, verify | 10.0.0.88 | web |
| – | HIGH | `sudo cat /etc/shadow` | johndoe | auth |

Data quality: `webserver.log` line 26 (`[MALFORMED ENTRY - system restart`) reported and skipped.

## Architecture

```
files ─► bounded reader ─► format sniffing ─► parser ─► LogEvent ─┐
                                                                    ├─► heapq.merge (time order)
files ─► bounded reader ─► format sniffing ─► parser ─► LogEvent ─┘         │
                                                                       detectors (YAML rules)
                                                                              │ findings
                                                                    correlation engine
                                                                              │ incidents
                                                                 text / JSON renderer ─► stdout | file
```

| Package | Role |
|---------|------|
| `ingest.py` | bounded line reading, gzip, binary refusal |
| `parsers/` | `web_access` (CLF/Combined), `auth_syslog` (BSD + RFC 3339; sshd, sudo) |
| `detectors/` | matching DSL + `threshold`, `signature`, `sequence` |
| `correlation/` | entity/time union-find, escalation rules, kill chain |
| `pipeline.py` | orchestration, year inference, fault isolation, data quality |
| `reporting/` | text and JSON renderers |

Details, trade-offs and the Python vs. Go vs. Java comparison: [docs/03-architecture.md](docs/03-architecture.md).
Decisions: [docs/adr/](docs/adr/).

## Configuration

Rules live in YAML ([built-in set](src/log_analyzer/rules/default_rules.yaml),
[production-style example](configs/production.example.yaml)):

```yaml
- id: AUTH-003
  title: SSH login succeeded after repeated failures
  type: sequence
  severity: critical
  confidence: high
  tags: [account-compromise, brute-force]
  mitre: {tactic: Initial Access, technique: T1078}
  recommendation: Treat the account as compromised ...
  params:
    match: {action: ssh_login}
    failure: {outcome: failure}
    success: {outcome: success}
    group_by: [src_ip]
    window_seconds: 300
    min_failures: 3
```

- **Operators:** `eq` (scalar shorthand), `ne`, `in`, `not_in`, `regex`, `iregex`,
  `gt/gte/lt/lte`, `exists`, `cidr`.
- **Allow-listing:** `exclude: [ {src_ip: {cidr: [10.99.0.0/24]}} ]`.
- **Correlation:** `entity_fields`, `window_seconds`, `min_findings`, and `escalations`
  (`require_tags`, `min_source_types`, `severity` floor, `severity_bump`, `confidence_bump`).
- **Safety settings:** `max_line_length`, `max_field_length`, `max_tracked_keys`, `max_evidence_per_finding`.

Validate before deploying: `log-analyzer --config my-rules.yaml --validate-config`.
All problems are reported at once with their location; unknown keys are errors.

## Testing

```bash
pytest                         # 346 tests: unit, integration, negative, security (~4 s)
pytest --cov                   # branch coverage (gate: 90 %, current: 96 %)
pytest -m perf -s              # throughput, memory scaling, cardinality flood (~50 s)
ruff check src tests && ruff format --check src tests && mypy
```

The golden test [`tests/integration/test_sample_logs.py`](tests/integration/test_sample_logs.py)
encodes the manual threat analysis: every expected finding must fire **and** every benign
entity must stay silent. Strategy, risk matrix and traceability: [docs/04-test-strategy.md](docs/04-test-strategy.md).

## Assumptions & known limitations

- Syslog timestamps are assumed UTC and the year is inferred from year-bearing logs (override with flags).
- Input files are assumed individually time-ordered (true for append-only logs); no reorder buffer yet.
- Default thresholds are tuned to the 25-second sample; see `configs/production.example.yaml` for realistic values.
- Findings are produced at the end of a run (batch). The core is streaming; continuous mode is on the roadmap.
- Distributed low-and-slow attacks across many IPs are below per-IP thresholds by design.

## Future improvements

Incremental offsets for scheduled runs · continuous mode (tail/Kafka) with window-close flushing and checkpoints · bounded reorder buffer ·
Sigma rule import · SARIF/CEF/webhook outputs · GeoIP/ASN/threat-intel enrichment ·
Prometheus metrics · precision/recall harness on a labelled corpus · per-rule YAML test cases ·
RE2/Go hot path if > 50k events/s/core is required. Full plan: [docs/05-implementation-plan.md](docs/05-implementation-plan.md).

## Repository layout

```
src/log_analyzer/   package (cli, pipeline, config, models, ingest, parsers/, detectors/, correlation/, reporting/, rules/)
tests/              unit/ integration/ security/ performance/ fixtures/
configs/            example rule files
docs/               requirements, threat analysis, architecture, test strategy, plan, QE review, ADRs, AI usage
examples/           sample logs and generated reports
```

## AI usage

This project was built in collaboration with an AI coding assistant (Claude). How it was used,
which decisions were human-driven, and where AI-generated code was wrong and caught by tests:
[docs/AI_USAGE.md](docs/AI_USAGE.md). The full conversation transcript is in
[`docs/ai-transcript/`](docs/ai-transcript/).

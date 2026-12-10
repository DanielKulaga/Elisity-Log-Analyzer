# 6. Quality Engineering Review (self-review)

Performed after the first complete, green implementation, wearing a "find what's wrong with
this" hat. Every defect below was **real**, found by tests or by review — not hypothetical.
Each now has a regression test.

## 6.1 Defects found and fixed

| ID | Defect | How found | Impact | Fix | Regression test |
|----|--------|-----------|--------|-----|-----------------|
| D1 | `GzipFile(fileobj=…)` did not close the underlying file → **fd leak** per rotated `.gz` input | CLI test (`ResourceWarning` promoted to error by `filterwarnings=error`) | Long runs over many rotated logs exhaust file descriptors | `gzip.open(path)` owns the handle | `test_gzip_input`, `test_reads_gzip_transparently` |
| D2 | `group_by: []` accepted → every event of a rule merged into **one bucket** | Parametrized validation test | Silent detection logic change from a config edit | `string_list` rejects empty unless `allow_empty` | `test_param_validation[...non-empty strings]` |
| D3 | **Memory grew linearly with input** (82 MB → 285 MB for 4× lines): per-key state expired only when the same key recurred; one-off IPs stayed until the 100 k LRU cap | Perf suite (`test_memory_is_bounded…`) | OOM on continuous high-cardinality traffic | TTL expiry in `BoundedStateStore`; LRU order == time order → amortized O(1) | perf test, `test_ttl_*`, `test_detector_memory_tracks_active_window_not_history` |
| D4 | CLF regex `(?:[^"\\]\|\\.)*` pushed a **backtracking frame per character** → ~2 MB transient per truncated 8 KB line | Security test measuring memory overhead of a 5 MB line; tracemalloc bisection | Memory amplification by crafted lines (bounded, but 250×) | Possessive quantifiers `*+` (Python ≥ 3.11) | `test_huge_single_line_is_bounded_and_reported` |
| D5 | Signature findings without a source IP use an `unknown` placeholder; correlation **linked unrelated findings on the shared `unknown` value** | Code review of correlation inputs | Fabricated incidents merging unrelated actors | `Finding.entity_values` excludes the placeholder | `test_unknown_placeholder_entity_never_links_findings` |
| D6 | Kill chain printed in canonical ATT&CK order → "Initial Access → Credential Access" for a brute force that *ended* in a login (reads backwards) | Reading the first real report | Misleading narrative for responders | Order tactics by when their first finding *fired* | `TestKillChain` |
| D7 | Test design error: expected a one-line 5 MB garbage file to be "truncated + malformed"; the correct behaviour is "unrecognized format" | Failing test | — (test bug, not code bug) | Split into two tests with correct expectations | both huge-line tests |

## 6.2 Remaining failure modes (accepted, documented)

| Failure mode | Effect | Mitigation today | Next step |
|--------------|--------|------------------|-----------|
| Input file not time-ordered | Window counts slightly off; `heapq.merge` assumes sorted streams | Log files are append-ordered in practice | Bounded reorder buffer |
| Year inference across a year boundary between files | Auth events placed in wrong year | `--year`; Dec→Jan rollover inside a file handled | Infer per-file from mtime |
| Syslog timezone wrong | Cross-file correlation misses | `--syslog-utc-offset`; default UTC; documented | Read TZ from host inventory |
| NAT/proxy: many users behind one IP | False brute-force attribution | Allow-list via `exclude` + `cidr` | `X-Forwarded-For` field, user-level keys |
| Distributed attacks (many IPs, low rate) | Below per-IP thresholds | Not detected | Global/per-user rules (supported by `group_by: [user]`) |
| Capacity eviction under flood | Detection degrades | Reported as `[CAPACITY]` warning | Metrics/alerting on evictions |
| Findings emitted at end of run only | Not real-time | Batch is the brief | Window-close flushing (phase 5) |

## 6.3 Missing tests (honest list)

- No labelled-corpus precision/recall measurement — detection quality is asserted on the sample and on crafted variants only.
- Windows-specific paths in output are exercised (dev machine is Windows) but the CI Linux leg is what covers POSIX paths.
- No mutation testing yet (`mutmut`) — would quantify how many assertions are actually load-bearing.
- No test for > 2 GB files (perf suite stops at 300 k lines for CI time reasons; memory scaling is the proxy).

## 6.4 Operational risks

- **Rule changes are the riskiest deploys** — mitigated by `--validate-config` in CI and the
  strict schema; a per-rule test format (YAML sample lines + expected result) is the next step.
- **Exit-code semantics** are part of the API; changing them breaks pipelines → documented and tested.
- **Evidence contains raw log lines** — may include tokens/PII; output must be handled with the
  same classification as the logs.

## 6.5 Scalability risks

- Single process, single core: ~48 k events/s (see [07](07-cost-and-scalability.md)). Horizontal scaling needs partitioning by entity
  (`src_ip`) — correct for all default rules because every rule groups by `src_ip` or `user`.
- Regex cost grows with rule count; the `match` prefilter keeps most events away from regexes.
- Correlation is in-memory over findings (small); fine for batch, needs windowed flushing for streaming.

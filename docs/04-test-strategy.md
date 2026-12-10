# 4. Test Strategy

## 4.1 Goals and risk-based focus

A security analyzer fails in two expensive ways: **missed detections** (false negatives — the
attack goes unnoticed) and **noise** (false positives — analysts stop trusting it). A third,
specific to this domain: the **analyzer is attacked through its own input**. Test effort is
weighted accordingly:

| Risk | Impact | Likelihood | Test emphasis |
|------|--------|------------|---------------|
| Missed detection of known patterns | High | Medium | golden acceptance test, detector boundary tests, evasion variants |
| False positives on benign look-alikes | High (trust) | High | explicit must-not-fire assertions (O'Brien, deploy, normal traffic) |
| Crash on unexpected input | High | High | fuzzing, malformed/corrupt/binary/huge inputs |
| Analyzer DoS / injection | High | Medium | ReDoS time budgets, terminal escape sanitization, config abuse |
| Wrong correlation (timeline misalignment) | High | Medium | year inference, TZ offsets, file-order independence |
| Silent config mistakes | Medium | High | schema tests for every error path, unknown-key rejection |
| Memory/throughput regression at scale | Medium | Medium | perf suite with relative budgets |

## 4.2 Test pyramid (as built)

| Layer | Location | Count | Runtime |
|-------|----------|-------|---------|
| Unit | `tests/unit/` | 248 | < 2 s |
| Integration / E2E / negative | `tests/integration/` | 51 | < 2 s |
| Security (fuzzing, adversarial) | `tests/security/` | 31 | ~1 s |
| Performance (opt-in `-m perf`) | `tests/performance/` | 4 | ~50 s |

Branch coverage **96 %** with a **90 % CI gate**. Coverage is a floor, not the goal: the
golden test and must-not-fire assertions are what actually guard detection quality.

## 4.3 Techniques used

- **Boundary-value analysis** — every threshold tested at N-1 / N, every window at exactly W s,
  HTTP status 399/400, Feb 29 leap/non-leap.
- **Equivalence partitioning** — request shapes (normal, spaces, escaped quotes, garbage),
  sudo message variants, header styles.
- **Decision tables** — escalation rules (tags × source count × floor vs bump).
- **Property-based testing (Hypothesis)** — "for any string, parsers raise only `ParseError`".
- **Golden / acceptance test** — the threat analysis table encoded as assertions, both directions.
- **Metamorphic testing** — input file order must not change incident IDs.
- **Fault injection** — monkeypatched crashing detector; corrupt gzip; unwritable output path.
- **Regression tests** for every defect found (see `06-quality-review.md`).

## 4.4 Unit tests (what each suite proves)

| Area | Key cases |
|------|-----------|
| Web parser | all CLF fields; combined format; status→outcome boundary; `-` size; TZ normalization; IPv6; **spaces in URL**; escaped quotes; non-HTTP request kept & flagged; malformed lines; invalid dates; locale-independent months |
| Auth parser | failed/accepted/invalid-user; usernames with spaces; preauth close; sudo success/failure/ENV; RFC 3339 + nanoseconds; UTC offset; Dec→Jan rollover; unknown programs = generic, not malformed |
| Ingest | CRLF, invalid UTF-8, oversized line truncated + next line intact, exact-limit line, gzip by magic, missing/dir/binary/corrupt gzip |
| Format detection | sample files; malformed first line; empty/unknown; below-ratio |
| Matching DSL | every operator incl. type-strictness (`"500"` ≠ 500), CIDR v4/v6, AND semantics, excludes, every invalid spec |
| Detectors | thresholds, windows, burst folding, key isolation, distinct counting + expiry, composite keys, sequence reset, success always in evidence, TTL expiry, LRU eviction, param validation |
| Correlation | linking, gaps, transitive chains, entity config, min_findings, determinism, escalation precedence/floors/caps, **unknown placeholder never links**, kill-chain ordering |
| Config | built-ins valid & documented; example configs valid; ~25 invalid variants each with located message; all problems at once; missing/invalid/non-UTF-8 files |
| Reporting | JSON schema keys, severity filter, determinism; text sections, malformed line surfaced, empty report, verbose mode |

## 4.5 Integration tests

- **Golden sample**: exact set of 15 (rule, entity) findings; 11 benign entities never flagged;
  takeover incident is #1, critical, spans both sources; 203.0.113.5 multi-vector incident;
  4 incidents + 2 standalone; year inferred; malformed line at L26 reported.
- **Multi-file**: order independence; single file; gzip + plain mix; one missing file among good ones.
- **CLI contract**: stdout purity for JSON (logs on stderr), `--fail-on` gate, `--min-severity`,
  atomic `--output`, `--year`/`--syslog-utc-offset`, `--type` forcing, `--list-rules`,
  `--validate-config`, `python -m log_analyzer`.
- **Failure scenarios / negative**: no args, missing file, directory, unknown format, empty file,
  `--strict`, invalid config (all errors reported), unknown `--disable-rule`, invalid arguments,
  unwritable output, crashing rule isolated.

## 4.6 Security tests

| Attack on the analyzer | Test |
|------------------------|------|
| Crash via crafted line | Hypothesis: 800+ random lines per run against both parsers; arbitrary request bodies inside valid CLF |
| ReDoS | 5 pathological requests + pathological sudo command, each < 2 s through the full rule set |
| Memory exhaustion | 5 MB single line: truncated, next line still parsed, memory overhead < 1 MB vs. control |
| NUL bytes mid-file | parsed around, counted as malformed |
| Terminal injection | ANSI/OSC payload in a request → no raw ESC/BEL in text output; escaped in JSON |
| Evasion | 5 traversal encodings (incl. double-encoding, backslash) and 5 SQLi variants detected |
| False positives | 5 SQLi look-alikes (`O'Brien`, `union station`, `it's`…) not flagged |
| Config as attack vector | `!!python/object/apply` rejected; oversized config rejected |

## 4.7 Performance tests (`pytest -m perf -s`)

| Test | Budget | Measured |
|------|--------|----------|
| Throughput, 300 k mixed lines | > 10 k events/s | ~38 k events/s |
| Memory scaling 75 k → 300 k lines | peak ratio < 2.5× | 7.0 → 10.8 MB (1.5×) |
| Cardinality flood (100 k distinct IPs, cap 1 000) | evictions reported | yes |
| 20 files × 5 k lines merge | < 60 s | ~3 s |

Budgets are deliberately loose to survive noisy CI runners; they catch order-of-magnitude
regressions (an O(n²) or an accumulating list), which is what actually happened once — see
QE review D3.

## 4.8 Example (pytest)

```python
@pytest.mark.parametrize("query", ["q=O'Brien", "q=union+station", "q=it's"])
def test_sqli_benign_lookalikes_not_flagged(write_log, query):
    path = write_log("s.log", f"{WEB_PREFIX}GET /search?{query} HTTP/1.1{WEB_SUFFIX}\n")
    rule_ids = {f.rule.rule_id for f in Analyzer(load_config()).run([path]).all_findings}
    assert "WEB-003" not in rule_ids

@settings(max_examples=400, deadline=None)
@given(st.text(max_size=400))
def test_auth_parser_only_ever_raises_parse_error(line):
    try:
        AuthSyslogParser(CONTEXT).parse(line, source_file="f", line_number=1)
    except ParseError:
        pass
```

## 4.9 Traceability (requirement → tests)

| Req | Tests |
|-----|-------|
| E2 multiple files | `test_file_order_does_not_change_results`, `test_many_files_merge`, `test_gzip_input` |
| E3 / I4 parsing | `test_web_parser.py`, `test_auth_parser.py`, `test_unencoded_spaces_in_target_from_sample` |
| E4 configurable | `test_config.py`, `test_disable_rule_at_runtime`, `test_example_configs_in_repo_are_valid` |
| E6 correlation | `test_account_takeover_is_top_critical_cross_source_incident`, `test_correlation.py` |
| I1 malformed | `test_malformed_line_reported_not_fatal`, `test_strict_fails_on_malformed_lines` |
| I2 / I3 traps | `test_no_false_positives_for_benign_activity[...]` |
| I5 year/TZ | `test_syslog_year_inferred_so_timelines_align`, `test_explicit_year_and_offset` |
| N2 memory | `test_memory_is_bounded_by_state_not_input_size`, `test_huge_single_line_is_bounded_and_reported` |
| S1–S8 | `tests/security/` |

## 4.10 What is *not* tested (and why)

- Real multi-GB production logs — synthetic generator approximates the mix; real data needed for threshold tuning.
- Detection efficacy (precision/recall) against a labelled corpus — would need a dataset (e.g. replayed attack traffic); listed in the roadmap.
- Docker image and CI workflow are exercised by CI itself, not by pytest.
- Out-of-order input files — documented limitation (ADR 0003), no reorder buffer yet.

## 4.11 How to run

```bash
pytest                       # unit + integration + security, coverage gate via --cov
pytest --cov                 # with coverage report
pytest -m perf -s            # performance suite with printed numbers
pytest tests/security -v     # adversarial suite only
ruff check src tests && ruff format --check src tests && mypy
```

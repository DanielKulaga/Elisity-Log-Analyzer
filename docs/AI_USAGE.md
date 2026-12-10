# AI Usage

This solution was built in a single working session with **Claude (Anthropic) running as a coding
agent in Claude Code**, with file-system and shell access to this repository. The raw, unedited
conversation is exported to [`docs/ai-transcript/`](ai-transcript/); this document is the
curated account: what was delegated, what was decided, and where the AI was wrong.

> This log describes what actually happened in the session. It is not a reconstructed or
> "idealised" dialogue — the transcript is the source of truth and can be checked against it.

## 1. How I framed the collaboration

I did not ask for "a log analyzer". The opening prompt set a role (principal engineer / security
engineer / SDET), pasted the full assessment, and asked for twelve deliverables in a fixed order —
**requirements analysis and threat analysis *before* architecture, and architecture before code**,
followed by a test strategy, a self-review of the finished code, and a critical review of the
submission. The point of that ordering was to force reasoning to precede generation, and to make
the AI critique its own output rather than just produce it.

I interrupted the session twice to re-scope (once to restate the brief cleanly, once to reject a
planning-mode detour and keep building on the code already written).

## 2. Problem exploration (before any code)

The threat analysis of the sample logs was done first and drove the design. The things it surfaced
that a "just write the parser" approach would miss:

| Observation from the logs | Design consequence |
|---------------------------|--------------------|
| SQLi request lines contain **raw spaces** (`' UNION SELECT * FROM users--`) | Request regex anchors on the trailing `HTTP/x.y`, not on whitespace splitting |
| `auth.log` has **no year and no timezone** | Year inference from year-bearing sources + `--year` / `--syslog-utc-offset` — otherwise cross-file correlation silently fails |
| `O'Brien` next to real SQLi; `deploy` sudo next to `cat /etc/shadow` | Planted false-positive traps → explicit *must-not-fire* tests; no bare-apostrophe SQLi rule |
| 10.0.0.50 attacks SSH and `/login` **in the same seconds**, succeeds on both | Correlation unit = incident per entity/time window, escalated to critical on success |
| 4 × `200` before the `429` from 10.0.0.99 | Report what was *accepted* before throttling, not just the 429 |
| `[preauth]` close on the port that had *already authenticated* | Flagged for the analyst in the threat analysis, deliberately not automated (would be overfitting) |

## 3. Architecture discussions and trade-offs

Decisions were made by weighing alternatives explicitly (recorded as ADRs):

- **Rules as data with three generic primitives** (`threshold`, `signature`, `sequence`) instead
  of one hard-coded detector per attack, or full Sigma support. Accepted limitation: no OR inside
  a rule. → [ADR 0002](adr/0002-rules-as-data-three-primitives.md)
- **Correlate findings, not raw events** — scales with signal not volume, and escalation rules read
  like analyst reasoning. Rejected `user` as a default correlation entity because `root` would merge
  unrelated attackers. → [ADR 0004](adr/0004-correlate-findings-not-events.md)
- **Python over Go/Java** — chosen because this assessment grades test depth and readability; the
  doc states plainly that Go would be the better choice for a high-volume production service.
  → [ADR 0001](adr/0001-python-and-minimal-dependencies.md)
- **Streaming k-way merge** so windows work across files without loading them.
  → [ADR 0003](adr/0003-streaming-merge-and-bounded-state.md)
- `argparse` over Click/Typer, YAML over JSON/TOML, regex over parser generators — each with the
  counter-argument written down in [docs/03-architecture.md](03-architecture.md).

## 4. Testing strategy decisions

- Encode the manual threat analysis as a **golden test in both directions** — every expected
  finding fires *and* every benign entity stays silent.
- Treat the analyzer as an attack surface: **fuzzing (Hypothesis), ReDoS time budgets, terminal
  escape injection, encoding evasion, YAML object-construction** tests.
- `filterwarnings = error` in pytest so resource leaks fail tests instead of scrolling past.
- Performance tests with **relative** budgets (memory at 4× input must be < 2.5× peak) rather than
  absolute numbers, so they catch complexity regressions without being flaky on CI runners.

## 5. Where the AI was wrong — and how it was caught

This is the most useful part of the log. All of the following were bugs in **AI-generated code**,
caught by the **tests designed in the same session** — not by manual reading:

| # | AI-introduced defect | Caught by |
|---|----------------------|-----------|
| 1 | `gzip.GzipFile(fileobj=…)` leaked the underlying file descriptor | CLI test; `ResourceWarning` escalated to error |
| 2 | Empty `group_by: []` silently accepted (would merge all events into one bucket) | parametrized config-validation test |
| 3 | **Memory grew linearly with input** (82 MB → 285 MB): detector state only expired when the same IP reappeared | performance suite |
| 4 | Regex alternation inside `*` allocated a backtracking frame per character (~2 MB per truncated line) | security test measuring memory overhead; isolated with `tracemalloc` bisection |
| 5 | `unknown` placeholder entity would have linked unrelated findings into fake incidents | self-review of correlation inputs |
| 6 | Kill chain printed in canonical ATT&CK order, reading backwards for brute force → login | reading the first real report |
| 7 | One test asserted the wrong expected behaviour (a test bug, not a code bug) | analysis of the failure before "fixing" code |

Two lessons I take from this:

1. **The AI was most useful when it was made to verify, not just to write.** Defects 3 and 4 are
   exactly the kind that look fine in review and pass functional tests; they were only found
   because the test strategy included performance and adversarial memory assertions.
2. **A failing test is not automatically a code bug.** In #7 the right move was to correct the
   test's expectation, and the log says so explicitly instead of bending the implementation.

Details for each defect, with the regression test that now guards it:
[docs/06-quality-review.md](06-quality-review.md).

## 6. What I verified myself

- Ran the full suite, lint (`ruff`), type checking (`mypy --strict`) and the perf suite locally.
- Ran the CLI on the sample logs and checked every incident against my own reading of the logs
  ([docs/02-threat-analysis.md](02-threat-analysis.md)).
- Reviewed default rule regexes for false positives and catastrophic backtracking.

## 7. Candidate notes

<!-- Add your own reflections here before submitting: what you would have done differently,
     which AI suggestions you pushed back on, and what you'd want to discuss in the interview. -->

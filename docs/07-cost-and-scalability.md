# 07 — Cost and scalability review

Target: millions of log entries per day, several log sources, continuous ingestion, cloud or
on-premise deployment. This review is grounded in measurements of this code, not general advice.
Every number below comes from the benchmark described in §1 unless it is marked as an estimate.

## TL;DR

- **Compute is not the cost problem below ~1 billion events/day.** One core processes ~50k
  events/s; 100M events/day needs about 35 CPU-minutes per day.
- **The real cost drivers are, in order:** (1) re-reading the same data on every scheduled run,
  (2) log storage and retention, (3) shipping raw logs across networks, (4) memory headroom for
  attack-time state. Re-reading is the only one the tool causes itself, and fixing it
  (incremental offsets) is the highest-value next change.
- **Three cheap optimizations were applied and measured** without changing a single finding:
  +16% throughput overall and 4.2× less memory per event held in a detection window.
- **One process scales to roughly 1B events/day at average load.** Beyond that, or for peaks above
  ~50k events/s, partition by source IP across workers. The design already supports this, because
  correlation works on findings, not events (ADR 0004).

## 1. Method and measured baseline

Benchmark: 300k synthetic web lines plus 100k auth lines (400k events, mixed brute force, scans,
benign traffic), all 14 default rules, best of 3 runs, CPython 3.14 on one core of a developer
laptop. A fingerprint of every finding (id, event count, details, evidence lines) is compared
before and after each change. It must not change.

| Version | Events/s | Peak memory (400k events) | Window memory per held event | Findings fingerprint |
|---|---|---|---|---|
| Baseline (`bb1ebc4`) | 43,100 | 18.0 MB | 955 B | `9e610645428d` |
| + action-indexed routing | 49,000 | 18.0 MB | 955 B | identical |
| + URL-decoding fast path | 50,000 | 18.0 MB | 955 B | identical |
| + slim window state | **51,000** | **15.4 MB** | **226 B** | identical |

The CI perf suite (`pytest -m perf`, 300k web lines) moved from 38k to **48k events/s**, and peak
memory from 7.0 / 10.8 MB to **5.9 / 9.7 MB** at 75k / 300k lines.

### Where the time goes (profile after the changes)

| Stage | Share of runtime |
|---|---|
| Rule evaluation (`_dispatch` → detectors → matchers) | ~75% |
| Reading, parsing, k-way merge | ~24% |
| Correlation, report building | < 1% |

Within rule evaluation, the cost is Python call overhead per condition (~1.5 µs per field
check: `FieldCondition.__call__` → `LogEvent.get` → predicate → normalize), not regex work.

### Where the memory goes

```
memory ≈ fixed (~5 MB: interpreter, compiled rules, buffers)
       + Σ over stateful rules [ matching events/s × window_seconds × 226 B ]   ← window contents
       + Σ over stateful rules [ active keys × ~1.2 KB ]                         ← per-source state
```

- Memory does **not** grow with input size (streaming + TTL expiry, ADR 0003).
- It grows with **event rate × window length**. Example: a rule with a 300 s window that matches
  every request, at 11.6k requests/s (the 10× peak of 100M/day), holds 3.5M events: **~790 MB
  now, ~3.3 GB before the slim-state change.**
- **Worst case under attack:** a spoofed-source flood fills every stateful rule (8 of 14) to its
  `max_tracked_keys` cap of 100k: 8 × 100k × 1.2 KB ≈ **1 GB**. Size containers for this, or lower
  the cap (evictions are counted and reported, so the trade-off is visible).

## 2. Design decisions: cost and scale verdicts

| Decision | CPU | Memory | Storage / network | Verdict |
|---|---|---|---|---|
| **Streaming generators + `heapq.merge`** (no full-file loading) | O(N log F) for F files | O(F) buffers + state | none | **Keep.** Loading files whole would cost memory ∝ input (24 MB here, GBs in production) for no gain. |
| **TTL + LRU bounded state** | amortized O(1) per event | bounded, see §1 | none | **Keep.** Turned memory from linear to flat (ADR 0003). |
| **Every event offered to every rule** | ~half of all rule checks were for impossible matches | none | none | **Changed** → action-indexed routing (§3). |
| **Iterative URL decoding on every request** | 3% of runtime | none | none | **Changed** → fast path (§3). |
| **Full `LogEvent` kept in detection windows** | none | 955 B per held event | none | **Changed** → `EventSummary` (§3). |
| **Gzip read natively** (`ingest.py`) | +~20% CPU vs plain text (estimate) | none | **9.4× smaller** web logs, 8.7× auth (measured) | **Keep.** Logs stay compressed at rest; disk is the bigger cost than CPU. |
| **Single process, single thread** | one core | one heap | none | **Fine to ~1B/day average.** Peak-bound beyond ~50k events/s → §4. |
| **Batch mode: whole files read each run** | **repeats work every run** | flat | re-reads from storage | **Main gap.** See §2.1. Not built yet. |
| **Findings emitted at end of run** | none | findings held until end | small | Acceptable in batch; continuous mode must flush when a window closes. |
| **Correlation on findings, not events** | O(F log F) on findings | ∝ findings | findings are ~175× fewer than events in the benchmark, far fewer on real traffic | **Keep.** It is the only global step, and it is cheap; this is what makes partitioning possible. |
| **Raw line kept as evidence** | none | ≤ 10 lines per finding | reports are small | **Keep, with a retention rule:** evidence copies raw log content (IPs, usernames, URLs with query strings) and must follow the log's data classification. |
| **YAML rules, compiled once** | zero per event | small | none | **Keep.** No per-event config cost; hot reload is a future feature. |

### 2.1 Re-reading is the biggest avoidable cost

If the CLI runs every 15 minutes over the current day's file, run *k* reads everything written
since midnight. Over a day that is 96 runs reading on average half a day each: **≈ 48× the daily
volume**. At 100M events/day that is ~28 CPU-hours/day instead of ~35 CPU-minutes, and the same
multiple in storage reads. Incremental processing (remember the file identity and byte offset,
continue from there) removes this. Rotated `.gz` files are processed once.

## 3. Optimizations applied

All three keep the output identical (same fingerprint, golden sample test unchanged) and are
covered by `tests/unit/test_performance_optimizations.py`.

1. **Action-indexed rule routing** (`pipeline.DetectorRouter`, `Matcher.allowed_values`).
   Each rule's `match` block already says which `action` values it accepts (`eq` / `in`). The
   router derives that set at load time and offers each event only to rules that could match.
   Rules with no `action` condition still see everything. A test checks across all default rules
   that routing never skips a rule whose selector would accept the event.
   *Result:* +14%. Smaller than hoped, because a non-matching rule failed on its first condition
   anyway; the remaining cost is in rules that *do* match. The bigger win is architectural: with
   routing, web rules never see auth events, which makes per-source parallelism safe (§4).
2. **URL-decoding fast path** (`textutil.decode_url`). Most request targets contain no `%` or
   `+`, so decoding cannot change them; return early. A Hypothesis test checks fast path ==
   full decoding. *Result:* +2%. Kept because it is three lines.
3. **Slim window state** (`models.EventSummary`). Threshold and sequence windows held complete
   events, including the ~13-entry parsed `attributes` dict that is never read again. Windows now
   hold only what a finding uses (timestamp, source, file, line, raw text, IP, user), sharing the
   same string objects. *Result:* 955 → 226 B per held event (4.2×), which directly sets the
   container memory needed at high event rates.

### Considered and not done (yet)

| Option | Expected gain | Why not now |
|---|---|---|
| Compile each rule into one closure (no per-condition call chain) | 1.5–2× on detection (estimate) | More code and harder-to-read matching for a gain not needed below ~1B/day |
| PyPy | 3–5× on pure-Python code (estimate, unmeasured) | Worth one measurement before any rewrite; changes the deployment image |
| Lazily allocate per-key `deque` / `Counter` | ~2× less per-key memory (estimate) | Only matters in the flood worst case; lowering `max_tracked_keys` is simpler |
| Rewrite the hot path in Go / Rust (RE2) | 10×+ | Only justified at stage 4 (§5) |
| orjson / faster JSON | negligible | Report writing is < 1% of runtime |

## 4. Scalability

### By volume

Assumptions (estimates): peak = 10× average rate; stored line ~250 B for real access logs with
user agent and referer (the samples here average 80–100 B); gzip ratio 9× (measured); 90-day
retention; throughput 48k events/s per core (measured).

| Volume / day | Average rate | 10× peak | CPU per day | Peak cores | Raw / gzip per day | 90-day retention, gzip |
|---|---|---|---|---|---|---|
| hundreds – thousands | < 1/s | < 1/s | < 1 s | – | KB | negligible |
| millions (10M) | 116/s | 1.2k/s | ~3.5 min | 0.03 | 2.5 GB / 0.28 GB | ~25 GB |
| tens of millions (100M) | 1.2k/s | 12k/s | ~35 min | 0.25 | 25 GB / 2.8 GB | ~250 GB |
| 1 billion | 12k/s | 120k/s | ~6 h | **2.5** | 250 GB / 28 GB | ~2.5 TB |
| 10 billion | 120k/s | 1.2M/s | ~58 h | **25** | 2.5 TB / 280 GB | ~25 TB |

What this shows:

- **Up to tens of millions per day, one small container is enough**, with plenty of headroom. The
  bill is dominated by storage, and gzip plus a sensible retention policy cut that by ~9×.
- **At ~1B/day the limit is peak rate, not daily volume**: one Python process tops out near
  50k events/s, so bursts queue up. Buffering (a message bus) absorbs short peaks; sustained peaks
  need more workers.
- **At 10B/day this becomes a distributed system** and Python per-event processing is the wrong
  cost basis.

### Vertical scaling

More CPU speed helps linearly; more cores do not help a single process (GIL). More memory raises
how many sources can be tracked during a flood. Vertical scaling is the right answer up to stage 2.

### Horizontal scaling and parallelism

Correctness constraint: all events for one entity (e.g. one source IP) must reach the same
detector instance in time order, or windows undercount. Options, in order of effort:

1. **Per source type, in separate processes.** Thanks to routing, web rules only see web events
   and auth rules only see auth events. Running one process per source type and correlating the
   combined findings gives the same result. About 2× for two source types; effort S–M.
2. **Per entity, across workers.** Partition the stream by `src_ip` hash (message-bus key).
   Each worker owns its partitions' state. Findings go to a separate topic where one correlator
   joins them. Rules keyed on `user` (privilege escalation) need their own partitioning, or a
   second stage. Effort L.
3. **Stream processor** (Flink, Kafka Streams): keyed state, watermarks for late events,
   checkpointing and rescaling come built in. The YAML rules can be translated into keyed window
   operators. Effort XL; justified only at stage 4.

Splitting a single large file into chunks is **not** safe: windows would be cut at chunk borders.

### Cloud vs on-premise

- Run detection **close to the logs** (sidecar, node agent, or the log host) and ship only
  findings. Findings are orders of magnitude smaller than raw logs, which saves network egress and
  central storage, often the largest cloud line items.
- Batch runs (stages 0–1) fit spot / preemptible capacity or a cron job on an existing host;
  incremental offsets make a killed run cheap to resume.
- Continuous mode (stage 2+) needs a small always-on service; size memory for the flood
  worst case (§1), not the average.
- Logs go to the cheapest storage tier the retention policy allows: hot for days, compressed
  object storage or archive after that. Detection never needs old logs, only replay does.

## 5. Scaling maturity roadmap

| Stage | Volume | Recommended architecture | Move on when |
|---|---|---|---|
| **0 — Ad hoc** | hundreds – thousands / day | Current CLI, run by hand over files (incl. `.gz`) | People rely on the output daily |
| **1 — Scheduled batch** | up to ~10M / day | Same CLI as a cron job / Kubernetes CronJob over rotated logs; **incremental offsets** so each line is read once; JSON output to a SIEM or ticket queue; one small container (≤ 0.5 vCPU, 512 MB) | Detection delay of one batch interval becomes unacceptable |
| **2 — Continuous single agent** | 10M – 100M / day | Long-running agent tailing files / journald; findings flushed when a window closes; checkpointed state so restarts lose nothing; metrics (events/s, lag, evictions); 1 vCPU, 1–2 GB sized for floods | Sustained peaks approach ~50k events/s, or one host can't see all sources |
| **3 — Partitioned workers** | 100M – 1B / day | Message bus (Kafka / Kinesis / Pub/Sub) keyed by `src_ip`; N stateless-deploy workers owning partition state; findings topic → one correlator; autoscale on consumer lag | Partition rebalancing and state handling become an engineering burden |
| **4 — Platform** | > 1B / day, multi-tenant | Stream processor (Flink / Kafka Streams) or detections as queries in a SIEM / lakehouse; hot path in Go or Rust with RE2; rules compiled from the same YAML | — |

The YAML rule format, the event model and the findings/incident schema stay the same through all
stages. That is the main architectural investment this tool already makes.

## 6. Recommended but not built

| Item | Stage | Effort | Notes |
|---|---|---|---|
| Incremental offsets / checkpoints (file identity + byte offset, rotation and truncation handling) | 1 | M (2–3 days with tests) | Removes the 48× re-read cost (§2.1) |
| Continuous mode with window-close flushing and late-event watermark | 2 | L (1–2 weeks) | Needs state snapshotting to survive restarts |
| Metrics endpoint (events/s, malformed ratio, evictions, rule latency) | 2 | S | Evictions are already counted per rule |
| Per-source-type process parallelism | 2 | S–M | Enabled by routing (§3) |
| Partitioned workers + findings topic + correlator | 3 | XL | Correlation already works on findings only |
| Rule compilation to a single closure | 3 | S–M | Measure first; PyPy may be cheaper |

## 7. Where a reviewer might disagree

- *"Python can't do this at scale."* True at stage 4, and the roadmap says so. Below that, the
  measured cost is minutes of CPU per day; a rewrite would cost more than it saves.
- *"Routing gained only 14%, why keep the complexity?"* It is ~40 lines, provably exact (tested
  against every default rule), and it is what makes per-source parallelism correct.
- *"The volume table relies on assumptions."* Yes: line size, peak factor and retention are
  estimates and are labelled. Throughput, compression ratio and per-event memory are measured,
  and the benchmark script is reproducible, so the table can be redone with real traffic.

# ADR 0003 — Streaming k-way merge with TTL + LRU bounded state

**Status:** accepted (amended after perf testing)

**Context.** "High volumes, continuously." Windowed detectors need events in time order
across files; memory must not grow with input size.

**Decision.** Each file is a generator; `heapq.merge` produces a single time-ordered stream.
Detector state lives in `BoundedStateStore`: keys expire when inactive longer than the rule's
window (TTL), and a hard LRU capacity guards against cardinality floods, with evictions reported.

**Amendment.** The first version had only the LRU cap. The perf suite showed memory growing
~linearly (82 MB → 285 MB for 4× input) because one-off IPs were kept until the cap. Adding TTL
expiry (amortized O(1): LRU order equals time order in a sorted stream) brought it to 7 → 11 MB.

**Consequences.** Assumes inputs are individually time-ordered (true for log files). An unsorted
file would degrade window accuracy; a bounded reorder buffer is on the roadmap.

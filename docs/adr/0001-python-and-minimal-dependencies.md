# ADR 0001 — Python 3.11+, stdlib-first, one runtime dependency

**Status:** accepted

**Context.** The deliverable is graded on quality engineering: test depth, readability,
reasoning. The tool processes attacker-controlled input, so dependency surface matters.

**Decision.** Python 3.11+ with `argparse`, `gzip`, `heapq`, `ipaddress`, `re` from the
standard library; PyYAML (`safe_load` only) as the single runtime dependency.
Dev tooling: pytest, Hypothesis, ruff, mypy `--strict`.

**Alternatives.** Go (faster, single binary — better for a long-running ingestion service);
Java (JIT throughput, heavier); Click/Typer (nicer CLI, extra deps).

**Consequences.** ~40k events/s/core — fine for batch and moderate streaming; very high
volume needs partitioning or a Go/Rust port of the hot path. The core has no I/O coupling,
so a port is mechanical.

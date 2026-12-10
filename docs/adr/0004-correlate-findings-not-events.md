# ADR 0004 — Correlate findings, not raw events

**Status:** accepted

**Context.** The brief requires correlation across files. Two options: join raw events across
sources, or correlate the *findings* detectors produce.

**Decision.** Correlate findings: bucket by entity (`src_ip` by default), link within a time
window (union-find), escalate on meaningful combinations via configurable rules.

**Why.** Findings are already de-noised and carry semantics (tags, MITRE tactic), so
correlation scales with *signal*, not input volume, and escalation rules read like analyst
reasoning ("brute force + success = takeover"; "same source in SSH and web = multi-vector").

**Trade-off.** A weak signal that did not reach any rule threshold cannot contribute to an
incident. `user` is not a default entity: common names like `root` would merge unrelated
attackers; it is available per configuration.

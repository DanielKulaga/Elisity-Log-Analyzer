# ADR 0002 — Rules as data on three generic detector primitives

**Status:** accepted

**Context.** "Configurable rules" + "evolving environment". Detection content changes far more
often than engine code, and is often owned by a different team (SOC) than the code.

**Decision.** YAML rules evaluated by three generic primitives — `threshold`, `signature`,
`sequence` — with a small declarative predicate language (`eq/in/regex/cidr/gte…`) for
`match`/`exclude`. Strict schema: unknown keys and invalid regexes fail at load time.

**Alternatives.**
- Hard-coded Python detectors per attack: simplest, but every tweak is a release.
- Full Sigma support: industry standard, but large surface; better as a *converter* later.
- Embedded scripting (Python/Lua expressions): maximal power, but rules become code with the
  associated review and sandboxing burden.

**Consequences.** No OR within one rule (use two rules); no arbitrary joins. Every behaviour in
the brief is expressible; new behaviours of these shapes need no code.

"""Configuration loading and validation.

Principles
----------
* **Rules are data.** Detection logic changes far more often than code; SOC
  engineers should tune thresholds and add signatures without a release.
* **Fail fast, fail completely.** The whole file is validated up front and *all*
  problems are reported together, with a path to each (``rules[3].params.window_seconds``).
* **Unknown keys are errors.** ``threshhold: 5`` silently ignored is a detection
  gap nobody notices; a typo must be loud.
* **Safe parsing only.** ``yaml.safe_load`` - never ``yaml.load`` (arbitrary
  object construction from a config file is an RCE vector).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from log_analyzer.detectors import DETECTOR_TYPES, Detector, DetectorSettings
from log_analyzer.detectors.matching import MatcherError
from log_analyzer.errors import ConfigError
from log_analyzer.models import Confidence, MitreRef, RuleMetadata, Severity

SUPPORTED_CONFIG_VERSION = 1
DEFAULT_CONFIG_RESOURCE = "default_rules.yaml"
MAX_CONFIG_BYTES = 5 * 1024 * 1024
_RULE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")


@dataclass(frozen=True, slots=True)
class Settings:
    max_line_length: int = 8192
    max_evidence_per_finding: int = 10
    max_tracked_keys: int = 100_000
    max_field_length: int = 4096
    malformed_sample_size: int = 5
    max_malformed_ratio: float = 0.2
    sniff_lines: int = 50

    def detector_settings(self) -> DetectorSettings:
        return DetectorSettings(
            max_evidence=self.max_evidence_per_finding,
            max_tracked_keys=self.max_tracked_keys,
            max_field_length=self.max_field_length,
        )


@dataclass(frozen=True, slots=True)
class EscalationRule:
    """Raise an incident's priority when its findings tell a worse story together."""

    name: str
    require_tags: frozenset[str] = frozenset()
    min_source_types: int = 1
    min_findings: int = 1
    severity: Severity | None = None  # floor: "at least this severe"
    severity_bump: int = 0
    confidence_bump: int = 0


@dataclass(frozen=True, slots=True)
class CorrelationConfig:
    enabled: bool = True
    entity_fields: tuple[str, ...] = ("src_ip",)
    window_seconds: int = 900
    min_findings: int = 2
    escalations: tuple[EscalationRule, ...] = ()


@dataclass(frozen=True, slots=True)
class RuleConfig:
    metadata: RuleMetadata
    type: str
    enabled: bool
    params: Mapping[str, Any]

    @property
    def rule_id(self) -> str:
        return self.metadata.rule_id


@dataclass(frozen=True, slots=True)
class AppConfig:
    settings: Settings
    correlation: CorrelationConfig
    rules: tuple[RuleConfig, ...]
    source: str = "<builtin>"
    version: int = SUPPORTED_CONFIG_VERSION

    def build_detectors(self, disabled: Iterable[str] = ()) -> list[Detector]:
        """Instantiate fresh detectors (state is per run, config is immutable)."""
        disabled_set = set(disabled)
        unknown = disabled_set - {r.rule_id for r in self.rules}
        if unknown:
            raise ConfigError(f"cannot disable unknown rule(s): {', '.join(sorted(unknown))}")
        settings = self.settings.detector_settings()
        return [
            DETECTOR_TYPES[rule.type](rule.metadata, rule.params, settings)
            for rule in self.rules
            if rule.enabled and rule.rule_id not in disabled_set
        ]


# --------------------------------------------------------------------------- loading
def load_config(path: Path | None = None) -> AppConfig:
    """Load ``path`` or the packaged default rule set."""
    if path is None:
        text = (
            resources.files("log_analyzer.rules")
            .joinpath(DEFAULT_CONFIG_RESOURCE)
            .read_text(encoding="utf-8")
        )
        return parse_config(_safe_yaml(text, "<builtin>"), source="<builtin>")
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigError(f"{path}: config file larger than {MAX_CONFIG_BYTES} bytes")
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigError(f"{path}: config file not found") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path}: cannot read config ({exc})") from None
    return parse_config(_safe_yaml(text, str(path)), source=str(path))


def _safe_yaml(text: str, source: str) -> Any:
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source}: invalid YAML ({exc})") from None


# --------------------------------------------------------------------------- parsing
class _Problems:
    def __init__(self) -> None:
        self.items: list[str] = []

    def add(self, where: str, message: str) -> None:
        self.items.append(f"{where}: {message}")


def _check_keys(obj: Mapping[str, Any], allowed: set[str], where: str, problems: _Problems) -> None:
    for key in sorted(set(obj) - allowed):
        problems.add(where, f"unknown key '{key}' (allowed: {', '.join(sorted(allowed))})")


def _int(value: Any, where: str, problems: _Problems, *, minimum: int = 1) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        problems.add(where, f"must be an integer >= {minimum}, got {value!r}")
        return None
    return value


def parse_config(data: Any, source: str = "<memory>") -> AppConfig:
    problems = _Problems()
    if not isinstance(data, Mapping):
        raise ConfigError(f"{source}: top level must be a mapping")
    _check_keys(data, {"version", "settings", "correlation", "rules"}, "config", problems)

    version = data.get("version", SUPPORTED_CONFIG_VERSION)
    if version != SUPPORTED_CONFIG_VERSION:
        problems.add("version", f"unsupported config version {version!r}")

    settings = _parse_settings(data.get("settings") or {}, problems)
    correlation = _parse_correlation(data.get("correlation") or {}, problems)
    rules = _parse_rules(data.get("rules"), settings, problems)

    if problems.items:
        raise ConfigError([f"{source}: {p}" for p in problems.items])
    return AppConfig(settings=settings, correlation=correlation, rules=tuple(rules), source=source)


def _parse_settings(raw: Any, problems: _Problems) -> Settings:
    if not isinstance(raw, Mapping):
        problems.add("settings", "must be a mapping")
        return Settings()
    defaults = Settings()
    allowed = set(Settings.__dataclass_fields__)
    _check_keys(raw, allowed, "settings", problems)
    values: dict[str, Any] = {}
    for name in allowed & set(raw):
        value = raw[name]
        if name == "max_malformed_ratio":
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not 0 <= value <= 1
            ):
                problems.add(f"settings.{name}", f"must be a number in [0, 1], got {value!r}")
                continue
            values[name] = float(value)
        else:
            minimum = 0 if name == "malformed_sample_size" else 1
            parsed = _int(value, f"settings.{name}", problems, minimum=minimum)
            if parsed is not None:
                values[name] = parsed
    return Settings(**{**{k: getattr(defaults, k) for k in allowed}, **values})


def _parse_correlation(raw: Any, problems: _Problems) -> CorrelationConfig:
    if not isinstance(raw, Mapping):
        problems.add("correlation", "must be a mapping")
        return CorrelationConfig()
    _check_keys(
        raw,
        {"enabled", "entity_fields", "window_seconds", "min_findings", "escalations"},
        "correlation",
        problems,
    )
    enabled = raw.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.add("correlation.enabled", "must be true or false")
        enabled = True
    entity_fields = raw.get("entity_fields", ["src_ip"])
    if (
        not isinstance(entity_fields, list)
        or not entity_fields
        or not all(isinstance(f, str) and f for f in entity_fields)
    ):
        problems.add("correlation.entity_fields", "must be a non-empty list of field names")
        entity_fields = ["src_ip"]
    window = _int(raw.get("window_seconds", 900), "correlation.window_seconds", problems) or 900
    min_findings = _int(raw.get("min_findings", 2), "correlation.min_findings", problems) or 2

    escalations: list[EscalationRule] = []
    raw_escalations = raw.get("escalations") or []
    if not isinstance(raw_escalations, list):
        problems.add("correlation.escalations", "must be a list")
        raw_escalations = []
    for index, item in enumerate(raw_escalations):
        parsed = _parse_escalation(item, f"correlation.escalations[{index}]", problems)
        if parsed is not None:
            escalations.append(parsed)
    return CorrelationConfig(
        enabled=enabled,
        entity_fields=tuple(entity_fields),
        window_seconds=window,
        min_findings=min_findings,
        escalations=tuple(escalations),
    )


def _parse_escalation(item: Any, where: str, problems: _Problems) -> EscalationRule | None:
    if not isinstance(item, Mapping):
        problems.add(where, "must be a mapping")
        return None
    allowed = {
        "name", "require_tags", "min_source_types", "min_findings",
        "severity", "severity_bump", "confidence_bump",
    }  # fmt: skip
    _check_keys(item, allowed, where, problems)
    name = item.get("name")
    if not isinstance(name, str) or not name:
        problems.add(f"{where}.name", "is required")
        return None
    tags = item.get("require_tags", [])
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        problems.add(f"{where}.require_tags", "must be a list of strings")
        tags = []
    severity: Severity | None = None
    if "severity" in item:
        try:
            severity = Severity.parse(item["severity"])
        except ValueError as exc:
            problems.add(f"{where}.severity", str(exc))
    bumps = {}
    for key in ("severity_bump", "confidence_bump"):
        value = item.get(key, 0)
        bumps[key] = _int(value, f"{where}.{key}", problems, minimum=0) or 0
    return EscalationRule(
        name=name,
        require_tags=frozenset(tags),
        min_source_types=_int(
            item.get("min_source_types", 1), f"{where}.min_source_types", problems
        )
        or 1,
        min_findings=_int(item.get("min_findings", 1), f"{where}.min_findings", problems) or 1,
        severity=severity,
        severity_bump=bumps["severity_bump"],
        confidence_bump=bumps["confidence_bump"],
    )


_RULE_KEYS = {
    "id", "type", "title", "description", "severity", "confidence", "category",
    "tags", "mitre", "recommendation", "enabled", "params",
}  # fmt: skip


def _parse_rules(raw: Any, settings: Settings, problems: _Problems) -> list[RuleConfig]:
    if not isinstance(raw, list) or not raw:
        problems.add("rules", "must be a non-empty list")
        return []
    rules: list[RuleConfig] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        where = f"rules[{index}]"
        if not isinstance(item, Mapping):
            problems.add(where, "must be a mapping")
            continue
        rule_id = item.get("id")
        if isinstance(rule_id, str):
            where = f"rules[{index}]({rule_id})"
        rule = _parse_rule(item, where, settings, problems)
        if rule is None:
            continue
        if rule.rule_id in seen:
            problems.add(where, f"duplicate rule id '{rule.rule_id}'")
            continue
        seen.add(rule.rule_id)
        rules.append(rule)
    return rules


def _parse_rule(
    item: Mapping[str, Any], where: str, settings: Settings, problems: _Problems
) -> RuleConfig | None:
    before = len(problems.items)
    _check_keys(item, _RULE_KEYS, where, problems)

    rule_id = item.get("id")
    if not isinstance(rule_id, str) or not _RULE_ID_RE.match(rule_id):
        problems.add(f"{where}.id", "is required and must match [A-Za-z][A-Za-z0-9_.-]*")
    rule_type = item.get("type")
    if rule_type not in DETECTOR_TYPES:
        problems.add(f"{where}.type", f"must be one of {', '.join(sorted(DETECTOR_TYPES))}")
    title = item.get("title")
    if not isinstance(title, str) or not title.strip():
        problems.add(f"{where}.title", "is required")

    severity = Severity.MEDIUM
    confidence = Confidence.MEDIUM
    try:
        severity = Severity.parse(item.get("severity", "medium"))
    except ValueError as exc:
        problems.add(f"{where}.severity", str(exc))
    try:
        confidence = Confidence.parse(item.get("confidence", "medium"))
    except ValueError as exc:
        problems.add(f"{where}.confidence", str(exc))

    tags = item.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        problems.add(f"{where}.tags", "must be a list of strings")
        tags = []

    mitre: MitreRef | None = None
    raw_mitre = item.get("mitre")
    if raw_mitre is not None:
        if (
            isinstance(raw_mitre, Mapping)
            and isinstance(raw_mitre.get("tactic"), str)
            and isinstance(raw_mitre.get("technique"), str)
        ):
            mitre = MitreRef(
                raw_mitre["tactic"], raw_mitre["technique"], str(raw_mitre.get("name", ""))
            )
        else:
            problems.add(f"{where}.mitre", "must be a mapping with 'tactic' and 'technique'")

    enabled = item.get("enabled", True)
    if not isinstance(enabled, bool):
        problems.add(f"{where}.enabled", "must be true or false")

    params = item.get("params") or {}
    if not isinstance(params, Mapping):
        problems.add(f"{where}.params", "must be a mapping")

    if len(problems.items) > before:
        return None

    metadata = RuleMetadata(
        rule_id=str(rule_id),
        title=str(title).strip(),
        description=str(item.get("description", "")).strip(),
        severity=severity,
        confidence=confidence,
        category=str(item.get("category", "general")),
        tags=tuple(tags),
        mitre=mitre,
        recommendation=str(item.get("recommendation", "")).strip(),
    )
    # Validate params by constructing the detector once (single source of truth
    # for parameter rules lives in the detector class itself).
    try:
        DETECTOR_TYPES[str(rule_type)](metadata, params, settings.detector_settings())
    except MatcherError as exc:
        problems.add(f"{where}.params", str(exc))
        return None
    return RuleConfig(metadata=metadata, type=str(rule_type), enabled=bool(enabled), params=params)


@dataclass(slots=True)
class RuntimeOptions:
    """CLI-level options that are not part of the rule file."""

    year: int | None = None
    utc_offset_minutes: int = 0
    forced_format: str | None = None
    disabled_rules: list[str] = field(default_factory=list)
    strict: bool = False

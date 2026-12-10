"""Declarative event predicates used by every rule.

YAML form (all conditions in a block are AND-ed)::

    match:
      action: ssh_login              # scalar  => equality
      outcome: failure
      status: {in: [401, 403]}       # operator form
      path: {regex: "^/login"}
      src_ip: {cidr: ["10.0.0.0/8"]}

Rules compile to :class:`Matcher` objects *once* at config load time, so a bad
regex or unknown operator fails fast with a precise error instead of at 3 a.m.
halfway through a 40 GB file.
"""

from __future__ import annotations

import ipaddress
import operator
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from log_analyzer.models import LogEvent

Predicate = Callable[[Any], bool]
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class MatcherError(ValueError):
    """Invalid matcher definition (wrapped into ConfigError by the loader)."""


def _as_list(value: Any, op: str) -> list[Any]:
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    raise MatcherError(f"operator '{op}' expects a list, got {type(value).__name__}")


def _compile_regex(pattern: Any, flags: int = 0) -> re.Pattern[str]:
    if not isinstance(pattern, str):
        raise MatcherError(f"regex must be a string, got {type(pattern).__name__}")
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise MatcherError(f"invalid regex {pattern!r}: {exc}") from None


def _numeric(op: Callable[[Any, Any], bool], bound: Any, name: str) -> Predicate:
    if isinstance(bound, bool) or not isinstance(bound, (int, float)):
        raise MatcherError(f"operator '{name}' expects a number")

    def predicate(value: Any) -> bool:
        return isinstance(value, (int, float)) and not isinstance(value, bool) and op(value, bound)

    return predicate


def _cidr(networks_spec: Any) -> Predicate:
    specs = networks_spec if isinstance(networks_spec, list) else [networks_spec]
    try:
        networks: list[IPNetwork] = [ipaddress.ip_network(str(s), strict=False) for s in specs]
    except ValueError as exc:
        raise MatcherError(f"invalid CIDR: {exc}") from None

    def predicate(value: Any) -> bool:
        if not isinstance(value, str):
            return False
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(address in net for net in networks)

    return predicate


def _normalize(value: Any) -> Any:
    """Compare case-insensitively for strings (``POST`` == ``post``)."""
    return value.lower() if isinstance(value, str) else value


def _build_operator(op: str, arg: Any) -> Predicate:
    if op == "eq":
        expected = _normalize(arg)
        return lambda v: _normalize(v) == expected
    if op == "ne":
        unexpected = _normalize(arg)
        return lambda v: _normalize(v) != unexpected
    if op == "in":
        allowed = {_normalize(x) for x in _as_list(arg, op)}
        return lambda v: _normalize(v) in allowed
    if op == "not_in":
        denied = {_normalize(x) for x in _as_list(arg, op)}
        return lambda v: _normalize(v) not in denied
    if op in {"regex", "iregex"}:
        pattern = _compile_regex(arg, re.IGNORECASE if op == "iregex" else 0)
        return lambda v: isinstance(v, str) and pattern.search(v) is not None
    if op == "exists":
        want = bool(arg)
        return lambda v: (v is not None) is want
    if op == "cidr":
        return _cidr(arg)
    comparisons = {"gt": operator.gt, "gte": operator.ge, "lt": operator.lt, "lte": operator.le}
    if op in comparisons:
        return _numeric(comparisons[op], arg, op)
    raise MatcherError(f"unknown operator '{op}'")


def _allowed(op: str, arg: Any) -> frozenset[Any] | None:
    """Exact value set for equality-style operators (already validated by ``_build_operator``)."""
    if op == "eq":
        return frozenset({_normalize(arg)})
    if op == "in":
        return frozenset(_normalize(x) for x in arg)
    return None


@dataclass(frozen=True, slots=True)
class FieldCondition:
    field: str
    predicate: Predicate
    description: str
    # For ``eq`` / ``in`` conditions: the exact (normalized) values that can match.
    # Lets the pipeline route events to rules without evaluating the predicate.
    allowed: frozenset[Any] | None = None

    def __call__(self, event: LogEvent) -> bool:
        return self.predicate(event.get(self.field))


@dataclass(frozen=True, slots=True)
class Matcher:
    """Conjunction of field conditions. An empty matcher matches everything."""

    conditions: tuple[FieldCondition, ...]

    def matches(self, event: LogEvent) -> bool:
        return all(condition(event) for condition in self.conditions)

    def allowed_values(self, field_name: str) -> frozenset[Any] | None:
        """Values of ``field_name`` this matcher can possibly accept, or ``None`` if unrestricted.

        Derived from ``eq`` / ``in`` conditions only (intersected if several), so it is
        exact: an event whose normalized field value is not in the set can never match.
        """
        allowed: frozenset[Any] | None = None
        for condition in self.conditions:
            if condition.field == field_name and condition.allowed is not None:
                allowed = condition.allowed if allowed is None else allowed & condition.allowed
        return allowed

    @classmethod
    def compile(cls, spec: Mapping[str, Any] | None) -> Matcher:
        if spec is None:
            return cls(())
        if not isinstance(spec, Mapping):
            raise MatcherError(f"match block must be a mapping, got {type(spec).__name__}")
        conditions: list[FieldCondition] = []
        for field_name, condition in spec.items():
            if isinstance(condition, Mapping):
                if not condition:
                    raise MatcherError(f"field '{field_name}': empty operator block")
                for op, arg in condition.items():
                    try:
                        predicate = _build_operator(str(op), arg)
                    except MatcherError as exc:
                        raise MatcherError(f"field '{field_name}': {exc}") from None
                    conditions.append(
                        FieldCondition(
                            str(field_name), predicate, f"{op}={arg!r}", _allowed(str(op), arg)
                        )
                    )
            else:
                conditions.append(
                    FieldCondition(
                        str(field_name),
                        _build_operator("eq", condition),
                        f"={condition!r}",
                        _allowed("eq", condition),
                    )
                )
        return cls(tuple(conditions))


@dataclass(frozen=True, slots=True)
class Selector:
    """``match`` minus any of the ``exclude`` blocks (allow-listing / tuning)."""

    include: Matcher
    excludes: tuple[Matcher, ...] = ()

    def selects(self, event: LogEvent) -> bool:
        return self.include.matches(event) and not any(ex.matches(event) for ex in self.excludes)

    @classmethod
    def compile(cls, match: Any, exclude: Any) -> Selector:
        excludes: Sequence[Any]
        if exclude is None:
            excludes = ()
        elif isinstance(exclude, list):
            excludes = exclude
        else:
            raise MatcherError("exclude must be a list of match blocks")
        return cls(Matcher.compile(match), tuple(Matcher.compile(block) for block in excludes))

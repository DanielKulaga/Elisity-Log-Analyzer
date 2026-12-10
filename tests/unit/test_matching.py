from __future__ import annotations

from typing import Any

import pytest

from log_analyzer.detectors.matching import Matcher, MatcherError, Selector
from log_analyzer.models import Outcome

from ..conftest import make_event


@pytest.mark.parametrize(
    ("spec", "attrs", "expected"),
    [
        ({"method": "POST"}, {"method": "POST"}, True),
        ({"method": "post"}, {"method": "POST"}, True),  # case-insensitive strings
        ({"method": "GET"}, {"method": "POST"}, False),
        ({"status": {"in": [401, 403]}}, {"status": 403}, True),
        ({"status": {"in": [401, 403]}}, {"status": 200}, False),
        ({"status": {"not_in": [200]}}, {"status": 500}, True),
        ({"status": {"ne": 200}}, {"status": 200}, False),
        ({"status": {"gte": 400}}, {"status": 400}, True),
        ({"status": {"gt": 400}}, {"status": 400}, False),
        ({"status": {"lt": 400}}, {"status": 399}, True),
        ({"status": {"lte": 400}}, {"status": 401}, False),
        ({"status": {"gte": 400}}, {"status": "500"}, False),  # no implicit coercion
        ({"path": {"regex": "^/admin"}}, {"path": "/admin/x"}, True),
        ({"path": {"regex": "^/ADMIN"}}, {"path": "/admin"}, False),
        ({"path": {"iregex": "^/ADMIN"}}, {"path": "/admin"}, True),
        ({"path": {"regex": "x"}}, {"path": None}, False),  # missing field never matches regex
        ({"referer": {"exists": False}}, {}, True),
        ({"referer": {"exists": True}}, {"referer": "x"}, True),
        ({"invalid_user": True}, {"invalid_user": True}, True),
        ({"invalid_user": True}, {"invalid_user": False}, False),
    ],
)
def test_operators(spec: dict[str, Any], attrs: dict[str, Any], expected: bool) -> None:
    assert Matcher.compile(spec).matches(make_event(**attrs)) is expected


def test_conditions_are_anded() -> None:
    matcher = Matcher.compile({"method": "POST", "status": 401})
    assert matcher.matches(make_event(method="POST", status=401))
    assert not matcher.matches(make_event(method="POST", status=200))


def test_multiple_operators_on_one_field() -> None:
    matcher = Matcher.compile({"status": {"gte": 400, "lt": 500}})
    assert matcher.matches(make_event(status=404))
    assert not matcher.matches(make_event(status=503))


def test_top_level_fields_resolve_including_outcome_enum() -> None:
    matcher = Matcher.compile({"action": "ssh_login", "outcome": "failure"})
    assert matcher.matches(make_event(action="ssh_login", outcome=Outcome.FAILURE))


@pytest.mark.parametrize(
    ("ip", "expected"),
    [("10.1.2.3", True), ("192.168.1.1", False), ("not-an-ip", False), ("2001:db8::1", True)],
)
def test_cidr(ip: str, expected: bool) -> None:
    matcher = Matcher.compile({"src_ip": {"cidr": ["10.0.0.0/8", "2001:db8::/32"]}})
    assert matcher.matches(make_event(src_ip=ip)) is expected


def test_empty_matcher_matches_everything() -> None:
    assert Matcher.compile(None).matches(make_event())
    assert Matcher.compile({}).matches(make_event())


def test_selector_excludes_take_precedence() -> None:
    selector = Selector.compile({"action": "sudo"}, [{"user": "deploy"}])
    assert selector.selects(make_event(action="sudo", user="johndoe"))
    assert not selector.selects(make_event(action="sudo", user="deploy"))


@pytest.mark.parametrize(
    ("spec", "message"),
    [
        ({"path": {"regex": "("}}, "invalid regex"),
        ({"path": {"regex": 5}}, "regex must be a string"),
        ({"status": {"in": 401}}, "expects a list"),
        ({"status": {"gte": "400"}}, "expects a number"),
        ({"status": {"gte": True}}, "expects a number"),
        ({"status": {"between": [1, 2]}}, "unknown operator"),
        ({"status": {}}, "empty operator block"),
        ({"src_ip": {"cidr": "999.0.0.0/8"}}, "invalid CIDR"),
    ],
)
def test_invalid_specs_fail_fast_with_field_context(spec: dict[str, Any], message: str) -> None:
    with pytest.raises(MatcherError, match=message):
        Matcher.compile(spec)


def test_match_block_must_be_mapping() -> None:
    with pytest.raises(MatcherError, match="must be a mapping"):
        Matcher.compile(["a"])  # type: ignore[arg-type]


def test_exclude_must_be_list() -> None:
    with pytest.raises(MatcherError, match="exclude must be a list"):
        Selector.compile({}, {"user": "x"})

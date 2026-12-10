"""Guards for the cost optimizations (docs/07-cost-and-scalability.md).

Each optimization must be *behaviour-preserving*: these tests pin the exactness
arguments the code relies on (routing never skips a rule that could match, the
decoding fast path equals the slow path, summaries produce identical findings).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote_plus

from hypothesis import given
from hypothesis import strategies as st

from log_analyzer.config import AppConfig
from log_analyzer.detectors import DetectorSettings, SignatureDetector, ThresholdDetector
from log_analyzer.detectors.matching import Matcher
from log_analyzer.models import Finding, LogEvent, Outcome
from log_analyzer.pipeline import DetectorRouter
from log_analyzer.textutil import decode_url

from ..conftest import make_event, make_rule

SETTINGS = DetectorSettings(max_evidence=3, max_tracked_keys=1000)


def signature(rule_id: str, match: dict[str, Any]) -> SignatureDetector:
    return SignatureDetector(make_rule(rule_id), {"match": match}, SETTINGS)


# --------------------------------------------------------------- allowed_values
class TestAllowedValues:
    def test_scalar_equality_gives_single_value(self) -> None:
        assert Matcher.compile({"action": "ssh_login"}).allowed_values("action") == {"ssh_login"}

    def test_in_operator_gives_value_set(self) -> None:
        matcher = Matcher.compile({"action": {"in": ["a", "b"]}})
        assert matcher.allowed_values("action") == {"a", "b"}

    def test_values_are_normalized_like_the_predicate(self) -> None:
        assert Matcher.compile({"action": "SSH_Login"}).allowed_values("action") == {"ssh_login"}

    def test_several_conditions_intersect(self) -> None:
        matcher = Matcher.compile({"action": {"in": ["a", "b"], "eq": "b"}})
        assert matcher.allowed_values("action") == {"b"}

    def test_non_equality_operators_do_not_restrict(self) -> None:
        matcher = Matcher.compile({"action": {"regex": "^ssh"}, "status": 401})
        assert matcher.allowed_values("action") is None

    def test_unrestricted_field(self) -> None:
        assert Matcher.compile({"status": 401}).allowed_values("action") is None
        assert Matcher.compile(None).allowed_values("action") is None


# --------------------------------------------------------------- routing
class TestDetectorRouter:
    def test_event_reaches_only_rules_for_its_action(self) -> None:
        web = signature("WEB", {"action": "http_request"})
        ssh = signature("SSH", {"action": {"in": ["ssh_login", "ssh_invalid_user"]}})
        router = DetectorRouter([web, ssh])
        assert router.route(make_event(action="http_request")) == (web,)
        assert router.route(make_event(action="ssh_invalid_user")) == (ssh,)
        assert router.route(make_event(action="sudo")) == ()

    def test_rule_without_action_condition_sees_every_event(self) -> None:
        any_429 = signature("ANY", {"status": 429})
        ssh = signature("SSH", {"action": "ssh_login"})
        router = DetectorRouter([any_429, ssh])
        assert router.route(make_event(action="http_request")) == (any_429,)
        assert router.route(make_event(action="ssh_login")) == (any_429, ssh)

    def test_routing_is_case_insensitive_like_matching(self) -> None:
        ssh = signature("SSH", {"action": "ssh_login"})
        assert DetectorRouter([ssh]).route(make_event(action="SSH_LOGIN")) == (ssh,)

    def test_disable_removes_rule_from_cached_routes(self) -> None:
        first, second = signature("A", {"action": "x"}), signature("B", {"action": "x"})
        router = DetectorRouter([first, second])
        assert router.route(make_event(action="x")) == (first, second)
        router.disable(first)
        assert router.route(make_event(action="x")) == (second,)
        assert router.active == [second]

    def test_never_skips_a_rule_that_would_select_the_event(
        self, default_config: AppConfig
    ) -> None:
        """Exactness: for every default rule and a spread of events, routed == selects."""
        detectors = default_config.build_detectors(set())
        router = DetectorRouter(detectors)
        events = [
            make_event(action=action, outcome=outcome, status=status, method=method)
            for action in ("http_request", "ssh_login", "ssh_invalid_user", "sudo", "syslog")
            for outcome in (Outcome.FAILURE, Outcome.SUCCESS)
            for status in (200, 401, 403, 404, 429)
            for method in ("GET", "POST")
        ]
        for event in events:
            routed = set(map(id, router.route(event)))
            for detector in detectors:
                if detector.selector.selects(event):
                    assert id(detector) in routed, (detector.rule.rule_id, event.action)


# --------------------------------------------------------------- decode_url
def _slow_decode(value: str) -> str:
    current = value
    for _ in range(3):
        decoded = unquote_plus(current, errors="replace")
        if decoded == current:
            break
        current = decoded
    return current.replace("\\", "/")


class TestDecodeFastPath:
    def test_plain_value_unchanged_except_backslashes(self) -> None:
        assert decode_url("/admin\\..\\etc") == "/admin/../etc"

    @given(st.text(alphabet=st.sampled_from("ab/%2e5c+\\ ?=&"), max_size=40))
    def test_fast_path_equals_full_decoding(self, value: str) -> None:
        assert decode_url(value) == _slow_decode(value)


# --------------------------------------------------------------- slim window state
class TestEventSummary:
    def test_summary_keeps_evidence_fields_and_drops_attributes(self) -> None:
        event = make_event(5, src_ip="1.2.3.4", user="bob", line=7, raw="line", status=401)
        summary = event.summary()
        assert (summary.timestamp, summary.src_ip, summary.user) == (
            event.timestamp,
            "1.2.3.4",
            "bob",
        )
        assert (summary.source_file, summary.line_number, summary.raw) == ("test.log", 7, "line")
        assert not hasattr(summary, "attributes")

    def test_finding_from_summaries_equals_finding_from_events(self) -> None:
        events: list[LogEvent] = [
            make_event(i, src_ip="9.9.9.9", user=f"u{i}", line=i, raw=f"r{i}") for i in range(6)
        ]
        full = Finding.from_events(make_rule(), {"src_ip": "9.9.9.9"}, events, 3)
        slim = Finding.from_events(
            make_rule(), {"src_ip": "9.9.9.9"}, [e.summary() for e in events], 3
        )
        assert full == slim

    def test_threshold_window_holds_summaries_not_full_events(self) -> None:
        detector = ThresholdDetector(
            make_rule(),
            {"match": {"action": "http_request"}, "window_seconds": 60, "threshold": 99},
            SETTINGS,
        )
        detector.process(make_event(0, status=404))
        (_, state) = next(iter(detector._store._data.values()))
        held, _ = state.events[0]
        assert not isinstance(held, LogEvent)

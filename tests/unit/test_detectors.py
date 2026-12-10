"""Detector behaviour: thresholds, windows, aggregation, bounded state.

Boundary-value analysis is applied systematically: for every threshold/window we
test N-1 (no alert), N (alert) and the window edge (exactly W seconds apart).
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest

from log_analyzer.detectors import (
    BoundedStateStore,
    DetectorConfigError,
    DetectorSettings,
    SequenceDetector,
    SignatureDetector,
    ThresholdDetector,
)
from log_analyzer.models import Finding, LogEvent, Outcome

from ..conftest import at, make_event, make_rule

SETTINGS = DetectorSettings(max_evidence=3, max_tracked_keys=1000)


def run(detector: Any, events: list[LogEvent]) -> list[Finding]:
    for event in events:
        detector.process(event)
    findings: list[Finding] = detector.finalize()
    return findings


def failure(seconds: float, ip: str = "10.0.0.50", user: str = "admin") -> LogEvent:
    return make_event(
        seconds,
        action="ssh_login",
        outcome=Outcome.FAILURE,
        src_ip=ip,
        user=user,
        line=int(seconds),
    )


def success(seconds: float, ip: str = "10.0.0.50") -> LogEvent:
    return make_event(seconds, action="ssh_login", outcome=Outcome.SUCCESS, src_ip=ip, user="admin")


# --------------------------------------------------------------------------- threshold
def threshold(**params: Any) -> ThresholdDetector:
    base = {
        "match": {"action": "ssh_login", "outcome": "failure"},
        "window_seconds": 60,
        "threshold": 3,
    }
    return ThresholdDetector(make_rule(), {**base, **params}, SETTINGS)


class TestThreshold:
    def test_below_threshold_no_finding(self) -> None:
        assert run(threshold(), [failure(0), failure(1)]) == []

    def test_at_threshold_fires_with_all_window_events_as_evidence(self) -> None:
        [finding] = run(threshold(), [failure(0), failure(1), failure(2)])
        assert finding.event_count == 3
        assert finding.entities == {"src_ip": "10.0.0.50"}
        assert [e.line_number for e in finding.evidence] == [0, 1, 2]
        assert finding.details["peak_metric"] == 3

    def test_burst_is_one_finding_not_one_per_event(self) -> None:
        findings = run(threshold(), [failure(s) for s in range(10)])
        assert len(findings) == 1
        assert findings[0].event_count == 10
        assert len(findings[0].evidence) == SETTINGS.max_evidence  # capped

    def test_events_outside_window_do_not_count(self) -> None:
        assert run(threshold(), [failure(0), failure(61), failure(122)]) == []

    def test_window_edge_is_inclusive(self) -> None:
        assert len(run(threshold(), [failure(0), failure(30), failure(60)])) == 1

    def test_new_burst_after_quiet_period_is_new_finding(self) -> None:
        events = [failure(s) for s in (0, 1, 2)] + [failure(s) for s in (500, 501, 502)]
        assert len(run(threshold(), events)) == 2

    def test_keys_are_isolated(self) -> None:
        events = [failure(0, "1.1.1.1"), failure(1, "2.2.2.2"), failure(2, "1.1.1.1")]
        assert run(threshold(), events) == []

    def test_non_matching_events_ignored(self) -> None:
        assert run(threshold(), [success(0), success(1), success(2)]) == []

    def test_events_missing_group_key_are_skipped_and_counted(self) -> None:
        detector = threshold()
        run(detector, [failure(s, ip="") for s in range(5)])
        assert detector.events_skipped_missing_key == 5

    def test_distinct_counting(self) -> None:
        detector = threshold(distinct_field="user")
        same_user = [failure(s, user="admin") for s in range(5)]
        assert run(detector, same_user) == []
        detector = threshold(distinct_field="user")
        [finding] = run(detector, [failure(0, user=u) for u in ("test", "root", "ubuntu")])
        assert finding.details["distinct_values"] == ["root", "test", "ubuntu"]

    def test_distinct_values_expire_with_window(self) -> None:
        detector = threshold(distinct_field="user")
        events = [failure(0, user="a"), failure(1, user="b"), failure(100, user="c")]
        assert run(detector, events) == []

    def test_composite_group_key(self) -> None:
        detector = ThresholdDetector(
            make_rule(),
            {"group_by": ["src_ip", "path"], "window_seconds": 10, "threshold": 2},
            SETTINGS,
        )
        events = [make_event(0, path="/a"), make_event(1, path="/b"), make_event(2, path="/a")]
        [finding] = run(detector, events)
        assert finding.entities == {"src_ip": "10.0.0.1", "path": "/a"}

    @pytest.mark.parametrize(
        ("params", "message"),
        [
            ({"threshold": 0}, "must be >= 1"),
            ({"threshold": "3"}, "must be an integer"),
            ({"window_seconds": None}, "is required"),
            ({"threshhold": 3}, "unknown parameter"),
            ({"group_by": []}, "non-empty strings"),
            ({"distinct_field": ""}, "non-empty string"),
        ],
    )
    def test_param_validation(self, params: dict[str, Any], message: str) -> None:
        with pytest.raises(DetectorConfigError, match=message):
            threshold(**params)


# --------------------------------------------------------------------------- signature
def signature(**params: Any) -> SignatureDetector:
    base = {
        "field": "target_decoded",
        "patterns": [
            {"name": "union", "regex": r"\bunion\b\s+select\b"},
            {"name": "stacked", "regex": r";\s*drop\s"},
        ],
    }
    return SignatureDetector(make_rule(), {**base, **params}, SETTINGS)


class TestSignature:
    def test_single_match(self) -> None:
        [finding] = run(signature(), [make_event(0, target_decoded="/s?q=' UNION SELECT 1")])
        assert finding.details["matched_patterns"] == ["union"]

    def test_matches_from_same_source_are_aggregated(self) -> None:
        events = [
            make_event(0, target_decoded="/?q=union select"),
            make_event(2, target_decoded="/?q=1; DROP TABLE x"),
        ]
        [finding] = run(signature(), events)
        assert finding.event_count == 2
        assert finding.details["matched_patterns"] == ["union", "stacked"]

    def test_aggregation_window_splits_findings(self) -> None:
        events = [
            make_event(0, target_decoded="union select"),
            make_event(1000, target_decoded="union select"),
        ]
        assert len(run(signature(aggregation_window_seconds=60), events)) == 2

    @pytest.mark.parametrize(
        "value", ["/search?q=O'Brien", "/search?q=laptop", "/union-station", None, 42]
    )
    def test_benign_or_non_string_values_do_not_match(self, value: object) -> None:
        assert run(signature(), [make_event(0, target_decoded=value)]) == []

    def test_missing_group_value_uses_unknown_bucket_rather_than_dropping(self) -> None:
        [finding] = run(signature(), [make_event(0, src_ip=None, target_decoded="union select")])
        assert finding.entities == {"src_ip": "unknown"}

    def test_match_only_rule_without_patterns(self) -> None:
        detector = SignatureDetector(make_rule(), {"match": {"status": 429}}, SETTINGS)
        assert len(run(detector, [make_event(0, status=429), make_event(1, status=200)])) == 1

    def test_report_fields_collects_distinct_observed_values(self) -> None:
        detector = signature(report_fields=["status"])
        events = [make_event(s, status=200, target_decoded="union select") for s in range(3)]
        [finding] = run(detector, events)
        assert finding.details["observed"] == {"status": [200]}

    def test_field_value_is_capped_before_regex(self) -> None:
        detector = SignatureDetector(
            make_rule(),
            {"field": "target_decoded", "patterns": ["tail-marker"]},
            DetectorSettings(max_field_length=10),
        )
        assert run(detector, [make_event(0, target_decoded="a" * 50 + "tail-marker")]) == []

    @pytest.mark.parametrize(
        ("params", "message"),
        [
            ({"patterns": []}, "non-empty list"),
            ({"patterns": [{"name": "x"}]}, "exactly 'name' and 'regex'"),
            ({"patterns": ["("]}, "invalid regex"),
            ({"patterns": [{"name": "x", "regex": 1}]}, "must be a string"),
            ({"field": None}, "'field' is required"),
        ],
    )
    def test_param_validation(self, params: dict[str, Any], message: str) -> None:
        with pytest.raises(DetectorConfigError, match=message):
            signature(**params)

    def test_field_without_patterns_rejected(self) -> None:
        with pytest.raises(DetectorConfigError, match="'patterns' are required"):
            SignatureDetector(make_rule(), {"field": "x"}, SETTINGS)


# --------------------------------------------------------------------------- sequence
def sequence(**params: Any) -> SequenceDetector:
    base = {
        "match": {"action": "ssh_login"},
        "failure": {"outcome": "failure"},
        "success": {"outcome": "success"},
        "window_seconds": 300,
        "min_failures": 3,
    }
    return SequenceDetector(make_rule(), {**base, **params}, SETTINGS)


class TestSequence:
    def test_success_after_enough_failures_is_compromise(self) -> None:
        events = [failure(s) for s in range(4)] + [success(4)]
        [finding] = run(sequence(), events)
        assert finding.details["failures_before_success"] == 4
        assert finding.event_count == 5

    def test_evidence_always_contains_the_success_event(self) -> None:
        events = [failure(s) for s in range(20)] + [success(21)]
        [finding] = run(sequence(), events)
        assert finding.evidence[-1].timestamp == success(21).timestamp

    def test_not_enough_failures(self) -> None:
        assert run(sequence(), [failure(0), failure(1), success(2)]) == []

    def test_failures_outside_window_do_not_count(self) -> None:
        assert run(sequence(), [failure(0), failure(1), failure(2), success(400)]) == []

    def test_success_from_other_source_does_not_count(self) -> None:
        events = [failure(s) for s in range(5)] + [success(6, ip="9.9.9.9")]
        assert run(sequence(), events) == []

    def test_success_resets_state(self) -> None:
        events = [failure(s) for s in range(3)] + [success(3), success(4)]
        assert len(run(sequence(), events)) == 1

    def test_per_key_failure_buffer_is_bounded(self) -> None:
        detector = sequence(min_failures=1)
        run(detector, [failure(s / 1000) for s in range(10_000)])
        state = detector._store.get(("10.0.0.50",))
        assert len(state.failures) <= 100

    def test_failure_and_success_blocks_required(self) -> None:
        with pytest.raises(DetectorConfigError, match="both required"):
            SequenceDetector(make_rule(), {"window_seconds": 1, "min_failures": 1}, SETTINGS)


# --------------------------------------------------------------------------- state store
class TestBoundedStateStore:
    def test_evicts_least_recently_used(self) -> None:
        store: BoundedStateStore[list[int]] = BoundedStateStore(2, list)
        store.get(("a",)).append(1)
        store.get(("b",))
        store.get(("a",))  # touch a -> b becomes LRU
        store.get(("c",))
        assert store.evictions == 1
        assert store.get(("a",)) == [1]  # survived
        assert len(store) == 2

    def test_ttl_expires_stale_keys_as_time_advances(self) -> None:
        store: BoundedStateStore[list[int]] = BoundedStateStore(
            100, list, ttl=timedelta(seconds=60)
        )
        store.get(("a",), at(0))
        store.get(("b",), at(30))
        store.get(("c",), at(61))  # 'a' last touched 61s ago -> expired; 'b' kept
        assert (len(store), store.expired, store.evictions) == (2, 1, 0)
        store.get(("b",), at(80)).append(1)  # touching refreshes 'b'
        store.get(("d",), at(130))  # 'c' (61) expires, 'b' (80) survives
        assert store.get(("b",), at(131)) == [1]

    def test_ttl_boundary_is_inclusive(self) -> None:
        store: BoundedStateStore[list[int]] = BoundedStateStore(
            100, list, ttl=timedelta(seconds=60)
        )
        store.get(("a",), at(0)).append(1)
        assert store.get(("a",), at(60)) == [1]

    def test_detector_memory_tracks_active_window_not_history(self) -> None:
        detector = threshold()
        run(detector, [failure(i * 120, ip=f"10.0.{i // 256}.{i % 256}") for i in range(1000)])
        assert len(detector._store) == 1  # every earlier key expired, none evicted
        assert detector.state_evictions == 0

    def test_rejects_non_positive_capacity(self) -> None:
        with pytest.raises(ValueError, match="max_keys"):
            BoundedStateStore(0, list)

    def test_detector_reports_evictions_under_ip_flood(self) -> None:
        detector = ThresholdDetector(
            make_rule(),
            {"window_seconds": 60, "threshold": 2},
            DetectorSettings(max_tracked_keys=10),
        )
        run(detector, [make_event(0, src_ip=f"10.0.{i // 256}.{i % 256}") for i in range(100)])
        assert detector.state_evictions == 90

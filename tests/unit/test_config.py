"""Configuration handling: the most common real-world failure is a bad config edit."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest
import yaml

from log_analyzer.config import load_config, parse_config
from log_analyzer.errors import ConfigError
from log_analyzer.models import Severity

MINIMAL_RULE: dict[str, Any] = {
    "id": "R-1",
    "title": "Rule one",
    "type": "signature",
    "params": {"match": {"status": 429}},
}


def config_with(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {"version": 1, "rules": [copy.deepcopy(MINIMAL_RULE)]}
    data.update(overrides)
    return data


def rule_with(**overrides: Any) -> dict[str, Any]:
    rule = copy.deepcopy(MINIMAL_RULE)
    rule.update(overrides)
    return config_with(rules=[rule])


class TestDefaultConfig:
    def test_builtin_rules_load_and_build(self) -> None:
        config = load_config()
        assert config.source == "<builtin>"
        assert len(config.rules) >= 10
        assert len(config.build_detectors()) == len(config.rules)

    def test_every_builtin_rule_is_documented(self) -> None:
        for rule in load_config().rules:
            meta = rule.metadata
            assert meta.description, rule.rule_id
            assert meta.recommendation, rule.rule_id
            assert meta.mitre is not None, rule.rule_id
            assert meta.tags, rule.rule_id

    def test_example_configs_in_repo_are_valid(self) -> None:
        for path in sorted((Path(__file__).parents[2] / "configs").glob("*.yaml")):
            assert load_config(path).rules, path


class TestValid:
    def test_minimal(self) -> None:
        config = parse_config(config_with())
        assert config.rules[0].metadata.severity is Severity.MEDIUM  # default
        assert config.correlation.entity_fields == ("src_ip",)

    def test_disabled_rule_not_built(self) -> None:
        config = parse_config(rule_with(enabled=False))
        assert config.build_detectors() == []

    def test_disable_rule_at_runtime(self) -> None:
        assert parse_config(config_with()).build_detectors(["R-1"]) == []

    def test_cannot_disable_unknown_rule(self) -> None:
        with pytest.raises(ConfigError, match="unknown rule"):
            parse_config(config_with()).build_detectors(["NOPE"])


class TestInvalid:
    @pytest.mark.parametrize(
        ("data", "fragment"),
        [
            (config_with(version=2), "unsupported config version"),
            (config_with(rules=[]), "rules: must be a non-empty list"),
            (config_with(extra=1), "unknown key 'extra'"),
            (config_with(settings={"max_line_length": 0}), "settings.max_line_length"),
            (config_with(settings={"max_malformed_ratio": 2}), "settings.max_malformed_ratio"),
            (config_with(settings={"bogus": 1}), "unknown key 'bogus'"),
            (config_with(settings=[1]), "settings: must be a mapping"),
            (config_with(correlation={"window_seconds": -5}), "correlation.window_seconds"),
            (config_with(correlation={"entity_fields": []}), "correlation.entity_fields"),
            (config_with(correlation={"enabled": "yes"}), "correlation.enabled"),
            (
                config_with(correlation={"escalations": [{"severity": "high"}]}),
                ".name: is required",
            ),
            (
                config_with(correlation={"escalations": [{"name": "x", "severity": "huge"}]}),
                "invalid severity",
            ),
            (
                config_with(correlation={"escalations": {"name": "x"}}),
                "escalations: must be a list",
            ),
            (rule_with(type="magic"), ".type: must be one of"),
            (rule_with(id="1-starts-with-digit"), ".id: is required"),
            (rule_with(title=""), ".title: is required"),
            (rule_with(severity="urgent"), "invalid severity"),
            (rule_with(confidence="sure"), "invalid confidence"),
            (rule_with(tags="x"), ".tags: must be a list"),
            (rule_with(mitre={"tactic": "x"}), ".mitre: must be a mapping"),
            (rule_with(enabled="no"), ".enabled: must be true or false"),
            (rule_with(params=[1]), ".params: must be a mapping"),
            (rule_with(params={"match": {"status": {"regex": "("}}}), "invalid regex"),
            (rule_with(params={"bogus": 1}), "unknown parameter(s): bogus"),
            (rule_with(severty="high"), "unknown key 'severty'"),
        ],
    )
    def test_problem_is_reported_with_location(self, data: dict[str, Any], fragment: str) -> None:
        with pytest.raises(ConfigError) as excinfo:
            parse_config(data)
        assert fragment in str(excinfo.value)

    def test_all_problems_reported_at_once(self) -> None:
        bad = {"version": 1, "rules": [{"id": "A"}, {"id": "B", "type": "x", "title": "t"}]}
        with pytest.raises(ConfigError) as excinfo:
            parse_config(bad)
        assert len(excinfo.value.problems) >= 3

    def test_duplicate_rule_ids(self) -> None:
        with pytest.raises(ConfigError, match="duplicate rule id"):
            parse_config(config_with(rules=[MINIMAL_RULE, MINIMAL_RULE]))

    @pytest.mark.parametrize("data", [None, [], "text", 42])
    def test_top_level_not_mapping(self, data: Any) -> None:
        with pytest.raises(ConfigError, match="top level must be a mapping"):
            parse_config(data)

    def test_non_mapping_rule_entry(self) -> None:
        with pytest.raises(ConfigError, match=r"rules\[0\]: must be a mapping"):
            parse_config(config_with(rules=["nope"]))


class TestLoadFromFile:
    def test_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(ConfigError, match="not found"):
            load_config(tmp_path / "nope.yaml")

    def test_invalid_yaml(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.yaml"
        path.write_text("rules: [unclosed", encoding="utf-8")
        with pytest.raises(ConfigError, match="invalid YAML"):
            load_config(path)

    def test_valid_file_records_source(self, tmp_path: Path) -> None:
        path = tmp_path / "ok.yaml"
        path.write_text(yaml.safe_dump(config_with()), encoding="utf-8")
        assert load_config(path).source == str(path)

    def test_non_utf8_file(self, tmp_path: Path) -> None:
        path = tmp_path / "latin1.yaml"
        path.write_bytes(b"rules: \xff\xfe")
        with pytest.raises(ConfigError, match="cannot read config"):
            load_config(path)

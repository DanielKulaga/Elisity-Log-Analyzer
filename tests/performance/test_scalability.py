"""Performance and scalability characterisation.

Run explicitly:  ``pytest -m perf -s``

Budgets are intentionally generous (CI machines vary); the point is to catch
*order-of-magnitude* regressions - an accidental O(n^2) or a list that
accumulates every event - not to benchmark. Numbers are printed for trend tracking.
"""

from __future__ import annotations

import random
import time
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from log_analyzer.config import load_config, parse_config
from log_analyzer.pipeline import Analyzer

pytestmark = pytest.mark.perf

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def generate_web_log(path: Path, lines: int, *, distinct_ips: int = 5000, seed: int = 7) -> None:
    """Realistic mix: mostly benign traffic plus a small share of attack patterns."""
    rng = random.Random(seed)
    start = datetime(2025, 7, 3, tzinfo=UTC)
    paths = ["/", "/index.html", "/products", "/search?q=laptop", "/api/users/me", "/login"]
    attacks = ["/search?q=' UNION SELECT 1--", "/../../etc/passwd", "/.env", "/wp-admin"]
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for i in range(lines):
            ts = start + timedelta(milliseconds=i * 20)
            stamp = f"{ts:%d}/{MONTHS[ts.month - 1]}/{ts:%Y:%H:%M:%S} +0000"
            ip = f"10.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(distinct_ips) % 256}"
            target = rng.choice(attacks) if rng.random() < 0.01 else rng.choice(paths)
            method = "POST" if target == "/login" else "GET"
            status = rng.choice((200, 200, 200, 401, 404))
            handle.write(f'{ip} - - [{stamp}] "{method} {target} HTTP/1.1" {status} 512\n')


@pytest.fixture(scope="module")
def large_log(tmp_path_factory: pytest.TempPathFactory) -> Path:
    path = tmp_path_factory.mktemp("perf") / "big_web.log"
    generate_web_log(path, 300_000)
    return path


def test_throughput_large_file(large_log: Path) -> None:
    started = time.perf_counter()
    report = Analyzer(load_config()).run([large_log])
    elapsed = time.perf_counter() - started
    rate = report.total_events / elapsed
    print(f"\n{report.total_events} events in {elapsed:.2f}s -> {rate:,.0f} events/s")
    assert report.total_events == 300_000
    assert rate > 10_000, "throughput regression (>10x slower than baseline)"


def test_memory_is_bounded_by_state_not_input_size(large_log: Path, tmp_path: Path) -> None:
    """Streaming check: 4x more input must not mean ~4x more peak memory."""
    small = tmp_path / "small.log"
    generate_web_log(small, 75_000)

    def peak(path: Path) -> int:
        tracemalloc.start()
        Analyzer(load_config()).run([path])
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return peak_bytes

    small_peak, large_peak = peak(small), peak(large_log)
    print(f"\npeak memory: 75k lines={small_peak / 1e6:.1f}MB  300k lines={large_peak / 1e6:.1f}MB")
    assert large_peak < small_peak * 2.5


def test_high_cardinality_flood_is_capped(tmp_path: Path) -> None:
    """Spoofed-source flood: state must stay within max_tracked_keys, evictions reported."""
    data = load_config()
    config = parse_config(
        {
            "version": 1,
            "settings": {"max_tracked_keys": 1000},
            "rules": [
                {
                    "id": "FLOOD",
                    "title": "flood",
                    "type": "threshold",
                    "params": {"window_seconds": 60, "threshold": 50},
                }
            ],
        }
    )
    assert data.rules  # default config untouched
    path = tmp_path / "flood.log"
    generate_web_log(path, 100_000, distinct_ips=100_000, seed=1)
    report = Analyzer(config).run([path])
    assert report.state_evictions.get("FLOOD", 0) > 0


def test_many_files_merge(tmp_path: Path) -> None:
    files = []
    for index in range(20):
        path = tmp_path / f"web{index}.log"
        generate_web_log(path, 5_000, seed=index)
        files.append(path)
    started = time.perf_counter()
    report = Analyzer(load_config()).run(files)
    assert report.total_events == 100_000
    assert time.perf_counter() - started < 60

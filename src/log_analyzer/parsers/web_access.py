"""Apache/Nginx access log parser (Common and Combined Log Format).

Edge cases handled deliberately (each has a test):

* Request targets containing **unencoded spaces** - real in the sample
  (``/search?q=' UNION SELECT * FROM users--``). A naive ``split()`` breaks;
  we anchor on the trailing ``HTTP/x.y`` instead.
* **Escaped quotes** inside the request (``\\"``), as Apache writes them.
* **Non-HTTP garbage** in the request field (scanners send raw TLS / binary).
  Kept as an event with ``request_malformed=True`` rather than dropped, because
  that itself is a reconnaissance signal.
* ``-`` for response size.
* Month names parsed via a fixed table, **not** ``strptime('%b')``, which is
  locale-dependent and silently breaks on non-English hosts.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, timezone
from typing import ClassVar
from urllib.parse import urlsplit

from log_analyzer.errors import ParseError
from log_analyzer.models import LogEvent, Outcome
from log_analyzer.parsers.base import LogParser
from log_analyzer.textutil import decode_url

MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}  # fmt: skip

_LINE_RE = re.compile(
    r"^(?P<ip>\S+) (?P<ident>\S+) (?P<authuser>\S+) "
    r"\[(?P<ts>[^\]]+)\] "
    r'"(?P<request>(?:[^"\\]|\\.)*+)" '
    r"(?P<status>\d{3}) (?P<size>\d+|-)"
    r'(?: "(?P<referer>(?:[^"\\]|\\.)*+)" "(?P<agent>(?:[^"\\]|\\.)*+)")?'
    r"\s*$"
)
_REQUEST_RE = re.compile(r"^(?P<method>[A-Za-z]+) (?P<target>.*) (?P<protocol>HTTP/\d(?:\.\d)?)$")
_TS_RE = re.compile(
    r"^(?P<day>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<year>\d{4}):"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2}) (?P<sign>[+-])(?P<oh>\d{2})(?P<om>\d{2})$"
)


def parse_clf_timestamp(value: str) -> datetime:
    match = _TS_RE.match(value)
    if not match:
        raise ParseError(f"invalid timestamp {value!r}")
    month = MONTHS.get(match["mon"].lower())
    if month is None:
        raise ParseError(f"invalid month {match['mon']!r}")
    offset = timedelta(hours=int(match["oh"]), minutes=int(match["om"]))
    if match["sign"] == "-":
        offset = -offset
    try:
        local = datetime(
            int(match["year"]), month, int(match["day"]),
            int(match["h"]), int(match["m"]), int(match["s"]),
            tzinfo=timezone(offset),
        )  # fmt: skip
    except ValueError as exc:  # e.g. 31/Feb, hour 25
        raise ParseError(f"invalid timestamp {value!r}: {exc}") from None
    return local.astimezone(UTC)


class WebAccessLogParser(LogParser):
    format_name: ClassVar[str] = "web_access"
    source_type: ClassVar[str] = "web_access"

    @classmethod
    def sniff(cls, line: str) -> bool:
        return _LINE_RE.match(line) is not None

    @classmethod
    def sniff_year(cls, line: str) -> int | None:
        match = _LINE_RE.match(line)
        if not match:
            return None
        try:
            return parse_clf_timestamp(match["ts"]).year
        except ParseError:
            return None

    def parse(self, line: str, *, source_file: str, line_number: int) -> LogEvent:
        match = _LINE_RE.match(line)
        if match is None:
            raise ParseError("line does not match Common/Combined Log Format")

        timestamp = parse_clf_timestamp(match["ts"])
        status = int(match["status"])
        size = None if match["size"] == "-" else int(match["size"])

        request = match["request"].replace('\\"', '"')
        attributes: dict[str, object] = {
            "status": status,
            "bytes": size,
            "request": request,
            "referer": match["referer"],
            "user_agent": match["agent"],
            "request_malformed": False,
        }

        req = _REQUEST_RE.match(request)
        if req:
            target = req["target"]
            # urlsplit treats '#' as fragment; attackers can hide payloads after it,
            # so we keep the full target for signatures and only split for convenience.
            split = urlsplit(target)
            attributes.update(
                method=req["method"].upper(),
                target=target,
                path=split.path,
                query=split.query,
                protocol=req["protocol"],
                target_decoded=decode_url(target),
                path_decoded=decode_url(split.path),
            )
        else:
            attributes.update(
                method=None,
                target=request,
                path=None,
                query=None,
                protocol=None,
                target_decoded=decode_url(request),
                path_decoded=None,
                request_malformed=True,
            )

        authuser = match["authuser"]
        return LogEvent(
            timestamp=timestamp,
            source_type=self.source_type,
            source_file=source_file,
            line_number=line_number,
            raw=line,
            action="http_request",
            outcome=Outcome.SUCCESS if status < 400 else Outcome.FAILURE,
            src_ip=match["ip"],
            user=None if authuser == "-" else authuser,
            attributes=attributes,
        )

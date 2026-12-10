"""Linux ``auth.log`` / ``secure`` parser (sshd + sudo over syslog).

Two header styles are accepted:

* Traditional BSD syslog: ``Jul  3 10:00:03 host prog[pid]: msg`` (no year, no TZ)
* RFC 3339 (rsyslog ``RSYSLOG_FileFormat``, journald exports):
  ``2025-07-03T10:00:03.123456+00:00 host prog[pid]: msg``

Message bodies we understand are normalized into semantic actions
(``ssh_login``, ``ssh_invalid_user``, ``ssh_disconnect``, ``sudo``). Syntactically
valid syslog lines with messages we do not model (``CRON``, ``systemd-logind``...)
become ``action="syslog"`` events: they are *not* malformed, merely uninteresting
to the current rule set. That distinction keeps data-quality metrics honest.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, ClassVar

from log_analyzer.errors import ParseError
from log_analyzer.models import LogEvent, Outcome
from log_analyzer.parsers.base import LogParser, ParserContext
from log_analyzer.parsers.web_access import MONTHS

_BSD_HEADER = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2}) {1,2}(?P<day>\d{1,2}) (?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2}) "
    r"(?P<host>\S+) (?P<prog>[\w.\-/]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$"
)
_RFC3339_HEADER = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})) "
    r"(?P<host>\S+) (?P<prog>[\w.\-/]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$"
)

# --- sshd messages -----------------------------------------------------------
_SSH_AUTH = re.compile(
    r"^(?P<result>Failed|Accepted) (?P<method>\S+) for (?P<invalid>invalid user )?"
    r"(?P<user>.*?) from (?P<ip>\S+) port (?P<port>\d+)(?: (?P<proto>\S+))?\s*$"
)
_SSH_INVALID_USER = re.compile(
    r"^Invalid user (?P<user>.*?) from (?P<ip>\S+)(?: port (?P<port>\d+))?\s*$"
)
_SSH_CLOSED = re.compile(
    r"^(?:Connection closed|Disconnected) by (?:(?P<qual>authenticating|invalid) user "
    r"(?P<user>\S+) )?(?P<ip>\S+) port (?P<port>\d+)(?P<preauth> \[preauth\])?\s*$"
)

# --- sudo messages -------------------------------------------------------------
# "johndoe : TTY=pts/0 ; PWD=/home/johndoe ; USER=root ; COMMAND=/bin/cat /etc/shadow"
# "johndoe : 3 incorrect password attempts ; TTY=pts/0 ; PWD=... ; USER=root ; COMMAND=..."
# "johndoe : user NOT in sudoers ; TTY=..."
_SUDO = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<problem>[^;]*?) ; )?TTY=(?P<tty>[^;]*?) ; PWD=(?P<pwd>[^;]*?) ; "
    r"USER=(?P<runas>[^;]*?) ; (?:[A-Z]+=[^;]*? ; )*COMMAND=(?P<command>.*)$"
)

_MAX_SYSLOG_MONTH_GAP = 6  # month going backwards by more than this => new year
_EXCESS_FRACTION = re.compile(r"\.(\d{6})\d+")


class AuthSyslogParser(LogParser):
    format_name: ClassVar[str] = "auth_syslog"
    source_type: ClassVar[str] = "auth"

    def __init__(self, context: ParserContext) -> None:
        super().__init__(context)
        self._year = context.default_year
        self._last_month: int | None = None
        self._tz = timezone(timedelta(minutes=context.utc_offset_minutes))

    # -- detection -----------------------------------------------------------
    @classmethod
    def sniff(cls, line: str) -> bool:
        return bool(_BSD_HEADER.match(line) or _RFC3339_HEADER.match(line))

    @classmethod
    def sniff_year(cls, line: str) -> int | None:
        match = _RFC3339_HEADER.match(line)
        return int(match["ts"][:4]) if match else None

    # -- parsing ---------------------------------------------------------------
    def parse(self, line: str, *, source_file: str, line_number: int) -> LogEvent:
        header = _BSD_HEADER.match(line)
        if header:
            timestamp = self._bsd_timestamp(header)
        else:
            header = _RFC3339_HEADER.match(line)
            if header is None:
                raise ParseError("line does not match syslog header format")
            timestamp = self._rfc3339_timestamp(header["ts"])

        program = header["prog"]
        message = header["msg"]
        base: dict[str, Any] = {
            "host": header["host"],
            "program": program,
            "pid": int(header["pid"]) if header["pid"] else None,
            "message": message,
        }

        action, outcome, src_ip, user, extra = self._interpret(program, message)
        base.update(extra)
        return LogEvent(
            timestamp=timestamp,
            source_type=self.source_type,
            source_file=source_file,
            line_number=line_number,
            raw=line,
            action=action,
            outcome=outcome,
            src_ip=src_ip,
            user=user,
            attributes=base,
        )

    def _bsd_timestamp(self, header: re.Match[str]) -> datetime:
        month = MONTHS.get(header["mon"].lower())
        if month is None:
            raise ParseError(f"invalid month {header['mon']!r}")
        # Year rollover: Dec -> Jan inside one file means the year advanced.
        if self._last_month is not None and self._last_month - month > _MAX_SYSLOG_MONTH_GAP:
            self._year += 1
        self._last_month = month
        try:
            local = datetime(
                self._year, month, int(header["day"]),
                int(header["h"]), int(header["m"]), int(header["s"]),
                tzinfo=self._tz,
            )  # fmt: skip
        except ValueError as exc:
            raise ParseError(f"invalid timestamp: {exc}") from None
        return local.astimezone(UTC)

    @staticmethod
    def _rfc3339_timestamp(value: str) -> datetime:
        # fromisoformat accepts at most microsecond precision; journald emits nanoseconds.
        normalized = _EXCESS_FRACTION.sub(r".\1", value)
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ParseError(f"invalid timestamp {value!r}: {exc}") from None
        return parsed.astimezone(UTC)

    # -- semantic interpretation --------------------------------------------
    @staticmethod
    def _interpret(
        program: str, message: str
    ) -> tuple[str, Outcome, str | None, str | None, dict[str, Any]]:
        if program == "sshd":
            if m := _SSH_AUTH.match(message):
                return (
                    "ssh_login",
                    Outcome.SUCCESS if m["result"] == "Accepted" else Outcome.FAILURE,
                    m["ip"],
                    m["user"] or None,
                    {
                        "auth_method": m["method"],
                        "invalid_user": m["invalid"] is not None,
                        "src_port": int(m["port"]),
                        "protocol": m["proto"],
                    },
                )
            if m := _SSH_INVALID_USER.match(message):
                return (
                    "ssh_invalid_user",
                    Outcome.FAILURE,
                    m["ip"],
                    m["user"] or None,
                    {"invalid_user": True, "src_port": int(m["port"]) if m["port"] else None},
                )
            if m := _SSH_CLOSED.match(message):
                return (
                    "ssh_disconnect",
                    Outcome.UNKNOWN,
                    m["ip"],
                    m["user"],
                    {"src_port": int(m["port"]), "preauth": m["preauth"] is not None},
                )
        elif program == "sudo" and (m := _SUDO.match(message)):
            problem = (m["problem"] or "").strip()
            return (
                "sudo",
                Outcome.FAILURE if problem else Outcome.SUCCESS,
                None,
                m["user"],
                {
                    "tty": m["tty"],
                    "pwd": m["pwd"],
                    "run_as": m["runas"],
                    "command": m["command"],
                    "sudo_problem": problem or None,
                },
            )
        return "syslog", Outcome.UNKNOWN, None, None, {}

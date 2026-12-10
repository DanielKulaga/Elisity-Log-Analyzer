from __future__ import annotations

from datetime import UTC, datetime

import pytest

from log_analyzer.errors import ParseError
from log_analyzer.models import LogEvent, Outcome
from log_analyzer.parsers import AuthSyslogParser, ParserContext


def make_parser(year: int = 2025, offset_minutes: int = 0) -> AuthSyslogParser:
    return AuthSyslogParser(ParserContext(default_year=year, utc_offset_minutes=offset_minutes))


def parse(line: str, parser: AuthSyslogParser | None = None) -> LogEvent:
    return (parser or make_parser()).parse(line, source_file="auth.log", line_number=1)


class TestSshd:
    def test_failed_password(self) -> None:
        event = parse(
            "Jul  3 10:00:03 server sshd[1234]: Failed password for admin from 10.0.0.50 port 52341 ssh2"
        )
        assert event.timestamp == datetime(2025, 7, 3, 10, 0, 3, tzinfo=UTC)
        assert (event.action, event.outcome) == ("ssh_login", Outcome.FAILURE)
        assert (event.src_ip, event.user) == ("10.0.0.50", "admin")
        assert event.get("auth_method") == "password"
        assert event.get("invalid_user") is False
        assert event.get("src_port") == 52341
        assert event.get("pid") == 1234
        assert event.get("host") == "server"

    def test_failed_password_invalid_user(self) -> None:
        event = parse(
            "Jul  3 10:00:09 server sshd[1235]: Failed password for invalid user test "
            "from 203.0.113.5 port 44123 ssh2"
        )
        assert event.user == "test"
        assert event.get("invalid_user") is True

    @pytest.mark.parametrize("method", ["password", "publickey", "keyboard-interactive/pam"])
    def test_accepted(self, method: str) -> None:
        event = parse(
            f"Jul  3 10:00:07 server sshd[1]: Accepted {method} for deploy from 1.2.3.4 port 22 ssh2"
        )
        assert event.outcome is Outcome.SUCCESS
        assert event.get("auth_method") == method

    def test_username_with_spaces_is_captured_whole(self) -> None:
        event = parse(
            "Jul  3 10:00:07 server sshd[1]: Failed password for invalid user a b c from 1.2.3.4 port 22 ssh2"
        )
        assert event.user == "a b c"
        assert event.src_ip == "1.2.3.4"

    def test_invalid_user_message(self) -> None:
        event = parse("Jul  3 10:00:07 server sshd[1]: Invalid user oracle from 1.2.3.4 port 4242")
        assert (event.action, event.user, event.get("invalid_user")) == (
            "ssh_invalid_user",
            "oracle",
            True,
        )

    def test_connection_closed_preauth(self) -> None:
        event = parse(
            "Jul  3 10:00:25 server sshd[1245]: Connection closed by 10.0.0.50 port 52345 [preauth]"
        )
        assert event.action == "ssh_disconnect"
        assert event.get("preauth") is True
        assert event.src_ip == "10.0.0.50"


class TestSudo:
    def test_successful_command(self) -> None:
        event = parse(
            "Jul  3 10:00:15 server sudo: johndoe : TTY=pts/0 ; PWD=/home/johndoe ; USER=root ; "
            "COMMAND=/bin/cat /etc/shadow"
        )
        assert (event.action, event.outcome, event.user) == ("sudo", Outcome.SUCCESS, "johndoe")
        assert event.get("command") == "/bin/cat /etc/shadow"
        assert event.get("run_as") == "root"
        assert event.src_ip is None

    def test_incorrect_password_attempts_is_failure(self) -> None:
        event = parse(
            "Jul  3 10:00:15 server sudo: mallory : 3 incorrect password attempts ; TTY=pts/0 ; "
            "PWD=/tmp ; USER=root ; COMMAND=/bin/bash"
        )
        assert event.outcome is Outcome.FAILURE
        assert event.get("sudo_problem") == "3 incorrect password attempts"

    def test_extra_env_fields_before_command(self) -> None:
        event = parse(
            "Jul  3 10:00:15 server sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; ENV=FOO=1 ; "
            "COMMAND=/usr/bin/id"
        )
        assert event.get("command") == "/usr/bin/id"


class TestHeadersAndTime:
    def test_unmodelled_program_is_generic_event_not_malformed(self) -> None:
        event = parse("Jul  3 10:00:00 server CRON[99]: pam_unix(cron:session): session opened")
        assert event.action == "syslog"
        assert event.get("program") == "CRON"

    def test_rfc3339_header_with_nanoseconds(self) -> None:
        event = parse(
            "2025-07-03T12:00:03.123456789+02:00 server sshd[1]: Failed password for x from 1.1.1.1 port 1 ssh2"
        )
        assert event.timestamp == datetime(2025, 7, 3, 10, 0, 3, 123456, tzinfo=UTC)

    def test_configured_utc_offset_is_applied(self) -> None:
        event = parse(
            "Jul  3 12:00:00 h sshd[1]: Invalid user x from 1.1.1.1",
            make_parser(offset_minutes=120),
        )
        assert event.timestamp == datetime(2025, 7, 3, 10, 0, 0, tzinfo=UTC)

    def test_year_rolls_over_from_december_to_january(self) -> None:
        parser = make_parser(year=2024)
        december = parse("Dec 31 23:59:59 h CRON[1]: x", parser)
        january = parse("Jan  1 00:00:01 h CRON[1]: y", parser)
        assert december.timestamp.year == 2024
        assert january.timestamp.year == 2025

    @pytest.mark.parametrize(
        "line",
        ["", "garbage", "Foo  3 10:00:00 h sshd[1]: x", "Feb 30 10:00:00 h sshd[1]: x",
         "Jul  3 10:00 h sshd[1]: x"],
    )  # fmt: skip
    def test_malformed(self, line: str) -> None:
        with pytest.raises(ParseError):
            parse(line)

    def test_feb_29_valid_only_in_leap_year(self) -> None:
        assert parse("Feb 29 10:00:00 h CRON[1]: x", make_parser(year=2024)).timestamp.day == 29
        with pytest.raises(ParseError):
            parse("Feb 29 10:00:00 h CRON[1]: x", make_parser(year=2025))

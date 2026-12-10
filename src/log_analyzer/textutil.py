"""Small, security-relevant text helpers.

Log content is attacker-controlled. Two consequences handled here:

1. **Evasion via encoding** - ``/%2e%2e/%2e%2e/etc/passwd`` must be detected the
   same as ``/../../etc/passwd``. We decode iteratively (bounded) so that
   double-encoding does not bypass signatures.
2. **Output injection** - raw log text printed to a terminal can carry ANSI/OSC
   escape sequences (clear screen, fake output, hyperlink spoofing). Anything
   derived from log content is sanitized before being rendered as text.
"""

from __future__ import annotations

import re
from urllib.parse import unquote_plus

MAX_DECODE_ROUNDS = 3

# C0/C1 control characters except TAB. DEL (0x7f) included. Covers ESC (0x1b),
# which starts ANSI CSI/OSC sequences, and CSI (0x9b).
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def decode_url(value: str, max_rounds: int = MAX_DECODE_ROUNDS) -> str:
    """Percent-decode until stable (max ``max_rounds``), normalizing backslashes.

    Bounded so a deliberately deep encoding chain cannot cause unbounded work.
    """
    if "%" not in value and "+" not in value:
        # Fast path (most request lines): ``unquote_plus`` only rewrites '%XX' and '+'.
        return value.replace("\\", "/")
    current = value
    for _ in range(max_rounds):
        decoded = unquote_plus(current, errors="replace")
        if decoded == current:
            break
        current = decoded
    return current.replace("\\", "/")


def sanitize_for_terminal(value: str, max_length: int | None = None) -> str:
    """Replace control characters with a visible escape (``\\x1b``) and optionally truncate."""
    cleaned = _CONTROL_CHARS.sub(lambda m: f"\\x{ord(m.group()):02x}", value)
    if max_length is not None and len(cleaned) > max_length:
        return cleaned[: max(0, max_length - 3)] + "..."
    return cleaned

"""Bounded, streaming line reader.

Security / robustness properties (all tested):

* **Bounded memory per line** - ``readline(limit)`` is used, so a 2 GB file with
  no newline cannot be loaded into memory. Oversized lines are truncated and
  the remainder is drained in fixed-size chunks.
* **Encoding tolerant** - invalid UTF-8 is replaced, never fatal.
* **Binary detection** - NUL bytes in the first block => refuse the file
  (probably the wrong file, e.g. a ``wtmp`` or a core dump).
* **Transparent gzip** - rotated logs (``auth.log.2.gz``) are the norm in production.
"""

from __future__ import annotations

import gzip
import io
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from log_analyzer.errors import InputError

GZIP_MAGIC = b"\x1f\x8b"
BINARY_PROBE_BYTES = 8192
_DRAIN_CHUNK = 65536


@dataclass(frozen=True, slots=True)
class RawLine:
    number: int
    text: str
    truncated: bool


def validate_input_path(path: Path) -> None:
    if not path.exists():
        raise InputError(f"{path}: file not found")
    if path.is_dir():
        raise InputError(f"{path}: is a directory")
    if not path.is_file():
        raise InputError(f"{path}: not a regular file")


def _open_binary(path: Path) -> BinaryIO:
    try:
        handle: BinaryIO = path.open("rb")
    except OSError as exc:
        raise InputError(f"{path}: cannot open ({exc.strerror or exc})") from exc
    with handle:
        magic = handle.read(2)
    if magic == GZIP_MAGIC:
        # gzip.open owns its file handle; GzipFile(fileobj=...) would leak the fd on close.
        return gzip.open(path, "rb")  # type: ignore[return-value]
    try:
        return path.open("rb")
    except OSError as exc:
        raise InputError(f"{path}: cannot open ({exc.strerror or exc})") from exc


def _check_not_binary(handle: BinaryIO, path: Path) -> None:
    try:
        probe = handle.peek(BINARY_PROBE_BYTES)[:BINARY_PROBE_BYTES]  # type: ignore[attr-defined]
    except (AttributeError, io.UnsupportedOperation):  # pragma: no cover - defensive
        return
    except (OSError, EOFError) as exc:
        raise InputError(f"{path}: unreadable ({exc})") from exc
    if b"\x00" in probe:
        raise InputError(f"{path}: looks like a binary file (NUL bytes found)")


def iter_lines(path: Path, max_line_length: int) -> Iterator[RawLine]:
    """Yield decoded, newline-stripped lines with 1-based line numbers.

    ``max_line_length`` is in bytes (the unit that actually bounds memory).
    """
    validate_input_path(path)
    handle = _open_binary(path)
    with handle:
        _check_not_binary(handle, path)
        number = 0
        while True:
            try:
                chunk = handle.readline(max_line_length + 1)
            except (OSError, EOFError, gzip.BadGzipFile) as exc:
                raise InputError(f"{path}: read error after line {number} ({exc})") from exc
            if not chunk:
                return
            number += 1
            truncated = False
            if len(chunk) > max_line_length and not chunk.endswith(b"\n"):
                truncated = True
                chunk = chunk[:max_line_length]
                _drain_rest_of_line(handle)
            text = chunk.decode("utf-8", errors="replace").rstrip("\r\n")
            yield RawLine(number=number, text=text, truncated=truncated)


def _drain_rest_of_line(handle: BinaryIO) -> None:
    while True:
        rest = handle.readline(_DRAIN_CHUNK)
        if not rest or rest.endswith(b"\n"):
            return


def read_sample(path: Path, max_lines: int, max_line_length: int) -> list[str]:
    """Read up to ``max_lines`` lines for format/year sniffing."""
    sample: list[str] = []
    for raw in iter_lines(path, max_line_length):
        sample.append(raw.text)
        if len(sample) >= max_lines:
            break
    return sample

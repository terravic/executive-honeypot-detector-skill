"""OPSEC PII sanitization, defensive input validation, and secure file purging.

This module guarantees that sensitive contact details, numeric identifiers, and
caller-registered entity names are stripped prior to session storage, logging,
or report rendering.
"""

from __future__ import annotations

import logging
import os
import re
import stat
import tempfile
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import BinaryIO, TextIO

from scripts import SessionError, ValidationError

logger = logging.getLogger("honeypot_skill.sanitizer")

MAX_NARRATIVE_LENGTH = 20000
MAX_EXCERPT_LENGTH = 280
MAX_JSON_FILE_BYTES = 2 * 1024 * 1024
_PURGE_CHUNK_SIZE = 65536
_PURGE_ZERO_CHUNK = b"\x00" * _PURGE_CHUNK_SIZE

# Linear-time URL redaction: match each URL once without backtracking, then
# inspect only the post-scheme body for sensitive credential parameters.
_URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_SENSITIVE_URL_PARAM_PATTERN = re.compile(
    r"(?:token|key|secret|auth|session|sig)=[^\s<>\"']+",
    re.IGNORECASE,
)

# Linear-time @-anchored email redaction components.
_EMAIL_LOCAL_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-"
)
_EMAIL_DOMAIN_PATTERN = re.compile(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", re.IGNORECASE)

# Precompiled patterns ordered from most specific to most general to avoid
# partial overlaps during deterministic redaction.
_REDACTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "[REDACTED_SSN]",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    (
        "[REDACTED_CARD]",
        re.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b"),
    ),
    (
        "[REDACTED_IP]",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
        ),
    ),
    (
        "[REDACTED_PHONE]",
        re.compile(
            r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}(?!\w)"
            r"|(?<!\w)555[-\s]01\d{2}(?!\w)"
        ),
    ),
)


@dataclass(frozen=True)
class SanitizationResult:
    """Outcome of OPSEC sanitization over a single text payload."""

    sanitized_text: str
    redaction_count: int
    redacted_categories: dict[str, int]


def validate_narrative(text: object, max_length: int = MAX_NARRATIVE_LENGTH) -> str:
    """Validate that an incoming executive narrative is a safe, non-empty string."""
    if not isinstance(text, str):
        raise ValidationError("Narrative input must be a UTF-8 text string.")
    if "\x00" in text:
        raise ValidationError("Narrative input contains illegal null byte characters.")
    stripped = text.strip()
    if not stripped:
        raise ValidationError("Narrative input must not be empty or whitespace-only.")
    if len(stripped) > max_length:
        raise ValidationError(
            f"Narrative input exceeds maximum permitted length of {max_length} characters."
        )
    return stripped


def normalize_sensitive_terms(terms: Iterable[str] | None) -> list[str]:
    """Normalize and deduplicate caller-provided sensitive entity strings."""
    if terms is None:
        return []
    if isinstance(terms, (str, bytes, bytearray, Mapping)) or not isinstance(
        terms, Iterable
    ):
        raise ValidationError(
            "sensitive_terms must be a sequence or iterable of strings, "
            "not a bare string, bytes, or mapping."
        )
    cleaned: list[str] = []
    seen: set[str] = set()
    for term in terms:
        if not isinstance(term, str):
            raise ValidationError("All sensitive_terms entries must be strings.")
        candidate = term.strip()
        if len(candidate) < 2:
            continue
        key = candidate.lower()
        if key not in seen:
            seen.add(key)
            cleaned.append(candidate)
    # Longest-first ordering ensures multi-word names mask cleanly before tokens.
    cleaned.sort(key=len, reverse=True)
    return cleaned


@lru_cache(maxsize=64)
def _compile_sensitive_terms_pattern(terms: tuple[str, ...]) -> re.Pattern[str]:
    """Compile normalized longest-first entity terms into a single alternation regex."""
    alternation = "|".join(re.escape(term) for term in terms)
    return re.compile(r"(?<!\w)(?:" + alternation + r")(?!\w)", re.IGNORECASE)


def _redact_sensitive_urls(text: str) -> tuple[str, int]:
    """Redact URLs containing sensitive credential parameters in O(N) time."""
    count = 0

    def _replace(match: re.Match[str]) -> str:
        nonlocal count
        url = match.group(0)
        scheme_end = url.index("://") + 3
        if _SENSITIVE_URL_PARAM_PATTERN.search(url, scheme_end):
            count += 1
            return "[REDACTED_URL]"
        return url

    return _URL_PATTERN.sub(_replace, text), count


def _redact_emails(text: str) -> tuple[str, int]:
    """Redact email addresses in O(N) time by anchoring on '@' within [cursor, N)."""
    parts: list[str] = []
    cursor = 0
    search_pos = 0
    count = 0

    while (at_pos := text.find("@", search_pos)) != -1:
        start = at_pos
        while start > cursor and text[start - 1] in _EMAIL_LOCAL_CHARS:
            start -= 1
        if start == at_pos:
            search_pos = at_pos + 1
            continue

        domain_match = _EMAIL_DOMAIN_PATTERN.match(text, at_pos + 1)
        if domain_match is None:
            search_pos = at_pos + 1
            continue

        end = domain_match.end()
        parts.append(text[cursor:start])
        parts.append("[REDACTED_EMAIL]")
        cursor = end
        search_pos = end
        count += 1

    if count == 0:
        return text, 0
    parts.append(text[cursor:])
    return "".join(parts), count


def sanitize_text(
    text: str,
    sensitive_terms: Iterable[str] | None = None,
) -> SanitizationResult:
    """Redact PII tokens and configured entity terms from text deterministically."""
    if not isinstance(text, str):
        raise ValidationError("Text passed to sanitize_text must be a string.")

    current, url_count = _redact_sensitive_urls(text)
    current, email_count = _redact_emails(current)
    total_count = url_count + email_count
    categories: dict[str, int] = {}
    if url_count > 0:
        categories["[REDACTED_URL]"] = url_count
    if email_count > 0:
        categories["[REDACTED_EMAIL]"] = email_count

    for token, pattern in _REDACTION_RULES:
        current, count = pattern.subn(token, current)
        if count > 0:
            total_count += count
            categories[token] = categories.get(token, 0) + count

    normalized_terms = normalize_sensitive_terms(sensitive_terms)
    if normalized_terms:
        term_pattern = _compile_sensitive_terms_pattern(tuple(normalized_terms))
        current, count = term_pattern.subn("[REDACTED_ENTITY]", current)
        if count > 0:
            total_count += count
            categories["[REDACTED_ENTITY]"] = (
                categories.get("[REDACTED_ENTITY]", 0) + count
            )

    if total_count > 0:
        logger.info("Redacted %d sensitive token(s) from text input.", total_count)

    return SanitizationResult(
        sanitized_text=current,
        redaction_count=total_count,
        redacted_categories=categories,
    )


def make_safe_excerpt(sanitized_text: str, max_chars: int = MAX_EXCERPT_LENGTH) -> str:
    """Truncate already-sanitized text into a concise, single-line excerpt."""
    compact = " ".join(sanitized_text.split())
    if len(compact) <= max_chars:
        return compact
    return compact[: max_chars - 3].rstrip() + "..."


def validate_safe_path(
    raw_path: str | Path,
    must_exist: bool = False,
    allowed_base: Path | None = None,
) -> Path:
    """Validate a filesystem path against null bytes, directory targets, and traversal."""
    if raw_path is None:
        raise ValidationError("File path cannot be None.")
    raw_str = str(raw_path).strip()
    if not raw_str:
        raise ValidationError("File path cannot be empty.")
    if "\x00" in raw_str:
        raise ValidationError("File path contains illegal null bytes.")

    candidate = Path(raw_str)
    if ".." in candidate.parts:
        raise ValidationError(
            "Relative parent traversal ('..') is prohibited in file paths."
        )
    try:
        if candidate.is_symlink():
            raise ValidationError(
                f"Symbolic links are prohibited in file paths: {candidate}"
            )
        if not candidate.is_absolute():
            for parent in candidate.parents:
                if parent != Path(".") and parent.is_symlink():
                    raise ValidationError(
                        f"Symbolic links are prohibited in file paths: {parent}"
                    )

        resolved = candidate.resolve()

        if allowed_base is not None:
            base_resolved = Path(allowed_base).resolve()
            if not resolved.is_relative_to(base_resolved):
                raise ValidationError(
                    f"Path escapes permitted base directory: {base_resolved}"
                )

        if resolved.exists() and resolved.is_dir():
            raise ValidationError(f"Expected a file path, received directory: {resolved}")

        if must_exist and not resolved.exists():
            raise SessionError(f"Required file does not exist: {resolved}")
    except (OSError, ValueError) as exc:
        raise ValidationError(f"Invalid or inaccessible file path ({raw_str!r}): {exc}") from exc

    return resolved


def _open_regular_fd(path: Path) -> tuple[int, int]:
    """Open a regular file read-only without following symlinks, O_TEXT, or FIFO hangs."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, open_flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValidationError(
                f"Expected a regular file, received non-regular path: {path}"
            )
        return fd, st.st_size
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def open_regular_text_file(
    path: Path,
    encoding: str = "utf-8-sig",
) -> Iterator[TextIO]:
    """Yield an open text stream for a verified regular file."""
    fd, _ = _open_regular_fd(path)
    try:
        with open(fd, "r", encoding=encoding, closefd=False) as handle:
            yield handle
    finally:
        os.close(fd)


def read_bounded_regular_text(
    path: Path,
    max_bytes: int = MAX_JSON_FILE_BYTES,
    encoding: str = "utf-8-sig",
) -> str:
    """Read a regular UTF-8 file safely with O_NOFOLLOW, O_NONBLOCK, and a byte cap."""
    fd, file_size = _open_regular_fd(path)
    try:
        if file_size > max_bytes:
            raise ValidationError(
                f"File exceeds maximum permitted size of {max_bytes} bytes: {path}"
            )
        with open(fd, "rb", closefd=False) as handle:
            data = handle.read(max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise ValidationError(
            f"File exceeds maximum permitted size of {max_bytes} bytes: {path}"
        )
    return data.decode(encoding)


def stage_atomic_write_bytes(target: Path, data: bytes) -> Path:
    """Write bytes to a same-directory temporary file, flushed and closed for os.replace."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(target.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        try:
            with open(fd, "wb", closefd=False) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            os.close(fd)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return tmp_path


def atomic_write_bytes(target: Path, data: bytes) -> None:
    """Atomically write bytes to target using a same-directory temp file and os.replace."""
    tmp_path = stage_atomic_write_bytes(target, data)
    try:
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _write_all(handle: BinaryIO, view: memoryview) -> None:
    """Write the complete memoryview slice, handling short writes on raw streams."""
    total_written = 0
    while total_written < len(view):
        written = handle.write(view[total_written:])
        if written is None or written <= 0:
            raise OSError("Short write (0 bytes) while zero-filling file.")
        total_written += written


def _zero_fill_handle(handle: BinaryIO, file_size: int) -> None:
    """Overwrite file_size bytes of an open binary handle with zeros and fsync."""
    if file_size <= 0:
        return
    handle.seek(0)
    zero_view = memoryview(_PURGE_ZERO_CHUNK)
    full_chunks, remainder = divmod(file_size, _PURGE_CHUNK_SIZE)
    for _ in range(full_chunks):
        _write_all(handle, zero_view)
    if remainder:
        _write_all(handle, zero_view[:remainder])
    handle.flush()
    os.fsync(handle.fileno())


def secure_purge_file(raw_path: str | Path) -> dict[str, object]:
    """Overwrite an ephemeral session file with zero bytes and delete it."""
    target = validate_safe_path(raw_path, must_exist=True)
    if not target.is_file():
        raise SessionError(f"Target path is not a regular file: {target}")

    open_flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(target, open_flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise SessionError(f"Target path is not a regular file: {target}")
            file_size = st.st_size
            with open(fd, "r+b", closefd=False) as handle:
                _zero_fill_handle(handle, file_size)
        finally:
            os.close(fd)
        target.unlink()
    except OSError as exc:
        raise SessionError(f"Failed to securely purge session file: {exc}") from exc

    logger.info("Securely purged ephemeral session file (%d bytes).", file_size)
    return {
        "purged": True,
        "bytes_overwritten": file_size,
        "file_name": target.name,
    }

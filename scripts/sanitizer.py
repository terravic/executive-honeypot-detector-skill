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
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Iterable

from scripts import SessionError, ValidationError

logger = logging.getLogger("honeypot_skill.sanitizer")

MAX_NARRATIVE_LENGTH = 20000
MAX_EXCERPT_LENGTH = 280
_PURGE_CHUNK_SIZE = 65536
_PURGE_ZERO_CHUNK = b"\x00" * _PURGE_CHUNK_SIZE

# Precompiled patterns ordered from most specific to most general to avoid
# partial overlaps during deterministic redaction.
_REDACTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "[REDACTED_URL]",
        re.compile(
            r"https?://[^\s<>\"']+(?:token|key|secret|auth|session|sig)=[^\s<>\"']+",
            re.IGNORECASE,
        ),
    ),
    (
        "[REDACTED_EMAIL]",
        re.compile(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            re.IGNORECASE,
        ),
    ),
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
    if not terms:
        return []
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


def sanitize_text(
    text: str,
    sensitive_terms: Iterable[str] | None = None,
) -> SanitizationResult:
    """Redact PII tokens and configured entity terms from text deterministically."""
    if not isinstance(text, str):
        raise ValidationError("Text passed to sanitize_text must be a string.")

    current = text
    total_count = 0
    categories: dict[str, int] = {}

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
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        if fd >= 0:
            os.close(fd)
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
            with os.fdopen(fd, "r+b") as handle:
                # Ownership of fd has transferred to handle; prevent double-close in finally.
                fd = -1
                remaining = file_size
                while remaining > 0:
                    if remaining >= _PURGE_CHUNK_SIZE:
                        handle.write(_PURGE_ZERO_CHUNK)
                        remaining -= _PURGE_CHUNK_SIZE
                    else:
                        handle.write(b"\x00" * remaining)
                        remaining = 0
                if file_size > 0:
                    handle.flush()
                    os.fsync(handle.fileno())
        finally:
            if fd >= 0:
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

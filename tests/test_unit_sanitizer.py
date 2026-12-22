"""Unit tests for OPSEC PII sanitization, validation, and secure purging."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import BinaryIO

import pytest

from scripts import SessionError, ValidationError, get_assets_dir
from scripts.sanitizer import (
    _PURGE_CHUNK_SIZE,
    _zero_fill_handle,
    atomic_write_bytes,
    make_safe_excerpt,
    normalize_sensitive_terms,
    open_regular_text_file,
    read_bounded_regular_text,
    sanitize_text,
    secure_purge_file,
    validate_narrative,
    validate_safe_path,
)


def test_sanitize_text_redacts_all_synthetic_pii_categories() -> None:
    raw = (
        "Avery Placeholder from Apex Synthetic Corp sent synthetic.exec@example.invalid, "
        "called +1-202-555-0142 and 555-0199, logged IP 192.0.2.42, mentioned 000-00-0000, "
        "card 4000-1234-5678-9010, and https://portal.example.invalid/login?token=SYNTHETIC999."
    )
    res = sanitize_text(
        raw, sensitive_terms=["Avery Placeholder", "Apex Synthetic Corp"]
    )

    assert res.redaction_count >= 8
    for forbidden in (
        "Avery Placeholder",
        "Apex Synthetic Corp",
        "synthetic.exec@example.invalid",
        "555-0142",
        "555-0199",
        "192.0.2.42",
        "000-00-0000",
        "4000-1234-5678-9010",
        "SYNTHETIC999",
    ):
        assert forbidden not in res.sanitized_text

    assert "[REDACTED_ENTITY]" in res.sanitized_text
    assert "[REDACTED_EMAIL]" in res.sanitized_text
    assert "[REDACTED_PHONE]" in res.sanitized_text
    assert "[REDACTED_IP]" in res.sanitized_text
    assert "[REDACTED_SSN]" in res.sanitized_text
    assert "[REDACTED_CARD]" in res.sanitized_text
    assert "[REDACTED_URL]" in res.sanitized_text


def test_validate_narrative_rejects_empty_oversized_and_null_bytes() -> None:
    with pytest.raises(ValidationError):
        validate_narrative("")
    with pytest.raises(ValidationError):
        validate_narrative("   \n\t  ")
    with pytest.raises(ValidationError):
        validate_narrative("hello\x00world")
    with pytest.raises(ValidationError):
        validate_narrative("x" * 20001)
    assert validate_narrative("  valid executive statement  ") == "valid executive statement"


def test_normalize_sensitive_terms_deduplicates_and_orders_longest_first() -> None:
    terms = normalize_sensitive_terms(["Apex", "apex synthetic corp", "a", "APEX"])
    assert terms == ["apex synthetic corp", "Apex"]


def test_validate_safe_path_blocks_traversal_and_directories(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        validate_safe_path("../outside.json")
    with pytest.raises(ValidationError):
        validate_safe_path("sessions/../../secret.json")
    with pytest.raises(ValidationError):
        validate_safe_path(tmp_path)  # Directory, not file
    with pytest.raises(SessionError):
        validate_safe_path(tmp_path / "missing.json", must_exist=True)


def test_secure_purge_file_overwrites_and_deletes(tmp_path: Path) -> None:
    session_file = tmp_path / "ephemeral.json"
    session_file.write_text('{"session_id": "diag-test"}', encoding="utf-8")
    assert session_file.exists()

    details = secure_purge_file(session_file)
    assert details["purged"] is True
    assert details["bytes_overwritten"] > 0
    assert not session_file.exists()

    with pytest.raises(SessionError):
        secure_purge_file(session_file)


def test_make_safe_excerpt_truncates_cleanly() -> None:
    text = "word " * 100
    excerpt = make_safe_excerpt(text, max_chars=50)
    assert len(excerpt) <= 50
    assert excerpt.endswith("...")


def test_validate_safe_path_rejects_symlinks_and_relative_symlink_parents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    victim = outside_dir / "victim.txt"
    victim.write_text("sensitive", encoding="utf-8")

    live_link = tmp_path / "live_link.json"
    try:
        live_link.symlink_to(victim)
    except OSError as exc:
        pytest.skip(f"Symlink creation unavailable on this host: {exc}")
    with pytest.raises(ValidationError):
        validate_safe_path(live_link, must_exist=True)

    dangling_link = tmp_path / "dangling_link.json"
    dangling_link.symlink_to(tmp_path / "missing_target.json")
    with pytest.raises(ValidationError):
        validate_safe_path(dangling_link, must_exist=False)

    work_dir = tmp_path / "work"
    work_dir.mkdir()
    dir_link = work_dir / "linked_dir"
    dir_link.symlink_to(outside_dir)
    monkeypatch.chdir(work_dir)
    with pytest.raises(ValidationError):
        validate_safe_path("linked_dir/victim.txt", must_exist=True)


def test_secure_purge_file_refuses_symlink_without_touching_target(
    tmp_path: Path,
) -> None:
    victim = tmp_path / "victim_outside.txt"
    victim.write_text("DO_NOT_DESTROY", encoding="utf-8")
    link = tmp_path / "session_link.json"
    try:
        link.symlink_to(victim)
    except OSError as exc:
        pytest.skip(f"Symlink creation unavailable on this host: {exc}")

    with pytest.raises(ValidationError):
        secure_purge_file(link)

    assert victim.exists()
    assert victim.read_text(encoding="utf-8") == "DO_NOT_DESTROY"
    assert link.is_symlink()


def test_atomic_write_bytes_and_get_assets_dir_boundary_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "nested" / "atomic.json"
    atomic_write_bytes(target, b'{"v": 1}')
    assert target.read_bytes() == b'{"v": 1}'
    atomic_write_bytes(target, b'{"v": 2}')
    assert target.read_bytes() == b'{"v": 2}'
    assert [p.name for p in target.parent.iterdir()] == ["atomic.json"]

    with pytest.raises(ValidationError):
        get_assets_dir("bad\x00dir")

    monkeypatch.setattr(
        Path,
        "expanduser",
        lambda self: (_ for _ in ()).throw(RuntimeError("no home")),
    )
    with pytest.raises(ValidationError):
        get_assets_dir("~/custom_assets")

    monkeypatch.setenv("HONEYPOT_SKILL_ASSETS_DIR", "~/env_assets")
    with pytest.raises(ValidationError):
        get_assets_dir()


def test_normalize_sensitive_terms_rejects_bare_strings_and_bytes() -> None:
    assert normalize_sensitive_terms(None) == []
    assert normalize_sensitive_terms([]) == []
    for bad in (
        "Apex Corp",
        "",
        b"Apex Corp",
        bytearray(b"Apex"),
        {"partner": "Apex Corp"},
        {},
        123,
    ):
        with pytest.raises(ValidationError):
            normalize_sensitive_terms(bad)  # type: ignore[arg-type]


def test_sanitize_text_linear_time_on_adversarial_url_and_email_inputs() -> None:
    # Benign URLs must remain intact while credential-bearing URLs and emails are redacted.
    benign = "Reference https://example.invalid/docs/overview for context."
    assert sanitize_text(benign).sanitized_text == benign

    mixed = (
        "Docs https://example.invalid/docs/overview "
        "auth https://portal.example.invalid/login?token=SECRET123 "
        "direct https://token=SYNTHETIC999 "
        "mail +alias@example.invalid"
    )
    mixed_res = sanitize_text(mixed)
    assert mixed_res.sanitized_text == (
        "Docs https://example.invalid/docs/overview "
        "auth [REDACTED_URL] "
        "direct [REDACTED_URL] "
        "mail [REDACTED_EMAIL]"
    )
    assert mixed_res.redaction_count == 3
    assert mixed_res.redacted_categories == {
        "[REDACTED_URL]": 2,
        "[REDACTED_EMAIL]": 1,
    }

    # Adjacent and URL-encoded email addresses separated by local-part punctuation
    # must all be redacted without leaving trailing PII unmasked.
    for adjacent in (
        "alice@example.invalid-bob@example.invalid",
        "alice@example.invalid+bob@example.invalid",
        "alice@example.invalid.a@example.invalid",
        "https://example.invalid/share?to=alice@example.invalid%20bob@example.invalid",
    ):
        adj_res = sanitize_text(adjacent)
        assert adj_res.redaction_count == 2, adjacent
        assert adj_res.redacted_categories == {"[REDACTED_EMAIL]": 2}, adjacent
        assert "alice@example.invalid" not in adj_res.sanitized_text
        assert "bob@example.invalid" not in adj_res.sanitized_text
        assert "a@example.invalid" not in adj_res.sanitized_text

    adversarial_email = "a." * 10000
    adversarial_at_email = "a@" + ("a." * 5000)
    adversarial_url = "http://" * 5000
    t0 = time.perf_counter()
    assert sanitize_text(adversarial_email).redaction_count == 0
    assert sanitize_text(adversarial_at_email).redaction_count == 0
    assert sanitize_text(adversarial_url).redaction_count == 0
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.25, f"Adversarial URL/email sanitization took {elapsed:.3f}s"


def test_zero_fill_handle_seeks_to_start_and_handles_short_writes(tmp_path: Path) -> None:
    target = tmp_path / "seek_wipe.bin"
    payload = b"SENSITIVE_PLAINTEXT_PAYLOAD"
    target.write_bytes(payload)

    # Even when the handle cursor is mid-file, _zero_fill_handle must wipe from offset 0.
    with target.open("r+b") as handle:
        assert handle.read(9) == b"SENSITIVE"
        _zero_fill_handle(handle, len(payload))
    assert target.read_bytes() == b"\x00" * len(payload)

    # Multi-chunk payload exercises both full-chunk and remainder slices.
    multi_chunk_payload = b"A" * (_PURGE_CHUNK_SIZE + 17)
    target.write_bytes(multi_chunk_payload)
    with target.open("r+b") as handle:
        _zero_fill_handle(handle, len(multi_chunk_payload))
    assert target.read_bytes() == b"\x00" * len(multi_chunk_payload)

    # Zero-byte early return leaves an empty file untouched without error.
    empty_target = tmp_path / "empty.bin"
    empty_target.write_bytes(b"")
    with empty_target.open("r+b") as handle:
        _zero_fill_handle(handle, 0)
    assert empty_target.read_bytes() == b""

    # Raw/partial-write stream must still zero every byte via write-all loop.
    target.write_bytes(payload)

    class _ShortWriteWrapper:
        def __init__(self, inner: BinaryIO, step: int | None) -> None:
            self._inner = inner
            self._step = step

        def seek(self, offset: int) -> int:
            return self._inner.seek(offset)

        def write(self, data: memoryview) -> int | None:
            if self._step is None:
                return None
            if self._step == 0:
                return 0
            return self._inner.write(data[: self._step])

        def flush(self) -> None:
            self._inner.flush()

        def fileno(self) -> int:
            return self._inner.fileno()

    with target.open("r+b") as inner:
        _zero_fill_handle(_ShortWriteWrapper(inner, step=4), len(payload))  # type: ignore[arg-type]
    assert target.read_bytes() == b"\x00" * len(payload)

    for bad_step in (0, None):
        with target.open("r+b") as inner:
            with pytest.raises(OSError):
                _zero_fill_handle(_ShortWriteWrapper(inner, step=bad_step), len(payload))  # type: ignore[arg-type]


def test_read_bounded_regular_text_enforces_size_cap_and_rejects_fifo(
    tmp_path: Path,
) -> None:
    small = tmp_path / "small.json"
    small.write_bytes(b"\xef\xbb\xbf{\"ok\": true}")
    assert read_bounded_regular_text(small, max_bytes=64) == '{"ok": true}'

    # Invalid encoding in open_regular_text_file must surface LookupError, never EBADF double-close.
    with pytest.raises(LookupError):
        with open_regular_text_file(small, encoding="nonexistent-encoding-xyz"):
            pass

    oversized = tmp_path / "oversized.json"
    oversized.write_bytes(b"x" * 65)
    with pytest.raises(ValidationError):
        read_bounded_regular_text(oversized, max_bytes=64)

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "data.fifo"
        try:
            os.mkfifo(fifo)
        except OSError:
            fifo = None
        if fifo is not None:
            with pytest.raises(ValidationError):
                read_bounded_regular_text(fifo, max_bytes=64)

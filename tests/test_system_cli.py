"""End-to-end CLI smoke and system tests across synthetic scenarios."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CLI_PATH = PROJECT_ROOT / "scripts" / "honeypot_cli.py"
FIXTURES_PATH = PROJECT_ROOT / "tests" / "fixtures" / "synthetic_scenarios.json"


def _run_cli(
    args: list[str],
    env_overrides: dict[str, str] | None = None,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        [sys.executable, str(CLI_PATH), *args],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        timeout=timeout,
        check=False,
    )


def _load_scenarios() -> dict[str, dict[str, Any]]:
    raw = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
    return {s["id"]: s for s in raw["scenarios"]}


def test_cli_validate_taxonomy_smoke() -> None:
    proc = _run_cli(["validate-taxonomy"])
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["status"] == "ok"
    assert payload["indicator_count"] == 32


def test_cli_end_to_end_synthetic_scenarios(tmp_path: Path) -> None:
    scenarios = _load_scenarios()

    for sc_id, sc in scenarios.items():
        session_file = tmp_path / f"{sc_id}_session.json"
        md_out = tmp_path / f"{sc_id}_report.md"
        json_out = tmp_path / f"{sc_id}_report.json"

        init_args = [
            "init-session",
            "--risk-profile",
            sc["risk_profile"],
            "--session-file",
            str(session_file),
        ]
        if sc.get("sensitive_terms"):
            init_args.extend(["--sensitive-terms", *sc["sensitive_terms"]])

        init_proc = _run_cli(init_args)
        assert init_proc.returncode == 0, init_proc.stderr
        assert session_file.exists()

        for turn in sc["turns"]:
            turn_args = [
                "analyze-turn",
                "--session-file",
                str(session_file),
                "--narrative",
                turn["narrative"],
            ]
            if turn.get("observations"):
                turn_args.extend(
                    ["--observations-json", json.dumps(turn["observations"])]
                )
            t_proc = _run_cli(turn_args)
            assert t_proc.returncode == 0, t_proc.stderr

        rep_proc = _run_cli(
            [
                "generate-report",
                "--session-file",
                str(session_file),
                "--output-md",
                str(md_out),
                "--output-json",
                str(json_out),
                "--purge-session",
            ]
        )
        assert rep_proc.returncode == 0, rep_proc.stderr
        # Ephemeral session file must be purged immediately upon report generation.
        assert not session_file.exists()
        assert md_out.is_file()
        assert json_out.is_file()

        report_json = json.loads(json_out.read_text(encoding="utf-8"))
        report_md = md_out.read_text(encoding="utf-8")

        # Validate exact normalization of posteriors.
        assert abs(sum(report_json["posteriors"].values()) - 1.0) < 1e-4

        if "expected_classification" in sc:
            expected_cls = sc["expected_classification"]
            assert report_json["classification"]["id"] == expected_cls, sc_id
            assert (
                report_json["posteriors"][expected_cls] >= sc["min_expected_posterior"]
            ), f"{sc_id} posterior too low: {report_json['posteriors']}"

        if "expected_confidence_level" in sc:
            assert (
                report_json["confidence"]["level"] == sc["expected_confidence_level"]
            )

        if "expected_insufficient_data" in sc:
            assert (
                report_json["confidence"]["insufficient_data"]
                is sc["expected_insufficient_data"]
            )

        if "expected_canary_recommended" in sc:
            assert (
                report_json["canary_protocol"]["recommended"]
                is sc["expected_canary_recommended"]
            )

        if "forbidden_output_tokens" in sc:
            assert report_json["opsec_metadata"]["redaction_count"] >= 6
            for token in sc["forbidden_output_tokens"]:
                assert token not in report_md
                assert token not in json.dumps(report_json)


def test_cli_stateless_score_and_error_exit_codes(tmp_path: Path) -> None:
    # Standalone scoring works without session files.
    ok_proc = _run_cli(
        [
            "score",
            "--observations-json",
            '[{"id":"AV-01","status":"present","confidence":0.9},{"id":"TP-02","status":"present","confidence":0.95}]',
        ]
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    assert json.loads(ok_proc.stdout)["status"] == "ok"

    # Empty narrative exits non-zero (exit code 2).
    session_file = tmp_path / "err_session.json"
    _run_cli(["init-session", "--session-file", str(session_file)])
    empty_proc = _run_cli(
        ["analyze-turn", "--session-file", str(session_file), "--narrative", "   "]
    )
    assert empty_proc.returncode == 2

    # Corrupted session JSON exits non-zero (exit code 2).
    bad_json_proc = _run_cli(
        ["analyze-turn", "--session-json", "{broken", "--narrative", "Met overseas."]
    )
    assert bad_json_proc.returncode == 2

    # Path traversal attempt exits non-zero (exit code 2).
    trav_proc = _run_cli(
        ["init-session", "--session-file", "../illegal_traversal.json"]
    )
    assert trav_proc.returncode == 2

    # Standalone purge works cleanly and fails safely on missing file.
    purge_ok = _run_cli(["purge-session", "--session-file", str(session_file)])
    assert purge_ok.returncode == 0
    purge_missing = _run_cli(["purge-session", "--session-file", str(session_file)])
    assert purge_missing.returncode == 2


def test_cli_env_var_validation_and_empty_overrides() -> None:
    for bad_level in ("BASIC_FORMAT", "TOTALLY_INVALID", ""):
        proc = _run_cli(
            ["validate-taxonomy"],
            env_overrides={"HONEYPOT_SKILL_LOG_LEVEL": bad_level},
        )
        assert proc.returncode == 2
        err = json.loads(proc.stderr)
        assert err["error_type"] == "ValidationError"

    empty_env_assets = _run_cli(
        ["validate-taxonomy"],
        env_overrides={"HONEYPOT_SKILL_ASSETS_DIR": ""},
    )
    assert empty_env_assets.returncode == 2
    assert json.loads(empty_env_assets.stderr)["error_type"] == "ValidationError"

    empty_flag_assets = _run_cli(["--assets-dir", "", "validate-taxonomy"])
    assert empty_flag_assets.returncode == 2


def test_cli_contract_unknown_coverage_purge_ordering_and_flag_conflicts(
    tmp_path: Path,
) -> None:
    # 'unknown' observations must not inflate tier coverage.
    unknown_obs = json.dumps(
        [
            {"id": "AV-01", "status": "unknown"},
            {"id": "LV-01", "status": "unknown"},
            {"id": "IE-01", "status": "unknown"},
        ]
    )
    unk_proc = _run_cli(["score", "--observations-json", unknown_obs])
    assert unk_proc.returncode == 0, unk_proc.stderr
    assess = json.loads(unk_proc.stdout)["risk_assessment"]
    assert assess["confidence"]["core_tiers_covered"] == 0
    assert assess["confidence"]["insufficient_data"] is True
    assert assess["confidence"]["level"] == "low"

    # Conflicting flags and invalid UTF-8 narrative files fail closed with exit 2.
    session_file = tmp_path / "conflict_session.json"
    init_p = _run_cli(["init-session", "--session-file", str(session_file)])
    assert init_p.returncode == 0, init_p.stderr
    session_json_str = session_file.read_text(encoding="utf-8")

    dual_session = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--session-json",
            "{BROKEN",
            "--narrative",
            "Met abroad.",
        ]
    )
    assert dual_session.returncode == 2

    bad_utf8 = tmp_path / "bad_utf8.txt"
    bad_utf8.write_bytes(b"\xff\xfe\xfd")
    utf8_proc = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative-file",
            str(bad_utf8),
        ]
    )
    assert utf8_proc.returncode == 2
    assert json.loads(utf8_proc.stderr)["error_type"] == "ValidationError"

    dual_narr = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative",
            "Inline",
            "--narrative-file",
            str(bad_utf8),
        ]
    )
    assert dual_narr.returncode == 2

    purge_stateless = _run_cli(
        ["generate-report", "--session-json", session_json_str, "--purge-session"]
    )
    assert purge_stateless.returncode == 2

    # NaN confidence in session JSON must fail closed with exit 2 (never emit NaN JSON).
    nan_session = json.loads(session_json_str)
    nan_session["indicators"] = {
        "AV-01": {"id": "AV-01", "status": "present", "confidence": float("nan")}
    }
    nan_file = tmp_path / "nan_session.json"
    nan_file.write_text(json.dumps(nan_session, allow_nan=True), encoding="utf-8")
    nan_proc = _run_cli(["score", "--session-file", str(nan_file)])
    assert nan_proc.returncode == 2

    # Read-only session file with --purge-session must not write a lying output JSON.
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        ro_session = tmp_path / "ro_session.json"
        ro_session.write_text(session_json_str, encoding="utf-8")
        ro_out = tmp_path / "should_not_exist.json"
        ro_session.chmod(0o444)
        try:
            ro_proc = _run_cli(
                [
                    "generate-report",
                    "--session-file",
                    str(ro_session),
                    "--output-json",
                    str(ro_out),
                    "--purge-session",
                ]
            )
            assert ro_proc.returncode == 2
            assert ro_session.exists()
            assert not ro_out.exists()
        finally:
            ro_session.chmod(0o644)


def test_cli_narrative_file_rejects_oversized_with_straddling_whitespace_and_preserves_valid_padding(
    tmp_path: Path,
) -> None:
    session_file = tmp_path / "bound_session.json"
    init_p = _run_cli(["init-session", "--session-file", str(session_file)])
    assert init_p.returncode == 0, init_p.stderr

    # Oversized file whose whitespace straddles MAX_NARRATIVE_LENGTH must fail closed
    # instead of being silently truncated down to <= 20,000 chars.
    straddle_file = tmp_path / "oversized_straddle.txt"
    straddle_file.write_text(("a" * 19999) + "\n\n" + "extra", encoding="utf-8")
    over_proc = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative-file",
            str(straddle_file),
        ]
    )
    assert over_proc.returncode == 2
    assert json.loads(over_proc.stderr)["error_type"] == "ValidationError"

    # Large internal whitespace gap pushing stripped length over 20,000 must also fail closed.
    gap_file = tmp_path / "oversized_gap.txt"
    gap_file.write_text("start" + (" " * 25000) + "end", encoding="utf-8")
    gap_proc = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative-file",
            str(gap_file),
        ]
    )
    assert gap_proc.returncode == 2
    assert json.loads(gap_proc.stderr)["error_type"] == "ValidationError"

    # Valid narrative with heavy leading/trailing whitespace must succeed cleanly.
    padded_file = tmp_path / "valid_padded.txt"
    padded_file.write_text(
        (" " * 25000) + "We met at a hotel bar during a conference overseas." + (" " * 25000),
        encoding="utf-8",
    )
    ok_proc = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative-file",
            str(padded_file),
        ]
    )
    assert ok_proc.returncode == 0, ok_proc.stderr
    payload = json.loads(ok_proc.stdout)
    assert any(m["id"] == "AV-01" for m in payload["turn_analysis"]["matched_indicators"])


def test_cli_bom_narrative_null_observations_and_safe_purge_staging(
    tmp_path: Path,
) -> None:
    session_file = tmp_path / "bom_session.json"
    init_p = _run_cli(["init-session", "--session-file", str(session_file)])
    assert init_p.returncode == 0, init_p.stderr

    # UTF-8 BOM narrative file must decode cleanly without leading BOM pollution.
    bom_narr = tmp_path / "bom_narr.txt"
    bom_narr.write_bytes(
        b"\xef\xbb\xbfWe met at a hotel bar during a conference overseas."
    )
    bom_proc = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative-file",
            str(bom_narr),
        ]
    )
    assert bom_proc.returncode == 0, bom_proc.stderr
    turn_out = json.loads(bom_proc.stdout)
    assert not turn_out["turn_analysis"]["sanitized_excerpt"].startswith("\ufeff")

    # BOM-only + whitespace narrative file must fail closed as empty (exit 2).
    bom_empty = tmp_path / "bom_empty.txt"
    bom_empty.write_bytes(b"\xef\xbb\xbf   \n\t ")
    empty_proc = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative-file",
            str(bom_empty),
        ]
    )
    assert empty_proc.returncode == 2
    assert json.loads(empty_proc.stderr)["error_type"] == "ValidationError"

    # Explicit --observations-json null must fail closed in both score and analyze-turn.
    null_score = _run_cli(["score", "--observations-json", "null"])
    assert null_score.returncode == 2
    assert json.loads(null_score.stderr)["error_type"] == "ValidationError"

    null_turn = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative",
            "Met abroad.",
            "--observations-json",
            "null",
        ]
    )
    assert null_turn.returncode == 2
    assert json.loads(null_turn.stderr)["error_type"] == "ValidationError"

    # Output path colliding with --session-file must fail closed without purging session.
    collide_proc = _run_cli(
        [
            "generate-report",
            "--session-file",
            str(session_file),
            "--output-json",
            str(session_file),
            "--purge-session",
        ]
    )
    assert collide_proc.returncode == 2
    assert session_file.exists()

    # Unwritable output directory must fail closed BEFORE purging the session file.
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        ro_dir = tmp_path / "ro_out_dir"
        ro_dir.mkdir()
        ro_dir.chmod(0o555)
        try:
            fail_out = _run_cli(
                [
                    "generate-report",
                    "--session-file",
                    str(session_file),
                    "--output-json",
                    str(ro_dir / "report.json"),
                    "--purge-session",
                ]
            )
            assert fail_out.returncode == 2
            assert session_file.exists()
        finally:
            ro_dir.chmod(0o755)


def test_cli_rejects_excessive_raw_whitespace_fifo_and_hardlink_collisions(
    tmp_path: Path,
) -> None:
    session_file = tmp_path / "hardened_session.json"
    init_p = _run_cli(["init-session", "--session-file", str(session_file)])
    assert init_p.returncode == 0, init_p.stderr

    # Huge leading/trailing whitespace exceeding the raw I/O cap must fail closed.
    huge_ws = tmp_path / "huge_ws.txt"
    huge_ws.write_text((" " * 350_000) + "Met overseas.", encoding="utf-8")
    ws_proc = _run_cli(
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative-file",
            str(huge_ws),
        ]
    )
    assert ws_proc.returncode == 2
    assert json.loads(ws_proc.stderr)["error_type"] == "ValidationError"

    # Named pipes (FIFOs) must be rejected immediately without hanging.
    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "narrative.fifo"
        try:
            os.mkfifo(fifo_path)
        except OSError:
            fifo_path = None
        if fifo_path is not None:
            fifo_proc = _run_cli(
                [
                    "analyze-turn",
                    "--session-file",
                    str(session_file),
                    "--narrative-file",
                    str(fifo_path),
                ],
                timeout=5.0,
            )
            assert fifo_proc.returncode == 2
            assert json.loads(fifo_proc.stderr)["error_type"] == "ValidationError"

    # Hard-linked output paths colliding with --session-file or each other must fail closed.
    if hasattr(os, "link"):
        session_alias = tmp_path / "session_hardlink.json"
        try:
            os.link(session_file, session_alias)
        except OSError:
            session_alias = None
        if session_alias is not None:
            hl_proc = _run_cli(
                [
                    "generate-report",
                    "--session-file",
                    str(session_file),
                    "--output-json",
                    str(session_alias),
                    "--purge-session",
                ]
            )
            assert hl_proc.returncode == 2
            assert session_file.exists()

        md_file = tmp_path / "out_a.md"
        md_file.write_text("existing", encoding="utf-8")
        json_alias = tmp_path / "out_b.json"
        try:
            os.link(md_file, json_alias)
        except OSError:
            json_alias = None
        if json_alias is not None:
            pair_proc = _run_cli(
                [
                    "generate-report",
                    "--session-file",
                    str(session_file),
                    "--output-md",
                    str(md_file),
                    "--output-json",
                    str(json_alias),
                ]
            )
            assert pair_proc.returncode == 2

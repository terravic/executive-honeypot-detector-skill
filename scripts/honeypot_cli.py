"""Unified command-line interface for the Counterintelligence Honeypot Diagnostic Skill.

Provides deterministic, harness-agnostic subcommands returning structured JSON on
stdout and standard exit codes (0 success, 1 internal error, 2 validation error).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TextIO

# Ensure relative imports succeed whether executed as `python3 scripts/honeypot_cli.py`
# or `python3 -m scripts.honeypot_cli` from the repository root.
_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from scripts import (
    VALID_LOG_LEVEL_CHOICES,
    SessionError,
    SkillError,
    ValidationError,
    configure_logging,
    emit_error,
    emit_json,
)
from scripts.bayesian_scorer import score_indicators
from scripts.interview_engine import (
    create_session,
    load_session_from_file,
    load_session_from_json,
    process_turn,
    save_session_to_file,
)
from scripts.report_generator import generate_report
from scripts.sanitizer import (
    MAX_NARRATIVE_LENGTH,
    open_regular_text_file,
    secure_purge_file,
    stage_atomic_write_bytes,
    validate_safe_path,
)
from scripts.taxonomy_engine import (
    LoadedAssets,
    load_and_validate_assets,
    validate_structured_observations,
)

_NARRATIVE_READ_CHUNK_CHARS = 8192


def _parse_observations_json(raw: str | None) -> Any:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValidationError(
            f"Invalid JSON passed to --observations-json: {exc}"
        ) from exc
    if parsed is None:
        raise ValidationError("--observations-json must be a JSON array, not null.")
    return parsed


def _load_session_from_args(
    args: argparse.Namespace,
    assets: LoadedAssets | None = None,
) -> dict[str, Any]:
    has_file = args.session_file is not None
    has_json = args.session_json is not None
    if has_file and has_json:
        raise ValidationError(
            "Provide either --session-file or --session-json, not both."
        )
    if has_file:
        return load_session_from_file(args.session_file, assets=assets)
    if has_json:
        return load_session_from_json(args.session_json, assets=assets)
    raise ValidationError(
        "Either --session-file or --session-json must be provided."
    )


def _read_stripped_bounded(
    handle: TextIO,
    max_length: int = MAX_NARRATIVE_LENGTH,
    max_raw_chars: int | None = None,
) -> str:
    """Stream-read and strip text while bounding RAM, raw I/O, and stripped length.

    Trailing whitespace at EOF is discarded without unbounded buffering; once
    non-whitespace follows it, internal whitespace counts toward max_length, so
    pending_ws_len keeps accumulating even after pending_ws is cleared past max_length.
    """
    raw_limit = (
        max(max_length * 16, 256_000) if max_raw_chars is None else max_raw_chars
    )
    parts: list[str] = []
    pending_ws: list[str] = []
    content_len = 0
    pending_ws_len = 0
    total_chars_read = 0

    while chunk := handle.read(_NARRATIVE_READ_CHUNK_CHARS):
        total_chars_read += len(chunk)
        if total_chars_read > raw_limit:
            raise ValidationError(
                f"Narrative input exceeds maximum raw size of {raw_limit} characters."
            )
        if "\x00" in chunk:
            raise ValidationError(
                "Narrative input contains illegal null byte characters."
            )
        if content_len == 0:
            chunk = chunk.lstrip()
            if not chunk:
                continue
        rstripped = chunk.rstrip()
        if not rstripped:
            pending_ws_len += len(chunk)
            if content_len + pending_ws_len <= max_length:
                pending_ws.append(chunk)
            elif pending_ws:
                pending_ws.clear()
            continue

        new_content_len = content_len + pending_ws_len + len(rstripped)
        if new_content_len > max_length:
            raise ValidationError(
                f"Narrative input exceeds maximum permitted length of {max_length} characters."
            )
        if pending_ws:
            parts.extend(pending_ws)
            pending_ws.clear()
        parts.append(rstripped)
        content_len = new_content_len
        trailing_ws = chunk[len(rstripped) :]
        pending_ws_len = len(trailing_ws)
        if trailing_ws and content_len + pending_ws_len <= max_length:
            pending_ws.append(trailing_ws)

    return "".join(parts)


def _read_bounded_narrative(narrative_path: Path) -> str:
    """Read a regular narrative file in bounded chunks without symlink/FIFO hazards."""
    try:
        with open_regular_text_file(narrative_path) as handle:
            return _read_stripped_bounded(handle)
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError(
            f"Unable to read narrative file ({narrative_path}): {exc}"
        ) from exc


def _load_narrative_from_args(args: argparse.Namespace) -> str:
    if args.narrative is not None and args.narrative_file is not None:
        raise ValidationError("Provide either --narrative or --narrative-file, not both.")
    if args.narrative is not None:
        return args.narrative
    if args.narrative_file is not None:
        narrative_path = validate_safe_path(args.narrative_file, must_exist=True)
        return _read_bounded_narrative(narrative_path)
    raise ValidationError("Either --narrative or --narrative-file must be provided.")


def _cmd_validate_taxonomy(args: argparse.Namespace) -> int:
    assets = load_and_validate_assets(args.assets_dir)
    tier_counts = dict(Counter(ind.tier for ind in assets.indicators_by_id.values()))

    emit_json(
        {
            "status": "ok",
            "schema_version": assets.taxonomy.get("schema_version"),
            "indicator_count": len(assets.indicators_by_id),
            "tier_counts": tier_counts,
            "prior_profiles": sorted(assets.taxonomy["prior_profiles"].keys()),
            "probe_count": len(assets.probes_config["probes"]),
            "dynamic_rule_count": len(assets.probes_config["dynamic_followup_rules"]),
        }
    )
    return 0


def _cmd_init_session(args: argparse.Namespace) -> int:
    assets = load_and_validate_assets(args.assets_dir)
    sensitive_terms = args.sensitive_terms or []
    session = create_session(
        risk_profile=args.risk_profile,
        sensitive_terms=sensitive_terms,
        assets=assets,
    )

    saved_path: str | None = None
    if args.session_file is not None:
        path = save_session_to_file(session, args.session_file)
        saved_path = str(path)

    emit_json(
        {
            "status": "ok",
            "session_file": saved_path,
            "session": session,
            "inception_prompt": assets.probes_config["inception_prompt"],
        }
    )
    return 0


def _cmd_analyze_turn(args: argparse.Namespace) -> int:
    assets = load_and_validate_assets(args.assets_dir)
    session = _load_session_from_args(args, assets=assets)
    narrative_text = _load_narrative_from_args(args)

    observations = _parse_observations_json(args.observations_json)
    result = process_turn(
        session=session,
        narrative=narrative_text,
        structured_observations=observations,
        assets=assets,
    )

    if args.session_file is not None:
        save_session_to_file(result["session"], args.session_file)

    emit_json(
        {
            "status": "ok",
            "session": result["session"],
            "turn_analysis": result["turn_analysis"],
            "risk_snapshot": result["risk_snapshot"],
            "next_probe": result["next_probe"],
            "ready_for_synthesis": result["ready_for_synthesis"],
        }
    )
    return 0


def _cmd_score(args: argparse.Namespace) -> int:
    assets = load_and_validate_assets(args.assets_dir)
    has_session = args.session_file is not None or args.session_json is not None
    has_obs = args.observations_json is not None
    if has_session and has_obs:
        raise ValidationError(
            "Provide either --observations-json or a session (--session-file/--session-json), not both."
        )
    if has_session:
        session = _load_session_from_args(args, assets=assets)
        indicator_states = session.get("indicators", {})
        risk_profile = args.risk_profile or session.get("risk_profile", "standard")
        covered_tiers = session.get("covered_tiers", [])
    elif has_obs:
        obs_raw = _parse_observations_json(args.observations_json)
        validated = validate_structured_observations(obs_raw, assets.indicators_by_id)
        indicator_states = {
            item["id"]: {
                "id": item["id"],
                "tier": assets.indicators_by_id[item["id"]].tier,
                "status": item["status"],
                "confidence": item["confidence"],
                "source": "structured",
            }
            for item in validated
        }
        risk_profile = args.risk_profile or "standard"
        covered_tiers = sorted(
            {
                v["tier"]
                for v in indicator_states.values()
                if v["status"] in {"present", "absent"}
            }
        )
    else:
        raise ValidationError(
            "Provide --observations-json, --session-file, or --session-json."
        )

    result = score_indicators(
        indicator_states=indicator_states,
        assets=assets,
        risk_profile=risk_profile,
        covered_tiers=covered_tiers,
    )
    emit_json({"status": "ok", "risk_assessment": result})
    return 0


def _same_target_file(a: Path, b: Path) -> bool:
    """Return True if two paths refer to the same file lexically or by inode."""
    if a == b:
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _resolve_report_output_paths(
    args: argparse.Namespace,
) -> tuple[Path | None, Path | None]:
    md_path = (
        validate_safe_path(args.output_md, must_exist=False)
        if args.output_md is not None
        else None
    )
    json_path = (
        validate_safe_path(args.output_json, must_exist=False)
        if args.output_json is not None
        else None
    )
    session_path = (
        validate_safe_path(args.session_file, must_exist=True)
        if args.session_file is not None
        else None
    )
    if md_path is not None and json_path is not None and _same_target_file(md_path, json_path):
        raise ValidationError(
            "--output-md and --output-json must not refer to the same file."
        )
    if session_path is not None and any(
        out_path is not None and _same_target_file(session_path, out_path)
        for out_path in (md_path, json_path)
    ):
        raise ValidationError(
            "Report output paths (--output-md/--output-json) must not collide with --session-file."
        )
    return md_path, json_path


@contextmanager
def _staged_report_outputs(
    outputs: list[tuple[Path, bytes]],
) -> Iterator[None]:
    """Stage output files before yield, commit on success, and unlink temps on error."""
    staged: list[tuple[Path, Path]] = []
    try:
        for dest_path, payload in outputs:
            try:
                tmp_path = stage_atomic_write_bytes(dest_path, payload)
            except OSError as exc:
                raise SessionError(f"Failed to write report output file: {exc}") from exc
            staged.append((tmp_path, dest_path))

        yield

        for tmp_path, dest_path in staged:
            try:
                os.replace(tmp_path, dest_path)
            except OSError as exc:
                raise SessionError(
                    f"Failed to finalize report output file: {exc}"
                ) from exc
        staged.clear()
    finally:
        for tmp_path, _ in staged:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


def _cmd_generate_report(args: argparse.Namespace) -> int:
    if args.purge_session and args.session_file is None:
        raise ValidationError("--purge-session requires --session-file.")

    md_path, json_path = _resolve_report_output_paths(args)
    assets = load_and_validate_assets(args.assets_dir)
    session = _load_session_from_args(args, assets=assets)

    # Render and validate report in memory before touching disk or purging session.
    report_bundle = generate_report(
        session=session,
        assets=assets,
        session_purged=bool(args.purge_session),
    )

    outputs: list[tuple[Path, bytes]] = []
    if md_path is not None:
        outputs.append((md_path, report_bundle["report_markdown"].encode("utf-8")))
    if json_path is not None:
        outputs.append(
            (
                json_path,
                json.dumps(
                    report_bundle["report_json"], indent=2, allow_nan=False
                ).encode("utf-8"),
            )
        )

    # Stage outputs before purging or mutating the session so unwritable output
    # paths never destroy the session file, and purge failures never publish stale outputs.
    purge_details: dict[str, Any] | None = None
    with _staged_report_outputs(outputs):
        if args.purge_session:
            purge_details = secure_purge_file(args.session_file)
        elif args.session_file is not None:
            session["stage"] = "completed"
            save_session_to_file(session, args.session_file)

    emit_json(
        {
            "status": "ok",
            "report_json": report_bundle["report_json"],
            "report_markdown": report_bundle["report_markdown"],
            "session_purged": purge_details is not None,
            "purge_details": purge_details,
        }
    )
    return 0


def _cmd_purge_session(args: argparse.Namespace) -> int:
    details = secure_purge_file(args.session_file)
    emit_json({"status": "ok", "purge_details": details})
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="honeypot_cli.py",
        description="Counterintelligence Honeypot Diagnostic Agent Skill CLI",
    )
    parser.add_argument(
        "--assets-dir",
        default=None,
        help="Optional override path for declarative assets directory.",
    )
    parser.add_argument(
        "--log-level",
        default=None,
        choices=list(VALID_LOG_LEVEL_CHOICES),
        help="Optional logging verbosity sent strictly to stderr.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_val = subparsers.add_parser(
        "validate-taxonomy",
        help="Validate the 32-indicator catalog, probes, and Bayesian calibration.",
    )
    p_val.set_defaults(handler=_cmd_validate_taxonomy)

    p_init = subparsers.add_parser(
        "init-session",
        help="Initialize an ephemeral diagnostic session and return the Stage 1 prompt.",
    )
    p_init.add_argument(
        "--risk-profile",
        default="standard",
        choices=["standard", "high_exposure"],
        help="Baseline executive threat prior profile.",
    )
    p_init.add_argument(
        "--sensitive-terms",
        nargs="*",
        default=[],
        help="Optional sensitive names/entities to redact deterministically during the session.",
    )
    p_init.add_argument(
        "--session-file",
        default=None,
        help="Optional ephemeral JSON path for pause-and-resume state.",
    )
    p_init.set_defaults(handler=_cmd_init_session)

    p_turn = subparsers.add_parser(
        "analyze-turn",
        help="Sanitize a narrative turn, extract indicators, update scores, and select next probe.",
    )
    p_turn.add_argument("--session-file", default=None, help="Ephemeral session JSON file path.")
    p_turn.add_argument("--session-json", default=None, help="Inline ephemeral session JSON string.")
    p_turn.add_argument("--narrative", default=None, help="Executive narrative text for this turn.")
    p_turn.add_argument("--narrative-file", default=None, help="UTF-8 text file containing narrative.")
    p_turn.add_argument(
        "--observations-json",
        default=None,
        help="Optional JSON array of structured indicator observations.",
    )
    p_turn.set_defaults(handler=_cmd_analyze_turn)

    p_score = subparsers.add_parser(
        "score",
        help="Compute Bayesian Threat Matrix posteriors for structured indicators or a session.",
    )
    p_score.add_argument("--session-file", default=None, help="Ephemeral session JSON file path.")
    p_score.add_argument("--session-json", default=None, help="Inline session JSON string.")
    p_score.add_argument("--observations-json", default=None, help="Structured indicator observations JSON.")
    p_score.add_argument(
        "--risk-profile",
        default=None,
        choices=["standard", "high_exposure"],
        help="Optional baseline prior override.",
    )
    p_score.set_defaults(handler=_cmd_score)

    p_rep = subparsers.add_parser(
        "generate-report",
        help="Synthesize final Markdown and JSON executive diagnostic report.",
    )
    p_rep.add_argument("--session-file", default=None, help="Ephemeral session JSON file path.")
    p_rep.add_argument("--session-json", default=None, help="Inline session JSON string.")
    p_rep.add_argument("--output-md", default=None, help="Optional file path to save Markdown report.")
    p_rep.add_argument("--output-json", default=None, help="Optional file path to save JSON report.")
    p_rep.add_argument(
        "--purge-session",
        action="store_true",
        help="Securely overwrite and delete --session-file after generating the report.",
    )
    p_rep.set_defaults(handler=_cmd_generate_report)

    p_purge = subparsers.add_parser(
        "purge-session",
        help="Securely overwrite with zeros and delete an ephemeral session file.",
    )
    p_purge.add_argument("--session-file", required=True, help="Ephemeral session JSON path to wipe.")
    p_purge.set_defaults(handler=_cmd_purge_session)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # Preserve standard argparse exit code (2 on CLI syntax errors, 0 on --help).
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        configure_logging(args.log_level)
        return int(args.handler(args))
    except SkillError as exc:
        emit_error(type(exc).__name__, str(exc))
        return exc.exit_code
    except Exception as exc:  # pragma: no cover - defensive fallback
        emit_error("UnexpectedError", str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())

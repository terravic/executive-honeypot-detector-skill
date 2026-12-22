"""Standalone HTML Dashboard Builder for the Counterintelligence Honeypot Skill.

Runs the deterministic skill engines over either a live/ephemeral session, a
generated JSON report, or the repository's synthetic calibration scenarios, and
emits a self-contained, offline interactive `dashboard.html`. Uses only the
Python 3.10+ standard library.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from scripts import (
    PROJECT_ROOT,
    VALID_LOG_LEVEL_CHOICES,
    SessionError,
    SkillError,
    ValidationError,
    configure_logging,
    emit_error,
    emit_json,
    get_assets_dir,
    utc_now,
)
from scripts.bayesian_scorer import compute_indicator_drivers, score_indicators
from scripts.interview_engine import (
    create_session,
    load_session_from_file,
    load_session_from_json,
    process_turn,
    validate_session_dict,
)
from scripts.report_generator import generate_report
from scripts.sanitizer import (
    atomic_write_bytes,
    read_bounded_regular_text,
    sanitize_text,
    validate_safe_path,
)
from scripts.taxonomy_engine import HYPOTHESIS_IDS, LoadedAssets, load_and_validate_assets

DEFAULT_OUTPUT_PATH = PROJECT_ROOT / "dashboard.html"
DEFAULT_SCENARIOS_PATH = PROJECT_ROOT / "tests" / "fixtures" / "synthetic_scenarios.json"
DATA_PLACEHOLDER = "__DASHBOARD_DATA_JSON__"


def _cmd_reports_dark(cmd: list[str]) -> bool | None:
    """Run an OS appearance command; return True/False, or None if unavailable/timed out."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=1.5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.returncode == 0 and "dark" in proc.stdout.lower()


def detect_system_theme() -> str:
    """Query host OS appearance preference ('light' or 'dark')."""
    platform = sys.platform

    if platform == "darwin":
        return (
            "dark"
            if _cmd_reports_dark(["defaults", "read", "-g", "AppleInterfaceStyle"])
            else "light"
        )

    if platform.startswith("win"):
        try:
            import winreg  # type: ignore[import-not-found]

            key_path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return "dark" if int(val) == 0 else "light"
        except Exception:
            return "light"

    # Linux / POSIX fallback checks: GTK_THEME, gsettings, kdeglobals.
    if "dark" in os.environ.get("GTK_THEME", "").lower():
        return "dark"

    for key in ("color-scheme", "gtk-theme"):
        dark_result = _cmd_reports_dark(
            ["gsettings", "get", "org.gnome.desktop.interface", key]
        )
        if dark_result is True:
            return "dark"
        if dark_result is None:
            break

    try:
        kde_cfg = Path.home() / ".config" / "kdeglobals"
        with kde_cfg.open("r", encoding="utf-8", errors="ignore") as handle:
            for line in handle:
                lowered = line.strip().lower()
                if lowered.startswith("colorscheme=") and "dark" in lowered:
                    return "dark"
    except (OSError, RuntimeError):
        pass

    return "light"


def _scrub_indicator_excerpts(
    indicators: dict[str, dict[str, Any]],
    sensitive_terms: list[str],
) -> dict[str, dict[str, Any]]:
    """Defensively scrub evidence excerpts so zero sensitive_terms survive into datasets."""
    scrubbed: dict[str, dict[str, Any]] = {}
    for ind_id, rec in indicators.items():
        clean_rec = dict(rec)
        excerpt = clean_rec.get("evidence_excerpt")
        if isinstance(excerpt, str):
            clean_rec["evidence_excerpt"] = sanitize_text(
                excerpt, sensitive_terms=sensitive_terms
            ).sanitized_text
        scrubbed[ind_id] = clean_rec
    return scrubbed


def _summarize_matched_indicator(
    rec: dict[str, Any],
    ind_id: str,
    tier: str,
) -> dict[str, Any]:
    return {
        "id": rec.get("id", ind_id),
        "tier": tier,
        "status": rec["status"],
        "confidence": rec.get("confidence", 0.0),
        "source": rec.get("source", "structured"),
        "conflict_flagged": bool(rec.get("conflict_flagged", False)),
    }


def _project_rule(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        "rule_id": rule["rule_id"],
        "vector_label": rule["vector_label"],
        "next_action": rule["next_action"],
    }


def _prior_trajectory_entry(risk_profile: str, assets: LoadedAssets) -> dict[str, Any]:
    baseline = score_indicators({}, assets, risk_profile=risk_profile)
    inception = assets.probes_config["inception_prompt"]
    return {
        "turn": 0,
        "label": "Prior",
        "timestamp": None,
        "sanitized_excerpt": f"Baseline prior profile ({risk_profile}) before narrative evidence.",
        "posteriors": baseline["posteriors"],
        "composite_risk_score": baseline["composite_risk_score"],
        "matched_indicators": [],
        "triggered_dynamic_rules": [],
        "redactions_applied": 0,
        "redacted_categories": {},
        "probe_asked": {
            "probe_id": inception["probe_id"],
            "tier": inception["tier"],
            "question": inception["question"],
        },
        "next_probe": None,
    }


def _build_rules_detail(rule_ids: list[str], assets: LoadedAssets) -> list[dict[str, Any]]:
    rules_by_id = {
        r["rule_id"]: r for r in assets.probes_config.get("dynamic_followup_rules", [])
    }
    return [rules_by_id[rid] for rid in rule_ids if rid in rules_by_id]


def build_scenario_dataset(
    scenario: dict[str, Any],
    assets: LoadedAssets,
) -> dict[str, Any]:
    """Execute a multi-turn scenario through the live skill pipeline and collect telemetry."""
    risk_profile = scenario.get("risk_profile", "standard")
    sensitive_terms = scenario.get("sensitive_terms", [])
    session = create_session(
        risk_profile=risk_profile,
        sensitive_terms=sensitive_terms,
        assets=assets,
    )

    prior_entry = _prior_trajectory_entry(risk_profile, assets)
    trajectory: list[dict[str, Any]] = [prior_entry]
    redacted_totals: Counter[str] = Counter()
    current_probe: dict[str, Any] = dict(prior_entry["probe_asked"])

    for turn in scenario.get("turns", []):
        turn_result = process_turn(
            session=session,
            narrative=turn["narrative"],
            structured_observations=turn.get("observations"),
            assets=assets,
        )
        session = turn_result["session"]
        turn_analysis = turn_result["turn_analysis"]
        risk_snapshot = turn_result["risk_snapshot"]

        for cat, cnt in turn_analysis.get("redacted_categories", {}).items():
            redacted_totals[cat] += int(cnt)

        trajectory.append(
            {
                "turn": turn_analysis["turn"],
                "label": f"Turn {turn_analysis['turn']}",
                "timestamp": session["updated_at"],
                "sanitized_excerpt": turn_analysis["sanitized_excerpt"],
                "posteriors": risk_snapshot["posteriors"],
                "composite_risk_score": risk_snapshot["composite_risk_score"],
                "matched_indicators": [
                    _summarize_matched_indicator(m, m["id"], m["tier"])
                    for m in turn_analysis["matched_indicators"]
                ],
                "triggered_dynamic_rules": turn_analysis["triggered_dynamic_rules"],
                "redactions_applied": turn_analysis["redactions_applied"],
                "redacted_categories": turn_analysis["redacted_categories"],
                "probe_asked": current_probe,
                "next_probe": turn_result["next_probe"],
            }
        )
        if turn_result["next_probe"]:
            current_probe = {
                "probe_id": turn_result["next_probe"]["probe_id"],
                "tier": turn_result["next_probe"]["tier"],
                "question": turn_result["next_probe"]["question"],
            }

    report_bundle = generate_report(session=session, assets=assets, session_purged=True)
    report_json = report_bundle["report_json"]
    all_drivers = compute_indicator_drivers(session.get("indicators", {}), assets)
    scrubbed_indicators = _scrub_indicator_excerpts(
        session.get("indicators", {}), sensitive_terms
    )

    return {
        "id": scenario["id"],
        "label": scenario["label"],
        "source_type": "reference_scenario",
        "risk_profile": risk_profile,
        "session_id": session["session_id"],
        "stage": "completed",
        "generated_at": report_json["generated_at"],
        "priors": trajectory[0]["posteriors"],
        "report": report_json,
        "all_drivers": all_drivers,
        "indicator_states": scrubbed_indicators,
        "trajectory": trajectory,
        "dynamic_rules_triggered": _build_rules_detail(
            session.get("dynamic_rules_triggered", []), assets
        ),
        "covered_tiers": session.get("covered_tiers", []),
        "asked_probe_ids": session.get("asked_probe_ids", []),
        "redacted_categories_totals": dict(redacted_totals),
    }


def build_session_dataset(
    session: dict[str, Any],
    assets: LoadedAssets,
    dataset_id: str = "live_session",
    label: str = "Active Diagnostic Session",
    session_purged: bool = False,
) -> dict[str, Any]:
    """Convert an existing ephemeral session JSON into a complete dashboard dataset."""
    session = validate_session_dict(session, assets=assets)
    risk_profile = session.get("risk_profile", "standard")
    sensitive_terms = session.get("sensitive_terms", [])
    report_bundle = generate_report(
        session=session, assets=assets, session_purged=session_purged
    )
    report_json = report_bundle["report_json"]
    indicators = session.get("indicators", {})
    all_drivers = compute_indicator_drivers(indicators, assets)

    # Reconstruct turn-by-turn trajectory deterministically from session turn_history.
    trajectory: list[dict[str, Any]] = [_prior_trajectory_entry(risk_profile, assets)]
    cumulative_indicators: dict[str, dict[str, Any]] = {}
    cumulative_tiers: set[str] = set()
    rules_with_triggers = [
        (r, frozenset(r.get("trigger_indicators", ())))
        for r in assets.probes_config.get("dynamic_followup_rules", [])
    ]

    for entry in session.get("turn_history", []):
        matched_records: list[dict[str, Any]] = []
        turn_present: set[str] = set()
        for ind_id in entry.get("matched_indicator_ids", ()):
            if ind_id not in indicators or ind_id not in assets.indicators_by_id:
                continue
            rec = indicators[ind_id]
            rec_tier = rec.get("tier") or assets.indicators_by_id[ind_id].tier
            cumulative_indicators[ind_id] = rec
            cumulative_tiers.add(rec_tier)
            if rec.get("status") == "present":
                turn_present.add(ind_id)
            matched_records.append(_summarize_matched_indicator(rec, ind_id, rec_tier))
        risk_snapshot = score_indicators(
            indicator_states=cumulative_indicators,
            assets=assets,
            risk_profile=risk_profile,
            covered_tiers=sorted(cumulative_tiers),
        )
        triggered = [
            _project_rule(rule)
            for rule, triggers in rules_with_triggers
            if not triggers.isdisjoint(turn_present)
        ]
        safe_excerpt = sanitize_text(
            str(entry.get("sanitized_excerpt", "")), sensitive_terms=sensitive_terms
        ).sanitized_text
        trajectory.append(
            {
                "turn": int(entry.get("turn", len(trajectory))),
                "label": f"Turn {entry.get('turn', len(trajectory))}",
                "timestamp": entry.get("timestamp"),
                "sanitized_excerpt": safe_excerpt,
                "posteriors": risk_snapshot["posteriors"],
                "composite_risk_score": risk_snapshot["composite_risk_score"],
                "matched_indicators": matched_records,
                "triggered_dynamic_rules": triggered,
                "redactions_applied": int(entry.get("redactions_in_turn", 0)),
                "redacted_categories": {},
                "probe_asked": None,
                "next_probe": None,
            }
        )

    scrubbed_indicators = _scrub_indicator_excerpts(indicators, sensitive_terms)

    return {
        "id": dataset_id,
        "label": label,
        "source_type": "live_session",
        "risk_profile": risk_profile,
        "session_id": session["session_id"],
        "stage": session.get("stage", "completed"),
        "generated_at": report_json["generated_at"],
        "priors": trajectory[0]["posteriors"],
        "report": report_json,
        "all_drivers": all_drivers,
        "indicator_states": scrubbed_indicators,
        "trajectory": trajectory,
        "dynamic_rules_triggered": _build_rules_detail(
            session.get("dynamic_rules_triggered", []), assets
        ),
        "covered_tiers": session.get("covered_tiers", []),
        "asked_probe_ids": session.get("asked_probe_ids", []),
        "redacted_categories_totals": {},
    }


def _check_finite_number(val: Any, label: str, low: float, high: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValidationError(f"Report field '{label}' must be numeric.")
    fval = float(val)
    if not math.isfinite(fval) or fval < low or fval > high:
        raise ValidationError(f"Report field '{label}' must be within [{low}, {high}].")
    return fval


def _check_non_neg_int(val: Any, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValidationError(f"Report field '{label}' must be a non-negative integer.")
    return val


def _require_str_fields(obj: dict[str, Any], keys: tuple[str, ...], prefix: str) -> None:
    for key in keys:
        if not isinstance(obj.get(key), str):
            raise ValidationError(f"Report JSON '{prefix}.{key}' must be a string.")


def _validate_tier_breakdown(tier_breakdown: Any) -> None:
    if not isinstance(tier_breakdown, list):
        raise ValidationError("Report JSON 'tier_breakdown' must be a list.")
    for idx, tb in enumerate(tier_breakdown):
        if not isinstance(tb, dict):
            raise ValidationError(f"Report JSON 'tier_breakdown[{idx}]' must be an object.")
        if not isinstance(tb.get("tier_id"), str) or not isinstance(tb.get("label"), str):
            raise ValidationError(
                f"Report JSON 'tier_breakdown[{idx}]' missing string tier_id/label."
            )
        if not isinstance(tb.get("covered"), bool):
            raise ValidationError(f"Report JSON 'tier_breakdown[{idx}].covered' must be a boolean.")
        _check_finite_number(tb.get("risk_index"), f"tier_breakdown[{idx}].risk_index", 0.0, 100.0)
        for list_k in ("active_indicators", "disconfirming_indicators"):
            vals = tb.get(list_k)
            if not isinstance(vals, list) or not all(isinstance(v, str) for v in vals):
                raise ValidationError(
                    f"Report JSON 'tier_breakdown[{idx}].{list_k}' must be a list of strings."
                )


def _validate_optional_report_sections(report_obj: dict[str, Any]) -> None:
    if "top_drivers" in report_obj:
        drivers = report_obj["top_drivers"]
        if not isinstance(drivers, list):
            raise ValidationError("Report JSON 'top_drivers' must be a list.")
        for idx, drv in enumerate(drivers):
            if not isinstance(drv, dict) or not isinstance(drv.get("id"), str):
                raise ValidationError(
                    f"Report JSON 'top_drivers[{idx}]' must be an object with string 'id'."
                )
            _check_finite_number(
                drv.get("confidence"), f"top_drivers[{idx}].confidence", 0.0, 1.0
            )

    if "blind_spots" in report_obj:
        bs = report_obj["blind_spots"]
        if not isinstance(bs, list) or not all(isinstance(x, str) for x in bs):
            raise ValidationError("Report JSON 'blind_spots' must be a list of strings.")

    if "countermeasures" in report_obj:
        cms = report_obj["countermeasures"]
        if not isinstance(cms, list):
            raise ValidationError("Report JSON 'countermeasures' must be a list.")
        for idx, ph in enumerate(cms):
            if not isinstance(ph, dict):
                raise ValidationError(f"Report JSON 'countermeasures[{idx}]' must be an object.")
            _require_str_fields(ph, ("phase", "action", "objective"), f"countermeasures[{idx}]")

    if "legal_disclaimer" in report_obj and not isinstance(report_obj["legal_disclaimer"], str):
        raise ValidationError("Report JSON 'legal_disclaimer' must be a string.")
    for opt_str in ("session_id", "generated_at"):
        if opt_str in report_obj and not isinstance(report_obj[opt_str], str):
            raise ValidationError(f"Report JSON '{opt_str}' must be a string.")


def validate_report_dict(report_obj: Any, assets: LoadedAssets) -> dict[str, Any]:
    """Validate standalone diagnostic report JSON before rendering into dashboard HTML."""
    if not isinstance(report_obj, dict):
        raise ValidationError("Report JSON root must be a JSON object.")

    required_keys = {
        "risk_profile",
        "classification",
        "confidence",
        "posteriors",
        "composite_risk_score",
        "tier_breakdown",
        "indicators_summary",
        "canary_protocol",
        "opsec_metadata",
    }
    missing = required_keys - set(report_obj.keys())
    if missing:
        raise ValidationError(f"Report JSON missing required keys: {sorted(missing)}.")

    risk_profile = report_obj["risk_profile"]
    if not isinstance(risk_profile, str) or risk_profile not in assets.taxonomy["prior_profiles"]:
        raise ValidationError(
            f"Report JSON has invalid risk_profile {risk_profile!r}; "
            f"allowed: {sorted(assets.taxonomy['prior_profiles'].keys())}."
        )

    cls = report_obj["classification"]
    if not isinstance(cls, dict) or cls.get("id") not in HYPOTHESIS_IDS:
        raise ValidationError(
            "Report JSON 'classification' must be an object with a valid hypothesis id."
        )
    _require_str_fields(cls, ("label", "posture_summary"), "classification")

    posteriors = report_obj["posteriors"]
    if not isinstance(posteriors, dict) or set(posteriors.keys()) != set(HYPOTHESIS_IDS):
        raise ValidationError(
            f"Report JSON 'posteriors' must define exact hypotheses {HYPOTHESIS_IDS}."
        )
    for h_id in HYPOTHESIS_IDS:
        _check_finite_number(posteriors[h_id], f"posteriors.{h_id}", 0.0, 1.0)

    _check_finite_number(report_obj["composite_risk_score"], "composite_risk_score", 0.0, 100.0)

    conf = report_obj["confidence"]
    if not isinstance(conf, dict):
        raise ValidationError("Report JSON 'confidence' must be an object.")
    conf_level = conf.get("level")
    if not isinstance(conf_level, str) or conf_level not in {"low", "moderate", "high"}:
        raise ValidationError("Report JSON 'confidence.level' must be 'low', 'moderate', or 'high'.")
    if not isinstance(conf.get("insufficient_data"), bool):
        raise ValidationError("Report JSON 'confidence.insufficient_data' must be a boolean.")
    _check_non_neg_int(conf.get("core_tiers_covered"), "confidence.core_tiers_covered")
    _check_non_neg_int(conf.get("core_tiers_total"), "confidence.core_tiers_total")
    _check_finite_number(conf.get("coverage_percent"), "confidence.coverage_percent", 0.0, 100.0)

    ind_sum = report_obj["indicators_summary"]
    if not isinstance(ind_sum, dict):
        raise ValidationError("Report JSON 'indicators_summary' must be an object.")
    for key in ("total_catalog_indicators", "present_count", "absent_count", "unassessed_count"):
        _check_non_neg_int(ind_sum.get(key), f"indicators_summary.{key}")

    _validate_tier_breakdown(report_obj["tier_breakdown"])

    canary = report_obj["canary_protocol"]
    if not isinstance(canary, dict) or not isinstance(canary.get("recommended"), bool):
        raise ValidationError(
            "Report JSON 'canary_protocol' must be an object with boolean 'recommended'."
        )
    _require_str_fields(
        canary,
        ("domain_key", "domain_label", "script", "observation_criteria", "safety_guardrail"),
        "canary_protocol",
    )

    opsec = report_obj["opsec_metadata"]
    if not isinstance(opsec, dict):
        raise ValidationError("Report JSON 'opsec_metadata' must be an object.")
    _check_non_neg_int(opsec.get("redaction_count"), "opsec_metadata.redaction_count")
    _check_non_neg_int(opsec.get("turn_count"), "opsec_metadata.turn_count")
    if not isinstance(opsec.get("session_purged"), bool):
        raise ValidationError("Report JSON 'opsec_metadata.session_purged' must be a boolean.")

    _validate_optional_report_sections(report_obj)
    return report_obj


def build_report_dataset(
    report_json: dict[str, Any],
    assets: LoadedAssets,
    dataset_id: str = "imported_report",
    label: str = "Imported Executive Report",
) -> dict[str, Any]:
    """Convert a standalone generated report JSON into a dashboard dataset."""
    report_json = validate_report_dict(report_json, assets)
    risk_profile = report_json["risk_profile"]
    prior_entry = _prior_trajectory_entry(risk_profile, assets)

    indicator_states: dict[str, dict[str, Any]] = {}
    for tb in report_json.get("tier_breakdown", []):
        for field_name, status_val in (
            ("active_indicators", "present"),
            ("disconfirming_indicators", "absent"),
        ):
            for ind_id in tb.get(field_name, []):
                indicator_states[ind_id] = {
                    "id": ind_id,
                    "tier": tb["tier_id"],
                    "status": status_val,
                    "confidence": 0.85,
                    "source": "structured",
                    "evidence_excerpt": "Imported from finalized diagnostic report.",
                    "conflict_flagged": False,
                }

    for drv in report_json.get("top_drivers", []):
        if drv["id"] in indicator_states:
            indicator_states[drv["id"]]["confidence"] = drv["confidence"]

    all_drivers = compute_indicator_drivers(indicator_states, assets)
    active_ids = {
        k for k, v in indicator_states.items() if v.get("status") == "present"
    }
    triggered_rules = [
        r
        for r in assets.probes_config.get("dynamic_followup_rules", [])
        if active_ids.intersection(r.get("trigger_indicators", ()))
    ]

    trajectory = [
        prior_entry,
        {
            "turn": max(1, int(report_json.get("opsec_metadata", {}).get("turn_count", 1))),
            "label": "Final",
            "timestamp": report_json.get("generated_at"),
            "sanitized_excerpt": "Imported finalized report snapshot (per-turn history not present in standalone report JSON).",
            "posteriors": report_json["posteriors"],
            "composite_risk_score": report_json["composite_risk_score"],
            "matched_indicators": [
                _summarize_matched_indicator(v, k, v["tier"])
                for k, v in sorted(indicator_states.items())
            ],
            "triggered_dynamic_rules": [_project_rule(r) for r in triggered_rules],
            "redactions_applied": int(
                report_json.get("opsec_metadata", {}).get("redaction_count", 0)
            ),
            "redacted_categories": {},
            "probe_asked": None,
            "next_probe": None,
        },
    ]

    return {
        "id": dataset_id,
        "label": label,
        "source_type": "imported_report",
        "risk_profile": risk_profile,
        "session_id": report_json.get("session_id", "report-import"),
        "stage": "completed",
        "generated_at": report_json.get("generated_at", utc_now()),
        "priors": prior_entry["posteriors"],
        "report": report_json,
        "all_drivers": all_drivers,
        "indicator_states": indicator_states,
        "trajectory": trajectory,
        "dynamic_rules_triggered": triggered_rules,
        "covered_tiers": [
            tb["tier_id"]
            for tb in report_json.get("tier_breakdown", [])
            if tb.get("covered")
        ],
        "asked_probe_ids": [],
        "redacted_categories_totals": {},
    }


def _load_reference_scenarios(
    scenarios_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Load and validate synthetic reference scenarios, returning [] if default is absent."""
    raw_path = scenarios_path if scenarios_path is not None else DEFAULT_SCENARIOS_PATH
    sc_path = validate_safe_path(raw_path, must_exist=False)
    try:
        raw = json.loads(read_bounded_regular_text(sc_path))
    except FileNotFoundError as exc:
        if scenarios_path is not None:
            raise ValidationError(
                f"Reference scenarios file not found: {sc_path}"
            ) from exc
        return []
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(
            f"Unable to read or parse reference scenarios ({sc_path}): {exc}"
        ) from exc

    if not isinstance(raw, dict):
        raise ValidationError(
            f"Reference scenarios file ({sc_path}) must be a JSON object with a 'scenarios' list."
        )
    scenarios = raw.get("scenarios", [])
    if not isinstance(scenarios, list):
        raise ValidationError(
            f"Reference scenarios file ({sc_path}) must be a JSON object with a 'scenarios' list."
        )
    for idx, sc in enumerate(scenarios):
        if (
            not isinstance(sc, dict)
            or not isinstance(sc.get("id"), str)
            or not isinstance(sc.get("label"), str)
        ):
            raise ValidationError(
                f"Reference scenario at index {idx} in {sc_path} must be an object with string 'id' and 'label'."
            )
        if "sensitive_terms" in sc:
            terms = sc["sensitive_terms"]
            if not isinstance(terms, list) or not all(isinstance(t, str) for t in terms):
                raise ValidationError(
                    f"Reference scenario at index {idx} in {sc_path} 'sensitive_terms' must be a list of strings."
                )
        if "turns" in sc:
            turns = sc["turns"]
            if not isinstance(turns, list):
                raise ValidationError(
                    f"Reference scenario at index {idx} in {sc_path} 'turns' must be a list of objects."
                )
            for t_idx, turn in enumerate(turns):
                if not isinstance(turn, dict) or not isinstance(turn.get("narrative"), str):
                    raise ValidationError(
                        f"Reference scenario at index {idx} turn {t_idx} in {sc_path} "
                        "must be an object with a string 'narrative'."
                    )
                if (
                    "observations" in turn
                    and turn["observations"] is not None
                    and not isinstance(turn["observations"], list)
                ):
                    raise ValidationError(
                        f"Reference scenario at index {idx} turn {t_idx} in {sc_path} "
                        "'observations' must be a list or null."
                    )
    return scenarios


def build_dashboard_bundle(
    assets: LoadedAssets | None = None,
    session: dict[str, Any] | None = None,
    report_json: dict[str, Any] | None = None,
    include_reference_scenarios: bool = True,
    scenarios_path: str | Path | None = None,
) -> dict[str, Any]:
    """Assemble the complete JSON data bundle injected into dashboard.html."""
    loaded = assets or load_and_validate_assets()
    datasets: list[dict[str, Any]] = []
    default_dataset_id: str | None = None

    if session is not None:
        ds = build_session_dataset(session, loaded)
        datasets.append(ds)
        default_dataset_id = ds["id"]
    elif report_json is not None:
        ds = build_report_dataset(report_json, loaded)
        datasets.append(ds)
        default_dataset_id = ds["id"]

    if include_reference_scenarios:
        for sc in _load_reference_scenarios(scenarios_path):
            datasets.append(build_scenario_dataset(sc, loaded))

    if not datasets:
        raise ValidationError(
            "No datasets available to render. Provide --session-file, --report-json, "
            "or retain synthetic reference scenarios."
        )

    if default_dataset_id is None:
        ids = [d["id"] for d in datasets]
        default_dataset_id = (
            "scenario_c_ci_honeypot" if "scenario_c_ci_honeypot" in ids else ids[0]
        )

    return {
        "schema_version": "1.0.0",
        "generated_at": utc_now(),
        "system_theme": detect_system_theme(),
        "default_dataset_id": default_dataset_id,
        "catalog": {
            "taxonomy": loaded.taxonomy,
            "probes_config": loaded.probes_config,
        },
        "datasets": datasets,
    }


def render_dashboard_html(
    bundle: dict[str, Any],
    assets_dir: str | Path | None = None,
) -> str:
    """Inject the JSON data bundle safely into assets/dashboard_template.html."""
    template_path = get_assets_dir(assets_dir) / "dashboard_template.html"
    try:
        template = template_path.read_text(encoding="utf-8-sig")
    except (FileNotFoundError, IsADirectoryError) as exc:
        raise ValidationError(f"Dashboard template not found: {template_path}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError(
            f"Unable to read dashboard template ({template_path}): {exc}"
        ) from exc
    if DATA_PLACEHOLDER not in template:
        raise ValidationError(
            f"Dashboard template missing required placeholder {DATA_PLACEHOLDER}."
        )

    # Escape HTML-significant characters defensively so embedded JSON cannot break
    # out of <script> or enter HTML5 script-data-double-escaped state via <!-- <script>.
    serialized = (
        json.dumps(bundle, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    return template.replace(DATA_PLACEHOLDER, serialized, 1)


def write_dashboard(
    output_path: str | Path = DEFAULT_OUTPUT_PATH,
    assets_dir: str | Path | None = None,
    session: dict[str, Any] | None = None,
    report_json: dict[str, Any] | None = None,
    include_reference_scenarios: bool = True,
    assets: LoadedAssets | None = None,
) -> dict[str, Any]:
    """Build and write standalone dashboard.html to disk safely."""
    loaded = assets or load_and_validate_assets(assets_dir)
    bundle = build_dashboard_bundle(
        assets=loaded,
        session=session,
        report_json=report_json,
        include_reference_scenarios=include_reference_scenarios,
    )
    html = render_dashboard_html(bundle, assets_dir=assets_dir)
    encoded_html = html.encode("utf-8")
    target = validate_safe_path(output_path, must_exist=False)
    try:
        atomic_write_bytes(target, encoded_html)
    except OSError as exc:
        raise SessionError(f"Failed to write dashboard HTML ({target}): {exc}") from exc

    return {
        "status": "ok",
        "output_path": str(target),
        "bytes_written": len(encoded_html),
        "default_dataset_id": bundle["default_dataset_id"],
        "dataset_count": len(bundle["datasets"]),
        "system_theme": bundle["system_theme"],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="build_dashboard.py",
        description="Generate standalone interactive dashboard.html for Executive Honeypot Diagnostics.",
    )
    parser.add_argument(
        "--session-file",
        default=None,
        help="Optional ephemeral session JSON file to feature as the active dataset.",
    )
    parser.add_argument(
        "--session-json",
        default=None,
        help="Optional inline session JSON string to feature as the active dataset.",
    )
    parser.add_argument(
        "--report-json",
        default=None,
        help="Optional finalized diagnostic report JSON file to render.",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT_PATH),
        help="Output HTML file path (default: ./dashboard.html).",
    )
    parser.add_argument(
        "--assets-dir",
        default=None,
        help="Optional override path for declarative assets directory.",
    )
    parser.add_argument(
        "--no-scenarios",
        action="store_true",
        help="Omit synthetic reference calibration scenarios (requires --session-file, --session-json, or --report-json).",
    )
    parser.add_argument(
        "--log-level",
        default=None,
        choices=list(VALID_LOG_LEVEL_CHOICES),
        help="Optional logging verbosity sent strictly to stderr.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        configure_logging(args.log_level)

        provided_sources = sum(
            val is not None
            for val in (args.session_file, args.session_json, args.report_json)
        )
        if provided_sources > 1:
            raise ValidationError(
                "Provide at most one of --session-file, --session-json, or --report-json."
            )

        loaded_assets = load_and_validate_assets(args.assets_dir)
        session_obj: dict[str, Any] | None = None
        report_obj: dict[str, Any] | None = None

        if args.session_file is not None:
            session_obj = load_session_from_file(args.session_file, assets=loaded_assets)
        elif args.session_json is not None:
            session_obj = load_session_from_json(args.session_json, assets=loaded_assets)
        elif args.report_json is not None:
            rep_path = validate_safe_path(args.report_json, must_exist=True)
            try:
                report_obj = json.loads(read_bounded_regular_text(rep_path))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValidationError(
                    f"Unable to read or parse report JSON ({rep_path}): {exc}"
                ) from exc

        result = write_dashboard(
            output_path=args.output,
            assets_dir=args.assets_dir,
            session=session_obj,
            report_json=report_obj,
            include_reference_scenarios=not args.no_scenarios,
            assets=loaded_assets,
        )
        emit_json(result)
        return 0
    except SkillError as exc:
        emit_error(type(exc).__name__, str(exc))
        return exc.exit_code
    except Exception as exc:  # pragma: no cover - defensive fallback
        emit_error("UnexpectedError", str(exc))
        return 1


if __name__ == "__main__":
    sys.exit(main())

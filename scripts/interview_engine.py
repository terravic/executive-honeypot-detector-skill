"""Dynamic Interview Core state machine and adaptive probe selection engine.

Manages ephemeral diagnostic sessions, prevents redundant questioning, tracks
coverage across all six diagnostic domains, and prioritizes high-risk
follow-up probes when counterintelligence or fraud indicators are detected.
"""

from __future__ import annotations

import json
import logging
import math
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

from scripts import SessionError, ValidationError, utc_now
from scripts.bayesian_scorer import score_indicators
from scripts.sanitizer import (
    atomic_write_bytes,
    make_safe_excerpt,
    normalize_sensitive_terms,
    sanitize_text,
    validate_narrative,
    validate_safe_path,
)
from scripts.taxonomy_engine import (
    VALID_STATUSES,
    LoadedAssets,
    extract_indicators,
    load_and_validate_assets,
)

logger = logging.getLogger("honeypot_skill.interview")

SESSION_SCHEMA_VERSION = "1.0.0"
VALID_SESSION_STAGES = frozenset(
    {"inception", "probing", "ready_for_synthesis", "completed"}
)
_URGENT_PROBE_MIN_PRIORITY = 35
_EARLY_STOP_CORE_TIERS = 4
_EARLY_STOP_POSTERIOR = 0.92
_MAX_PROBES_PER_TIER_WITH_UNCOVERED_CORE = 2
REQUIRED_SESSION_KEYS = frozenset(
    {
        "schema_version",
        "session_id",
        "created_at",
        "updated_at",
        "stage",
        "risk_profile",
        "turn_count",
        "redaction_count",
        "covered_tiers",
        "asked_probe_ids",
        "pending_followup_probes",
        "dynamic_rules_triggered",
        "indicators",
        "inferred_canary_domain",
    }
)


def create_session(
    risk_profile: str = "standard",
    sensitive_terms: list[str] | None = None,
    assets: LoadedAssets | None = None,
) -> dict[str, Any]:
    """Initialize a fresh ephemeral diagnostic session."""
    loaded = assets or load_and_validate_assets()
    if not isinstance(risk_profile, str) or risk_profile not in loaded.taxonomy["prior_profiles"]:
        raise ValidationError(
            f"Unsupported risk_profile {risk_profile!r}. "
            f"Allowed: {sorted(loaded.taxonomy['prior_profiles'].keys())}."
        )

    now = utc_now()
    inception = loaded.probes_config["inception_prompt"]
    session = {
        "schema_version": SESSION_SCHEMA_VERSION,
        "session_id": f"diag-{uuid.uuid4().hex[:12]}",
        "created_at": now,
        "updated_at": now,
        "stage": "inception",
        "risk_profile": risk_profile,
        "turn_count": 0,
        "redaction_count": 0,
        "sensitive_terms": normalize_sensitive_terms(sensitive_terms),
        "covered_tiers": [],
        "asked_probe_ids": [inception["probe_id"]],
        "last_probe_tier": inception["tier"],
        "pending_followup_probes": [],
        "dynamic_rules_triggered": [],
        "inferred_canary_domain": "general_operations",
        "turn_history": [],
        "indicators": {},
    }
    return session


_DEFAULT_RISK_PROFILES = frozenset({"standard", "high_exposure"})


def _validate_session_indicators(indicators: Any) -> None:
    if not isinstance(indicators, dict):
        raise SessionError("Session field 'indicators' must be a JSON object.")
    for ind_id, rec in indicators.items():
        if not isinstance(rec, dict):
            raise SessionError(f"Session indicator '{ind_id}' must be a JSON object.")
        status = rec.get("status")
        if not isinstance(status, str) or status not in VALID_STATUSES:
            raise SessionError(
                f"Session indicator '{ind_id}' has invalid status {status!r}."
            )
        raw_conf = rec.get("confidence", 0.0)
        if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
            raise SessionError(
                f"Session indicator '{ind_id}' confidence must be numeric."
            )
        conf = float(raw_conf)
        if not math.isfinite(conf) or conf < 0.0 or conf > 1.0:
            raise SessionError(
                f"Session indicator '{ind_id}' confidence={conf} must be in [0.0, 1.0]."
            )
        for str_k in ("id", "tier", "source", "evidence_excerpt"):
            if str_k in rec and rec[str_k] is not None and not isinstance(rec[str_k], str):
                raise SessionError(
                    f"Session indicator '{ind_id}' field '{str_k}' must be a string."
                )
        if "conflict_flagged" in rec and not isinstance(rec["conflict_flagged"], bool):
            raise SessionError(
                f"Session indicator '{ind_id}' field 'conflict_flagged' must be a boolean."
            )


def _validate_turn_history(history: Any) -> None:
    if not isinstance(history, list):
        raise SessionError("Session field 'turn_history' must be a list of objects.")
    for idx, entry in enumerate(history):
        if not isinstance(entry, dict):
            raise SessionError(f"Session field 'turn_history[{idx}]' must be an object.")
        if "turn" in entry:
            turn_val = entry["turn"]
            if isinstance(turn_val, bool) or not isinstance(turn_val, int) or turn_val < 0:
                raise SessionError(
                    f"Session field 'turn_history[{idx}].turn' must be a non-negative integer."
                )
        if "redactions_in_turn" in entry:
            red_val = entry["redactions_in_turn"]
            if isinstance(red_val, bool) or not isinstance(red_val, int) or red_val < 0:
                raise SessionError(
                    f"Session field 'turn_history[{idx}].redactions_in_turn' must be a non-negative integer."
                )
        if "matched_indicator_ids" in entry:
            mids = entry["matched_indicator_ids"]
            if not isinstance(mids, list) or not all(isinstance(x, str) for x in mids):
                raise SessionError(
                    f"Session field 'turn_history[{idx}].matched_indicator_ids' must be a list of strings."
                )
        if "sanitized_excerpt" in entry and not isinstance(entry["sanitized_excerpt"], str):
            raise SessionError(
                f"Session field 'turn_history[{idx}].sanitized_excerpt' must be a string."
            )
        if (
            "timestamp" in entry
            and entry["timestamp"] is not None
            and not isinstance(entry["timestamp"], str)
        ):
            raise SessionError(
                f"Session field 'turn_history[{idx}].timestamp' must be a string or null."
            )


def validate_session_dict(
    data: Any,
    assets: LoadedAssets | None = None,
) -> dict[str, Any]:
    """Verify structural integrity of a loaded ephemeral session dictionary."""
    if not isinstance(data, dict):
        raise SessionError("Session payload must be a JSON object.")
    missing = REQUIRED_SESSION_KEYS - set(data.keys())
    if missing:
        raise SessionError(
            f"Session payload missing required keys: {sorted(missing)}."
        )
    for str_field in (
        "schema_version",
        "session_id",
        "created_at",
        "updated_at",
        "inferred_canary_domain",
    ):
        val = data.get(str_field)
        if not isinstance(val, str) or not val.strip():
            raise SessionError(
                f"Session field '{str_field}' must be a non-empty string."
            )
    last_tier = data.get("last_probe_tier")
    if last_tier is not None and not isinstance(last_tier, str):
        raise SessionError("Session field 'last_probe_tier' must be a string or null.")
    stage = data.get("stage")
    if not isinstance(stage, str) or stage not in VALID_SESSION_STAGES:
        raise SessionError(f"Invalid session stage: {stage!r}.")

    allowed_profiles = (
        set(assets.taxonomy["prior_profiles"].keys())
        if assets is not None
        else _DEFAULT_RISK_PROFILES
    )
    risk_profile = data.get("risk_profile")
    if not isinstance(risk_profile, str) or risk_profile not in allowed_profiles:
        raise SessionError(
            f"Invalid session risk_profile: {risk_profile!r}. "
            f"Allowed: {sorted(allowed_profiles)}."
        )

    for int_field in ("turn_count", "redaction_count"):
        val = data.get(int_field)
        if isinstance(val, bool) or not isinstance(val, int) or val < 0:
            raise SessionError(
                f"Session field '{int_field}' must be a non-negative integer."
            )

    for list_field in (
        "asked_probe_ids",
        "covered_tiers",
        "pending_followup_probes",
        "dynamic_rules_triggered",
    ):
        val = data.get(list_field)
        if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
            raise SessionError(
                f"Session field '{list_field}' must be a list of strings."
            )

    if "sensitive_terms" in data:
        terms = data["sensitive_terms"]
        if not isinstance(terms, list) or not all(isinstance(x, str) for x in terms):
            raise SessionError("Session field 'sensitive_terms' must be a list of strings.")

    if "turn_history" in data:
        _validate_turn_history(data["turn_history"])

    _validate_session_indicators(data.get("indicators"))
    return data


def load_session_from_file(
    path: str | Path,
    assets: LoadedAssets | None = None,
) -> dict[str, Any]:
    """Load and validate an ephemeral session JSON file."""
    target = validate_safe_path(path, must_exist=True)
    try:
        raw = json.loads(target.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SessionError(f"Failed to read or parse session file ({target}): {exc}") from exc
    return validate_session_dict(raw, assets=assets)


def load_session_from_json(
    raw_json: str,
    assets: LoadedAssets | None = None,
) -> dict[str, Any]:
    """Parse and validate a session JSON string."""
    try:
        raw = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        raise SessionError(f"Corrupted session JSON string: {exc}") from exc
    return validate_session_dict(raw, assets=assets)


def save_session_to_file(session: dict[str, Any], path: str | Path) -> Path:
    """Persist a sanitized ephemeral session JSON to disk atomically."""
    target = validate_safe_path(path, must_exist=False)
    try:
        payload = json.dumps(session, indent=2, allow_nan=False).encode("utf-8")
        atomic_write_bytes(target, payload)
    except OSError as exc:
        raise SessionError(f"Failed to write session file ({target}): {exc}") from exc
    return target


def _format_probe(
    probe_id: str,
    tier: str,
    reason: str,
    meta: dict[str, Any],
) -> dict[str, Any]:
    return {
        "probe_id": probe_id,
        "tier": tier,
        "reason": reason,
        "priority": int(meta.get("priority", 0)),
        "question": meta["question"],
    }


def select_next_probe(
    session: dict[str, Any],
    risk_snapshot: dict[str, Any],
    assets: LoadedAssets,
) -> dict[str, Any] | None:
    """Choose the highest-value unasked probe or signal synthesis readiness.

    Selection strategy:
    1. Never repeat any probe ID already in session['asked_probe_ids'].
    2. Check stopping criteria: all 6 tiers covered, OR >= 4 core CI tiers covered
       with >= 0.92 posterior certainty and no urgent technical/elicitation probe left.
    3. Prioritize queued follow-up probes sorted by probe priority descending, while
       capping follow-ups within a single tier to 2 probes if core tiers remain uncovered.
    4. Fall back to the baseline probe for the next uncovered tier in priority order.
    """
    asked = set(session.get("asked_probe_ids", []))
    covered = set(session.get("covered_tiers", []))
    probes_map = assets.probes_config["probes"]

    asked_per_tier = Counter(
        probes_map[p_id]["tier"] for p_id in asked if p_id in probes_map
    )

    ordered_tiers = sorted(
        assets.tiers_by_id.values(), key=lambda t: int(t.get("priority", 99))
    )
    uncovered_core_tiers = [
        t for t in ordered_tiers if t.get("core_ci_tier") and t["id"] not in covered
    ]
    uncovered_all_tiers = [t for t in ordered_tiers if t["id"] not in covered]

    pending = [
        p_id
        for p_id in session.get("pending_followup_probes", [])
        if p_id in probes_map and p_id not in asked
    ]
    pending.sort(
        key=lambda p_id: (-int(probes_map[p_id].get("priority", 0)), p_id)
    )

    urgent_pending = [
        p_id
        for p_id in pending
        if int(probes_map[p_id].get("priority", 0)) >= _URGENT_PROBE_MIN_PRIORITY
    ]

    max_post = max(risk_snapshot["posteriors"].values())
    core_covered = risk_snapshot["confidence"]["core_tiers_covered"]

    if not uncovered_all_tiers and not urgent_pending:
        return None
    if (
        core_covered >= _EARLY_STOP_CORE_TIERS
        and max_post >= _EARLY_STOP_POSTERIOR
        and not urgent_pending
    ):
        return None

    for p_id in pending:
        p_meta = probes_map[p_id]
        p_tier = p_meta["tier"]
        if (
            uncovered_core_tiers
            and asked_per_tier[p_tier] >= _MAX_PROBES_PER_TIER_WITH_UNCOVERED_CORE
        ):
            # Defer secondary probes inside an already probed tier until core breadth is covered.
            continue
        return _format_probe(p_id, p_tier, "triggered_indicator_followup", p_meta)

    for tier_obj in uncovered_all_tiers:
        base_id = tier_obj["baseline_probe_id"]
        if base_id not in asked and base_id in probes_map:
            return _format_probe(
                base_id, tier_obj["id"], "uncovered_tier_baseline", probes_map[base_id]
            )

    if pending:
        p_id = pending[0]
        p_meta = probes_map[p_id]
        return _format_probe(p_id, p_meta["tier"], "secondary_followup", p_meta)

    return None


def process_turn(
    session: dict[str, Any],
    narrative: str,
    structured_observations: list[dict[str, Any]] | None = None,
    assets: LoadedAssets | None = None,
) -> dict[str, Any]:
    """Ingest one sanitized executive turn, update risk scores, and select next probe."""
    loaded = assets or load_and_validate_assets()
    validated_session = validate_session_dict(session, assets=loaded)
    cleaned_input = validate_narrative(narrative)
    sensitive_terms = validated_session.get("sensitive_terms", [])

    narrative_san = sanitize_text(cleaned_input, sensitive_terms=sensitive_terms)
    extraction = extract_indicators(
        sanitized_text=narrative_san.sanitized_text,
        assets=loaded,
        structured_observations=structured_observations,
        existing_indicators=validated_session.get("indicators", {}),
        previous_canary_domain=validated_session.get(
            "inferred_canary_domain", "general_operations"
        ),
        sensitive_terms=sensitive_terms,
    )

    total_redactions = (
        narrative_san.redaction_count + extraction["observation_redactions"]
    )
    merged_categories = dict(
        Counter(narrative_san.redacted_categories)
        + Counter(extraction["observation_redacted_categories"])
    )

    # Update session coverage: include tiers matched in this turn AND the tier of the
    # immediately preceding probe so neutral/negative conversational responses advance cleanly.
    covered = set(validated_session.get("covered_tiers", []))
    covered.update(extraction["touched_tiers"])
    last_tier = validated_session.get("last_probe_tier")
    if last_tier and last_tier in loaded.tiers_by_id:
        covered.add(last_tier)

    asked_set = set(validated_session.get("asked_probe_ids", []))
    pending = list(validated_session.get("pending_followup_probes", []))
    for p_id in extraction["followup_probe_ids"]:
        if p_id not in asked_set and p_id not in pending:
            pending.append(p_id)

    rules_triggered = list(validated_session.get("dynamic_rules_triggered", []))
    for rule in extraction["triggered_rules"]:
        r_id = rule["rule_id"]
        if r_id not in rules_triggered:
            rules_triggered.append(r_id)

    safe_excerpt = make_safe_excerpt(narrative_san.sanitized_text)

    validated_session["turn_count"] = int(validated_session.get("turn_count", 0)) + 1
    validated_session["redaction_count"] = (
        int(validated_session.get("redaction_count", 0)) + total_redactions
    )
    validated_session["updated_at"] = utc_now()
    validated_session["covered_tiers"] = sorted(covered)
    validated_session["indicators"] = extraction["merged_indicators"]
    validated_session["pending_followup_probes"] = pending
    validated_session["dynamic_rules_triggered"] = rules_triggered
    validated_session["inferred_canary_domain"] = extraction["inferred_canary_domain"]

    turn_history = list(validated_session.get("turn_history", []))
    turn_history.append(
        {
            "turn": validated_session["turn_count"],
            "timestamp": validated_session["updated_at"],
            "sanitized_excerpt": safe_excerpt,
            "matched_indicator_ids": [m["id"] for m in extraction["turn_matches"]],
            "redactions_in_turn": total_redactions,
        }
    )
    validated_session["turn_history"] = turn_history

    risk_snapshot = score_indicators(
        indicator_states=validated_session["indicators"],
        assets=loaded,
        risk_profile=validated_session["risk_profile"],
        covered_tiers=validated_session["covered_tiers"],
    )

    next_probe = select_next_probe(validated_session, risk_snapshot, loaded)
    if next_probe is None:
        validated_session["stage"] = "ready_for_synthesis"
        validated_session["last_probe_tier"] = None
    else:
        validated_session["stage"] = "probing"
        validated_session["asked_probe_ids"].append(next_probe["probe_id"])
        validated_session["last_probe_tier"] = next_probe["tier"]
        validated_session["pending_followup_probes"] = [
            p
            for p in validated_session["pending_followup_probes"]
            if p != next_probe["probe_id"]
        ]

    return {
        "session": validated_session,
        "turn_analysis": {
            "turn": validated_session["turn_count"],
            "sanitized_excerpt": safe_excerpt,
            "redactions_applied": total_redactions,
            "redacted_categories": merged_categories,
            "matched_indicators": extraction["turn_matches"],
            "triggered_dynamic_rules": [
                {
                    "rule_id": r["rule_id"],
                    "vector_label": r["vector_label"],
                    "next_action": r["next_action"],
                }
                for r in extraction["triggered_rules"]
            ],
        },
        "risk_snapshot": risk_snapshot,
        "next_probe": next_probe,
        "ready_for_synthesis": next_probe is None,
    }

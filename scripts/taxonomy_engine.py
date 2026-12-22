"""Declarative 32-indicator taxonomy loader, validator, and hybrid matcher.

Maps sanitized executive narratives and optional LLM-extracted structured
observations against the counterintelligence and romance-fraud taxonomy defined
in assets/indicators_taxonomy.json.
"""

from __future__ import annotations

import json
import logging
import math
import re
import string
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scripts import TaxonomyError, ValidationError, get_assets_dir
from scripts.sanitizer import MAX_NARRATIVE_LENGTH, make_safe_excerpt, sanitize_text

logger = logging.getLogger("honeypot_skill.taxonomy")

EXPECTED_INDICATOR_COUNT = 32
VALID_STATUSES = frozenset({"present", "absent", "unknown"})
_REGEX_CONFLICT_CONFIDENCE = 0.45
_REGEX_MATCH_CONFIDENCE = 0.80
HYPOTHESIS_IDS = (
    "tier_1_benign",
    "tier_2_commercial_fraud",
    "tier_3_ci_honeypot",
)
_REPORT_TEMPLATE_FIELDS = frozenset(
    {
        "session_id",
        "generated_at",
        "risk_profile",
        "redaction_count",
        "classification_label",
        "confidence_level",
        "coverage_percent",
        "composite_risk_score",
        "present_count",
        "absent_count",
        "confidence_warning",
        "posture_summary",
        "p_benign_pct",
        "p_fraud_pct",
        "p_ci_pct",
        "tier_breakdown_rows",
        "blind_spots_section",
        "indicator_evidence_section",
        "countermeasures_section",
        "canary_section",
        "legal_disclaimer",
    }
)

# Keyword heuristics used strictly for tailoring passive Canary Protocol examples.
_CANARY_DOMAIN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ma_strategy",
        re.compile(
            r"\b(?:m&a|merger|acquisition|deal\s+pipeline|valuation|due\s+diligence|divestiture)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "technical_roadmap",
        re.compile(
            r"\b(?:roadmap|proprietary\s+(?:tech|technology|ip|specs)|source\s+code|r&d|patent|architecture|clinical\s+trial)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "board_governance",
        re.compile(
            r"\b(?:board\s+(?:disputes|politics|votes|meeting)|governance|reorganization|restructuring|succession)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "procurement_supply_chain",
        re.compile(
            r"\b(?:procurement|sovereign\s+contract|vendor|supply\s+chain|defense\s+program|tender)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class CompiledIndicator:
    """In-memory representation of a validated taxonomy indicator."""

    id: str
    tier: str
    stage_mapping: str
    name: str
    description: str
    severity_weight: float
    likelihoods: dict[str, float]
    positive_patterns: tuple[re.Pattern[str], ...]
    negation_patterns: tuple[re.Pattern[str], ...]
    followup_probe_id: str
    dynamic_action: str


@dataclass(frozen=True)
class LoadedAssets:
    """Validated bundle of taxonomy, compiled indicators, probes, and templates."""

    taxonomy: dict[str, Any]
    probes_config: dict[str, Any]
    indicators_by_id: dict[str, CompiledIndicator]
    tiers_by_id: dict[str, dict[str, Any]]
    report_template: str


def _parse_asset_float(value: Any, label: str) -> float:
    """Parse a finite non-boolean numeric value from declarative JSON assets."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TaxonomyError(f"{label} must be a numeric value.")
    fval = float(value)
    if not math.isfinite(fval):
        raise TaxonomyError(f"{label} must be finite.")
    return fval


def _parse_asset_int(value: Any, label: str, default: int) -> int:
    """Parse a non-boolean integer value from declarative JSON assets."""
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise TaxonomyError(f"{label} must be an integer.")
    return value


def _require_non_empty_str(mapping: dict[str, Any], key: str, context: str) -> str:
    """Ensure mapping[key] is a non-empty string or raise TaxonomyError."""
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise TaxonomyError(f"{context} missing non-empty '{key}'.")
    return value


def _load_json_file(path: Path, label: str) -> dict[str, Any]:
    """Read and parse a JSON asset file with explicit error reporting."""
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (FileNotFoundError, IsADirectoryError) as exc:
        raise TaxonomyError(f"Required {label} asset file not found: {path}") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TaxonomyError(f"Failed to parse {label} JSON ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise TaxonomyError(f"{label} root must be a JSON object: {path}")
    return data


_REPORT_TEMPLATE_INT_FIELDS = frozenset(
    {"redaction_count", "present_count", "absent_count"}
)


def _validate_report_template(template_text: str) -> None:
    """Verify report_template.md format syntax and placeholder keys."""
    try:
        parsed = list(string.Formatter().parse(template_text))
    except ValueError as exc:
        raise TaxonomyError(f"Invalid format syntax in report_template.md: {exc}") from exc
    for _, field_name, _, _ in parsed:
        if field_name is None:
            continue
        if field_name not in _REPORT_TEMPLATE_FIELDS:
            raise TaxonomyError(
                f"report_template.md references unknown placeholder '{field_name}'."
            )
    sample_values = {
        k: (0 if k in _REPORT_TEMPLATE_INT_FIELDS else "")
        for k in _REPORT_TEMPLATE_FIELDS
    }
    try:
        template_text.format(**sample_values)
    except (KeyError, IndexError, ValueError) as exc:
        raise TaxonomyError(
            f"Invalid format specification in report_template.md: {exc}"
        ) from exc


def _validate_hypotheses(taxonomy: dict[str, Any]) -> None:
    hypotheses = taxonomy.get("hypotheses")
    if not isinstance(hypotheses, list):
        raise TaxonomyError(f"Taxonomy must define 'hypotheses' list for {HYPOTHESIS_IDS}.")
    seen_hyps: set[str] = set()
    for hyp in hypotheses:
        if not isinstance(hyp, dict):
            raise TaxonomyError("Each taxonomy hypothesis entry must be an object.")
        h_id = hyp.get("id")
        if not isinstance(h_id, str) or h_id in seen_hyps:
            raise TaxonomyError(f"Duplicate or invalid hypothesis id: {h_id!r}")
        _require_non_empty_str(hyp, "label", f"Hypothesis '{h_id}'")
        _require_non_empty_str(hyp, "description", f"Hypothesis '{h_id}'")
        seen_hyps.add(h_id)
    if seen_hyps != set(HYPOTHESIS_IDS):
        raise TaxonomyError(f"Taxonomy must define exact hypotheses {HYPOTHESIS_IDS}.")


def _validate_prior_profiles(taxonomy: dict[str, Any]) -> None:
    prior_profiles = taxonomy.get("prior_profiles")
    if not isinstance(prior_profiles, dict) or not prior_profiles:
        raise TaxonomyError("Taxonomy missing valid 'prior_profiles' mapping.")
    for profile_name, priors in prior_profiles.items():
        if not isinstance(priors, dict):
            raise TaxonomyError(f"Prior profile '{profile_name}' must be an object.")
        if set(priors.keys()) != set(HYPOTHESIS_IDS):
            raise TaxonomyError(
                f"Prior profile '{profile_name}' must define exact hypotheses {HYPOTHESIS_IDS}."
            )
        total = 0.0
        for h_id, prob in priors.items():
            fprob = _parse_asset_float(prob, f"Prior '{profile_name}.{h_id}'")
            if not (0.0 < fprob < 1.0):
                raise TaxonomyError(
                    f"Prior '{profile_name}.{h_id}' must be strictly between 0 and 1."
                )
            total += fprob
        if abs(total - 1.0) > 1e-6:
            raise TaxonomyError(
                f"Prior profile '{profile_name}' probabilities must sum to 1.0 (got {total:.6f})."
            )


def _validate_tiers_and_probes(
    taxonomy: dict[str, Any],
    probes_cfg: dict[str, Any],
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    tiers_list = taxonomy.get("tiers")
    probes_map = probes_cfg.get("probes")
    if not isinstance(tiers_list, list) or not tiers_list:
        raise TaxonomyError("Taxonomy missing valid 'tiers' array.")
    if not isinstance(probes_map, dict) or not probes_map:
        raise TaxonomyError("probes_and_countermeasures.json missing 'probes' mapping.")

    raw_tiers: dict[str, dict[str, Any]] = {}
    for tier_obj in tiers_list:
        if not isinstance(tier_obj, dict):
            raise TaxonomyError("Each tier entry must be a JSON object.")
        t_id = tier_obj.get("id")
        baseline_probe = tier_obj.get("baseline_probe_id")
        if not isinstance(t_id, str) or not t_id or t_id in raw_tiers:
            raise TaxonomyError(f"Duplicate or missing tier id: {t_id!r}")
        _require_non_empty_str(tier_obj, "label", f"Tier '{t_id}'")
        _parse_asset_int(tier_obj.get("priority"), f"Tier '{t_id}' priority", 99)
        if not isinstance(baseline_probe, str) or baseline_probe not in probes_map:
            raise TaxonomyError(
                f"Tier '{t_id}' references unknown baseline_probe_id {baseline_probe!r}."
            )
        raw_tiers[t_id] = tier_obj

    for p_id, p_meta in probes_map.items():
        if not isinstance(p_meta, dict):
            raise TaxonomyError(f"Probe '{p_id}' must be a JSON object.")
        p_tier = p_meta.get("tier")
        if not isinstance(p_tier, str) or p_tier not in raw_tiers:
            raise TaxonomyError(f"Probe '{p_id}' references unknown tier {p_tier!r}.")
        _parse_asset_int(p_meta.get("priority"), f"Probe '{p_id}' priority", 0)
        _require_non_empty_str(p_meta, "question", f"Probe '{p_id}'")

    # Store tiers in canonical priority order so consumers avoid re-sorting on every call.
    tiers_by_id = {
        t["id"]: t
        for t in sorted(raw_tiers.values(), key=lambda t: _parse_asset_int(t.get("priority"), "Tier priority", 99))
    }
    return tiers_by_id, probes_map


def _compile_pattern_list(
    item: dict[str, Any],
    ind_id: str,
    pat_key: str,
) -> tuple[re.Pattern[str], ...]:
    raw_pats = item.get(pat_key, [])
    if not isinstance(raw_pats, list) or not all(isinstance(p, str) for p in raw_pats):
        raise TaxonomyError(
            f"Indicator '{ind_id}' {pat_key} must be a list of regex strings."
        )
    try:
        return tuple(re.compile(p, re.IGNORECASE) for p in raw_pats)
    except re.error as exc:
        raise TaxonomyError(
            f"Invalid regex pattern in indicator '{ind_id}': {exc}"
        ) from exc


def _compile_single_indicator(
    item: Any,
    tiers_by_id: dict[str, dict[str, Any]],
    probes_map: dict[str, Any],
) -> CompiledIndicator:
    if not isinstance(item, dict):
        raise TaxonomyError("Each indicator entry must be a JSON object.")
    ind_id = item.get("id")
    if not isinstance(ind_id, str) or not ind_id:
        raise TaxonomyError(f"Missing or invalid indicator id: {ind_id!r}")

    tier_id = item.get("tier")
    if not isinstance(tier_id, str) or tier_id not in tiers_by_id:
        raise TaxonomyError(
            f"Indicator '{ind_id}' references unknown tier {tier_id!r}."
        )

    followup_id = item.get("followup_probe_id")
    if not isinstance(followup_id, str) or followup_id not in probes_map:
        raise TaxonomyError(
            f"Indicator '{ind_id}' references unknown followup_probe_id {followup_id!r}."
        )

    ind_name = _require_non_empty_str(item, "name", f"Indicator '{ind_id}'")
    ind_stage = _require_non_empty_str(item, "stage_mapping", f"Indicator '{ind_id}'")

    likelihoods = item.get("likelihoods")
    if not isinstance(likelihoods, dict) or set(likelihoods.keys()) != set(HYPOTHESIS_IDS):
        raise TaxonomyError(
            f"Indicator '{ind_id}' likelihoods must contain exact hypotheses {HYPOTHESIS_IDS}."
        )
    parsed_likelihoods: dict[str, float] = {}
    for h_id, val in likelihoods.items():
        fval = _parse_asset_float(val, f"Indicator '{ind_id}' likelihood '{h_id}'")
        if not (0.0 < fval < 1.0):
            raise TaxonomyError(
                f"Indicator '{ind_id}' likelihood '{h_id}'={fval} must be strictly in (0, 1)."
            )
        parsed_likelihoods[h_id] = fval

    weight = _parse_asset_float(
        item.get("severity_weight"), f"Indicator '{ind_id}' severity_weight"
    )
    if not (1.0 <= weight <= 5.0):
        raise TaxonomyError(
            f"Indicator '{ind_id}' severity_weight={weight} must be within [1.0, 5.0]."
        )

    positive_patterns = _compile_pattern_list(item, ind_id, "positive_patterns")
    negation_patterns = _compile_pattern_list(item, ind_id, "negation_patterns")
    if not positive_patterns:
        raise TaxonomyError(
            f"Indicator '{ind_id}' must define at least one positive_patterns regex."
        )

    return CompiledIndicator(
        id=ind_id,
        tier=tier_id,
        stage_mapping=ind_stage,
        name=ind_name,
        description=str(item.get("description", "")),
        severity_weight=weight,
        likelihoods=parsed_likelihoods,
        positive_patterns=positive_patterns,
        negation_patterns=negation_patterns,
        followup_probe_id=followup_id,
        dynamic_action=str(item.get("dynamic_action", "")),
    )


def _compile_indicators(
    taxonomy: dict[str, Any],
    tiers_by_id: dict[str, dict[str, Any]],
    probes_map: dict[str, Any],
) -> dict[str, CompiledIndicator]:
    raw_indicators = taxonomy.get("indicators")
    if not isinstance(raw_indicators, list):
        raise TaxonomyError("Taxonomy missing 'indicators' list.")
    if len(raw_indicators) != EXPECTED_INDICATOR_COUNT:
        raise TaxonomyError(
            f"Taxonomy must define exactly {EXPECTED_INDICATOR_COUNT} indicators; "
            f"found {len(raw_indicators)}."
        )

    indicators_by_id: dict[str, CompiledIndicator] = {}
    for item in raw_indicators:
        compiled = _compile_single_indicator(item, tiers_by_id, probes_map)
        if compiled.id in indicators_by_id:
            raise TaxonomyError(f"Duplicate indicator id: {compiled.id!r}")
        indicators_by_id[compiled.id] = compiled
    return indicators_by_id


def _validate_dynamic_rules(
    probes_cfg: dict[str, Any],
    indicators_by_id: dict[str, CompiledIndicator],
    probes_map: dict[str, Any],
) -> None:
    dynamic_rules = probes_cfg.get("dynamic_followup_rules", [])
    if not isinstance(dynamic_rules, list):
        raise TaxonomyError(
            "probes_and_countermeasures.json 'dynamic_followup_rules' must be a list."
        )
    for rule in dynamic_rules:
        if not isinstance(rule, dict):
            raise TaxonomyError("Each dynamic follow-up rule must be a JSON object.")
        r_id = rule.get("rule_id")
        if not isinstance(r_id, str) or not r_id:
            raise TaxonomyError("Dynamic follow-up rule missing 'rule_id'.")
        for field in ("vector_label", "next_action"):
            _require_non_empty_str(rule, field, f"Dynamic rule '{r_id}'")
        trig_list = rule.get("trigger_indicators", [])
        prio_list = rule.get("priority_probes", [])
        if not isinstance(trig_list, list) or not isinstance(prio_list, list):
            raise TaxonomyError(
                f"Dynamic rule '{r_id}' triggers and priority_probes must be lists."
            )
        for ind_id in trig_list:
            if not isinstance(ind_id, str) or ind_id not in indicators_by_id:
                raise TaxonomyError(
                    f"Dynamic rule '{r_id}' references unknown indicator {ind_id!r}."
                )
        for p_id in prio_list:
            if not isinstance(p_id, str) or p_id not in probes_map:
                raise TaxonomyError(
                    f"Dynamic rule '{r_id}' references unknown probe {p_id!r}."
                )


def _validate_probes_metadata(
    probes_cfg: dict[str, Any],
    tiers_by_id: dict[str, dict[str, Any]],
) -> None:
    inception = probes_cfg.get("inception_prompt")
    if not isinstance(inception, dict):
        raise TaxonomyError(
            "probes_and_countermeasures.json missing valid 'inception_prompt'."
        )
    _require_non_empty_str(inception, "probe_id", "inception_prompt")
    _require_non_empty_str(inception, "question", "inception_prompt")
    inception_tier = inception.get("tier")
    if not isinstance(inception_tier, str) or inception_tier not in tiers_by_id:
        raise TaxonomyError(
            f"inception_prompt references unknown tier {inception_tier!r}."
        )

    countermeasures = probes_cfg.get("countermeasures")
    if not isinstance(countermeasures, dict) or set(countermeasures.keys()) != set(HYPOTHESIS_IDS):
        raise TaxonomyError(
            f"Countermeasures must be defined for all hypotheses {HYPOTHESIS_IDS}."
        )
    for h_id, cm in countermeasures.items():
        if not isinstance(cm, dict):
            raise TaxonomyError(f"Countermeasure block '{h_id}' must be an object.")
        _require_non_empty_str(cm, "posture_summary", f"Countermeasure '{h_id}'")
        phases = cm.get("phases")
        if not isinstance(phases, list) or not phases:
            raise TaxonomyError(f"Countermeasure '{h_id}' must define a non-empty 'phases' list.")
        for idx, phase in enumerate(phases):
            if not isinstance(phase, dict):
                raise TaxonomyError(f"Countermeasure '{h_id}' phase {idx} must be an object.")
            for key in ("phase", "action", "objective"):
                _require_non_empty_str(phase, key, f"Countermeasure '{h_id}' phase {idx}")

    canary = probes_cfg.get("canary_protocols")
    if not isinstance(canary, dict) or "general_operations" not in canary:
        raise TaxonomyError(
            "probes_and_countermeasures.json missing 'canary_protocols.general_operations'."
        )
    for domain_key, c_entry in canary.items():
        if not isinstance(c_entry, dict):
            raise TaxonomyError(f"Canary protocol '{domain_key}' must be an object.")
        for key in ("domain_label", "script", "observation_criteria", "safety_guardrail"):
            _require_non_empty_str(c_entry, key, f"Canary protocol '{domain_key}'")

    _require_non_empty_str(probes_cfg, "legal_disclaimer", "probes_and_countermeasures.json")


def load_and_validate_assets(assets_dir: str | Path | None = None) -> LoadedAssets:
    """Load and validate all declarative JSON/template assets."""
    resolved_dir = get_assets_dir(assets_dir)
    taxonomy = _load_json_file(resolved_dir / "indicators_taxonomy.json", "taxonomy")
    probes_cfg = _load_json_file(
        resolved_dir / "probes_and_countermeasures.json", "probes and countermeasures"
    )

    template_path = resolved_dir / "report_template.md"
    try:
        report_template = template_path.read_text(encoding="utf-8-sig")
    except (FileNotFoundError, IsADirectoryError) as exc:
        raise TaxonomyError(f"Required report template not found: {template_path}") from exc
    except (OSError, UnicodeDecodeError) as exc:
        raise TaxonomyError(f"Failed to read report template ({template_path}): {exc}") from exc
    _validate_report_template(report_template)

    _validate_hypotheses(taxonomy)
    _validate_prior_profiles(taxonomy)
    tiers_by_id, probes_map = _validate_tiers_and_probes(taxonomy, probes_cfg)
    indicators_by_id = _compile_indicators(taxonomy, tiers_by_id, probes_map)
    _validate_dynamic_rules(probes_cfg, indicators_by_id, probes_map)
    _validate_probes_metadata(probes_cfg, tiers_by_id)

    logger.debug("Validated taxonomy with %d indicators.", len(indicators_by_id))
    return LoadedAssets(
        taxonomy=taxonomy,
        probes_config=probes_cfg,
        indicators_by_id=indicators_by_id,
        tiers_by_id=tiers_by_id,
        report_template=report_template,
    )


def validate_structured_observations(
    observations: Any,
    indicators_by_id: dict[str, CompiledIndicator],
) -> list[dict[str, Any]]:
    """Validate optional structured indicator observations supplied by an agent."""
    if observations is None:
        return []
    if not isinstance(observations, list):
        raise ValidationError("observations payload must be a JSON array.")

    validated: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(observations):
        if not isinstance(entry, dict):
            raise ValidationError(f"Observation entry at index {idx} must be an object.")
        ind_id = entry.get("id")
        if not isinstance(ind_id, str) or ind_id not in indicators_by_id:
            raise ValidationError(
                f"Observation entry at index {idx} references unknown indicator id {ind_id!r}."
            )
        if ind_id in seen_ids:
            raise ValidationError(
                f"Duplicate observation for indicator id '{ind_id}' at index {idx}."
            )
        seen_ids.add(ind_id)
        status = entry.get("status")
        if not isinstance(status, str) or status not in VALID_STATUSES:
            raise ValidationError(
                f"Observation '{ind_id}' has invalid status {status!r}. "
                f"Allowed values: {sorted(VALID_STATUSES)}."
            )
        raw_conf = entry.get("confidence", 0.85)
        if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
            raise ValidationError(
                f"Observation '{ind_id}' confidence must be numeric."
            )
        confidence = float(raw_conf)
        if not math.isfinite(confidence):
            raise ValidationError(f"Observation '{ind_id}' confidence must be finite.")
        if status != "unknown" and not (0.0 < confidence <= 1.0):
            raise ValidationError(
                f"Observation '{ind_id}' confidence={confidence} must be in (0.0, 1.0]."
            )
        if status == "unknown":
            confidence = 0.0

        raw_evidence = entry.get("evidence", "")
        if raw_evidence is None:
            raw_evidence = ""
        if not isinstance(raw_evidence, str):
            raise ValidationError(f"Observation '{ind_id}' evidence must be a string.")
        if "\x00" in raw_evidence:
            raise ValidationError(
                f"Observation '{ind_id}' evidence contains illegal null byte characters."
            )
        evidence = raw_evidence.strip()
        if len(evidence) > MAX_NARRATIVE_LENGTH:
            raise ValidationError(
                f"Observation '{ind_id}' evidence exceeds maximum permitted length of "
                f"{MAX_NARRATIVE_LENGTH} characters."
            )
        validated.append(
            {
                "id": ind_id,
                "status": status,
                "confidence": round(confidence, 4),
                "evidence": evidence,
            }
        )
    return validated


def infer_canary_domain(
    sanitized_text: str,
    active_indicator_ids: set[str],
    previous_domain: str = "general_operations",
) -> str:
    """Infer the most relevant corporate domain for passive Canary Protocol tailoring."""
    for domain_key, pattern in _CANARY_DOMAIN_PATTERNS:
        if pattern.search(sanitized_text):
            return domain_key
    if previous_domain != "general_operations":
        return previous_domain
    if "IE-01" in active_indicator_ids:
        return "ma_strategy"
    if "IE-02" in active_indicator_ids or "TP-02" in active_indicator_ids:
        return "technical_roadmap"
    if "IE-03" in active_indicator_ids or "IE-05" in active_indicator_ids:
        return "board_governance"
    return "general_operations"


def _has_unnegated_positive_match(
    text: str,
    positive_patterns: tuple[re.Pattern[str], ...],
    neg_spans: list[tuple[int, int]],
) -> bool:
    """Return True only if at least one positive match is not contained in a negation span."""
    for pattern in positive_patterns:
        for match in pattern.finditer(text):
            m_start, m_end = match.span()
            enclosed_by_negation = any(
                n_start <= m_start and m_end <= n_end for n_start, n_end in neg_spans
            )
            if not enclosed_by_negation:
                return True
    return False


@dataclass(frozen=True)
class _RegexSignal:
    status: str | None
    confidence: float
    conflict_flagged: bool


def _evaluate_regex_signal(
    sanitized_text: str,
    ind: CompiledIndicator,
) -> _RegexSignal:
    """Evaluate positive and negation regex patterns for one indicator."""
    neg_spans = [
        match.span()
        for p in ind.negation_patterns
        for match in p.finditer(sanitized_text)
    ]
    neg_hit = bool(neg_spans)
    pos_hit = _has_unnegated_positive_match(
        sanitized_text, ind.positive_patterns, neg_spans
    )
    if pos_hit and neg_hit:
        # Conflicting signals within the same turn trigger conservative low-confidence flag.
        return _RegexSignal("present", _REGEX_CONFLICT_CONFIDENCE, True)
    if pos_hit:
        return _RegexSignal("present", _REGEX_MATCH_CONFIDENCE, False)
    if neg_hit:
        return _RegexSignal("absent", _REGEX_MATCH_CONFIDENCE, False)
    return _RegexSignal(None, 0.0, False)


def _reconcile_with_prior(
    record: dict[str, Any],
    prior: dict[str, Any] | None,
) -> None:
    """Update a current-turn indicator record in place against cross-turn prior state."""
    if not prior or prior.get("status") not in {"present", "absent"}:
        return
    prior_conf = float(prior.get("confidence", 0.0))
    if prior["status"] != record["status"]:
        record["conflict_flagged"] = True
        # Regex-only contradictions defer to a higher-confidence prior;
        # explicit structured observations override prior state.
        if record["source"] == "regex" and record["confidence"] < prior_conf:
            record["status"] = prior["status"]
            record["confidence"] = prior_conf
        return

    record["confidence"] = max(prior_conf, record["confidence"])
    if prior.get("source") != record["source"]:
        record["source"] = "hybrid"


def _resolve_turn_indicator(
    ind: CompiledIndicator,
    regex_signal: _RegexSignal,
    struct_item: dict[str, Any] | None,
    prior: dict[str, Any] | None,
    excerpt: str,
) -> dict[str, Any] | None:
    """Merge regex, structured observation, and cross-turn prior state for one indicator."""
    if struct_item is not None and struct_item["status"] != "unknown":
        status = struct_item["status"]
        confidence = struct_item["confidence"]
        raw_evidence = struct_item["evidence"]
        evidence_excerpt = make_safe_excerpt(raw_evidence) if raw_evidence else excerpt
        if regex_signal.status == status:
            source = "hybrid"
            confidence = max(confidence, regex_signal.confidence)
            conflict_flagged = regex_signal.conflict_flagged
        else:
            source = "structured"
            conflict_flagged = (
                regex_signal.conflict_flagged or regex_signal.status is not None
            )
    elif regex_signal.status is not None:
        status = regex_signal.status
        confidence = regex_signal.confidence
        evidence_excerpt = excerpt
        source = "regex"
        conflict_flagged = regex_signal.conflict_flagged
    else:
        # Explicit 'unknown' observation clears nothing unless absent from map.
        return None

    record: dict[str, Any] = {
        "id": ind.id,
        "tier": ind.tier,
        "status": status,
        "confidence": confidence,
        "source": source,
        "evidence_excerpt": evidence_excerpt,
        "conflict_flagged": conflict_flagged,
    }
    _reconcile_with_prior(record, prior)
    record["confidence"] = round(record["confidence"], 4)
    return record


def _sanitize_structured_observations(
    structured_observations: list[dict[str, Any]] | None,
    indicators_by_id: dict[str, CompiledIndicator],
    sensitive_terms: list[str] | None,
) -> tuple[dict[str, dict[str, Any]], int, dict[str, int]]:
    """Validate structured observations and OPSEC-sanitize their evidence fields."""
    validated_obs = validate_structured_observations(
        structured_observations, indicators_by_id
    )
    structured_map: dict[str, dict[str, Any]] = {}
    obs_redactions = 0
    category_counts: Counter[str] = Counter()
    for item in validated_obs:
        raw_ev = item["evidence"]
        if raw_ev:
            ev_san = sanitize_text(raw_ev, sensitive_terms=sensitive_terms)
            obs_redactions += ev_san.redaction_count
            category_counts.update(ev_san.redacted_categories)
            item = {**item, "evidence": ev_san.sanitized_text}
        structured_map[item["id"]] = item
    return structured_map, obs_redactions, dict(category_counts)


def _collect_followups(
    turn_matches: list[dict[str, Any]],
    assets: LoadedAssets,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Collect triggered dynamic follow-up rules and deduplicated follow-up probes."""
    present_turn_ids = {
        m["id"] for m in turn_matches if m["status"] == "present"
    }
    triggered_rules: list[dict[str, Any]] = []
    followup_probes: list[str] = []
    seen_probes: set[str] = set()

    def _queue_probe(probe_id: str) -> None:
        if probe_id not in seen_probes:
            seen_probes.add(probe_id)
            followup_probes.append(probe_id)

    for match in turn_matches:
        if match["status"] == "present":
            _queue_probe(assets.indicators_by_id[match["id"]].followup_probe_id)

    for rule in assets.probes_config.get("dynamic_followup_rules", []):
        if not present_turn_ids.isdisjoint(rule.get("trigger_indicators", ())):
            triggered_rules.append(rule)
            for p_id in rule.get("priority_probes", []):
                _queue_probe(p_id)

    return triggered_rules, followup_probes


def extract_indicators(
    sanitized_text: str,
    assets: LoadedAssets,
    structured_observations: list[dict[str, Any]] | None = None,
    existing_indicators: dict[str, dict[str, Any]] | None = None,
    previous_canary_domain: str = "general_operations",
    sensitive_terms: list[str] | None = None,
) -> dict[str, Any]:
    """Perform hybrid deterministic regex and structured indicator evaluation.

    Returns newly detected indicators, the merged indicator state map, triggered
    dynamic follow-up rules, newly covered tier IDs, inferred Canary domain,
    and observation-evidence redaction telemetry.
    """
    structured_map, obs_redactions, obs_redacted_categories = (
        _sanitize_structured_observations(
            structured_observations, assets.indicators_by_id, sensitive_terms
        )
    )

    merged: dict[str, dict[str, Any]] = {
        k: dict(v) for k, v in (existing_indicators or {}).items()
    }
    excerpt = make_safe_excerpt(sanitized_text)
    turn_matches: list[dict[str, Any]] = []
    touched_tiers: set[str] = set()

    for ind_id, ind in assets.indicators_by_id.items():
        regex_signal = _evaluate_regex_signal(sanitized_text, ind)
        struct_item = structured_map.get(ind_id)
        if regex_signal.status is None and struct_item is None:
            continue
        record = _resolve_turn_indicator(
            ind=ind,
            regex_signal=regex_signal,
            struct_item=struct_item,
            prior=merged.get(ind_id),
            excerpt=excerpt,
        )
        if record is None:
            continue
        merged[ind_id] = record
        turn_matches.append(record)
        touched_tiers.add(ind.tier)

    triggered_rules, followup_probes = _collect_followups(turn_matches, assets)
    all_present_ids = {
        k for k, v in merged.items() if v.get("status") == "present"
    }
    canary_domain = infer_canary_domain(
        sanitized_text,
        all_present_ids,
        previous_domain=previous_canary_domain,
    )

    return {
        "turn_matches": turn_matches,
        "merged_indicators": merged,
        "touched_tiers": sorted(touched_tiers),
        "triggered_rules": triggered_rules,
        "followup_probe_ids": followup_probes,
        "inferred_canary_domain": canary_domain,
        "observation_redactions": obs_redactions,
        "observation_redacted_categories": obs_redacted_categories,
    }

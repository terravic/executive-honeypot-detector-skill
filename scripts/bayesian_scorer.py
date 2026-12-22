"""Quantitative multi-hypothesis Bayesian Threat Matrix scoring engine.

Computes normalized posterior probabilities over three mutually exclusive threat
hypotheses (Tier 1 Benign, Tier 2 Commercial Fraud, Tier 3 Advanced CI Threat)
with intra-tier correlation damping, per-tier severity indices, and transparent
log-likelihood attribution.
"""

from __future__ import annotations

import logging
import math
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from scripts import ValidationError
from scripts.taxonomy_engine import (
    HYPOTHESIS_IDS,
    VALID_STATUSES,
    CompiledIndicator,
    LoadedAssets,
)

logger = logging.getLogger("honeypot_skill.bayesian")

_EPSILON = 1e-9


@dataclass(frozen=True)
class _AssessedIndicator:
    max_log_spread: float
    indicator: CompiledIndicator
    status: str
    confidence: float
    source: str
    conflict_flagged: bool
    log_likelihoods: dict[str, float]


@dataclass(frozen=True)
class _DampedEvaluation:
    log_deltas_total: dict[str, float]
    drivers: list[dict[str, Any]]
    present_count: int
    absent_count: int
    assessed_tiers: set[str]
    tier_active_weights: dict[str, float]
    tier_present_lists: dict[str, list[str]]
    tier_absent_lists: dict[str, list[str]]


def _effective_likelihood(
    raw_prob_present: float,
    status: str,
    confidence: float,
) -> float:
    """Blend conditional likelihood with uninformative 0.5 baseline by confidence."""
    base = raw_prob_present if status == "present" else 1.0 - raw_prob_present
    blended = confidence * base + (1.0 - confidence) * 0.5
    return min(max(blended, _EPSILON), 1.0 - _EPSILON)


def _log_sum_exp(log_values: dict[str, float]) -> dict[str, float]:
    """Normalize log-posterior scores stably into exact probabilities summing to 1.0."""
    max_log = max(log_values.values())
    exps = {k: math.exp(v - max_log) for k, v in log_values.items()}
    total = sum(exps.values())
    return {k: exps[k] / total for k in HYPOTHESIS_IDS}


def _parse_assessed_indicator(
    ind_id: str,
    state: Any,
    assets: LoadedAssets,
) -> _AssessedIndicator | None:
    """Validate one indicator state entry and precompute its log-likelihoods."""
    ind = assets.indicators_by_id.get(ind_id)
    if ind is None:
        return None
    if not isinstance(state, dict):
        raise ValidationError(f"Indicator '{ind_id}' state must be a JSON object.")
    status = state.get("status", "unknown")
    if not isinstance(status, str) or status not in VALID_STATUSES:
        raise ValidationError(f"Indicator '{ind_id}' has invalid status {status!r}.")
    if status == "unknown":
        return None
    raw_conf = state.get("confidence", 0.0)
    if isinstance(raw_conf, bool) or not isinstance(raw_conf, (int, float)):
        raise ValidationError(f"Indicator '{ind_id}' confidence must be numeric.")
    confidence = float(raw_conf)
    if not math.isfinite(confidence) or confidence < 0.0 or confidence > 1.0:
        raise ValidationError(
            f"Indicator '{ind_id}' confidence={confidence} must be in [0.0, 1.0]."
        )
    if confidence == 0.0:
        return None

    log_likes = {
        h: math.log(_effective_likelihood(ind.likelihoods[h], status, confidence))
        for h in HYPOTHESIS_IDS
    }
    # Strength score ensures deterministic descending ordering before damping.
    return _AssessedIndicator(
        max_log_spread=max(log_likes.values()) - min(log_likes.values()),
        indicator=ind,
        status=status,
        confidence=confidence,
        source=str(state.get("source", "structured")),
        conflict_flagged=bool(state.get("conflict_flagged", False)),
        log_likelihoods=log_likes,
    )


def _apply_intra_tier_damping(
    assessed_by_tier: dict[str, list[_AssessedIndicator]],
) -> tuple[dict[str, float], list[dict[str, Any]]]:
    """Rank indicators within each tier and apply 1 / sqrt(rank) correlation damping."""
    log_deltas_total = {h: 0.0 for h in HYPOTHESIS_IDS}
    drivers: list[dict[str, Any]] = []

    for tier_id, items in assessed_by_tier.items():
        # Strongest evidence first gets exponent 1.0; correlated siblings inside the
        # same tier receive diminishing exponent 1 / sqrt(m).
        items.sort(key=lambda item: (-item.max_log_spread, item.indicator.id))
        for rank_idx, item in enumerate(items, start=1):
            damping = 1.0 / math.sqrt(rank_idx)
            raw_deltas: dict[str, float] = {}
            for h_id in HYPOTHESIS_IDS:
                delta = damping * item.log_likelihoods[h_id]
                log_deltas_total[h_id] += delta
                raw_deltas[h_id] = delta

            ind = item.indicator
            drivers.append(
                {
                    "id": ind.id,
                    "name": ind.name,
                    "tier": tier_id,
                    "stage_mapping": ind.stage_mapping,
                    "severity_weight": ind.severity_weight,
                    "status": item.status,
                    "confidence": round(item.confidence, 4),
                    "source": item.source,
                    "conflict_flagged": item.conflict_flagged,
                    "damping_rank": rank_idx,
                    "damping_factor": round(damping, 4),
                    "log_likelihood_deltas": {
                        h: round(raw_deltas[h], 4) for h in HYPOTHESIS_IDS
                    },
                    "impact_spread": round(
                        max(raw_deltas.values()) - min(raw_deltas.values()), 4
                    ),
                }
            )

    drivers.sort(key=lambda d: (-d["impact_spread"], d["id"]))
    return log_deltas_total, drivers


def _evaluate_damped_indicators(
    indicator_states: dict[str, dict[str, Any]],
    assets: LoadedAssets,
) -> _DampedEvaluation:
    """Validate assessed indicators once and compute damped log-likelihood attribution."""
    if not isinstance(indicator_states, dict):
        raise ValidationError("indicator_states must be a JSON object.")

    assessed_by_tier: dict[str, list[_AssessedIndicator]] = defaultdict(list)
    tier_active_weights: dict[str, float] = defaultdict(float)
    tier_present_lists: dict[str, list[str]] = defaultdict(list)
    tier_absent_lists: dict[str, list[str]] = defaultdict(list)
    present_count = 0
    absent_count = 0

    for ind_id, state in indicator_states.items():
        assessed = _parse_assessed_indicator(ind_id, state, assets)
        if assessed is None:
            continue
        ind = assessed.indicator
        if assessed.status == "present":
            present_count += 1
            tier_active_weights[ind.tier] += ind.severity_weight * assessed.confidence
            tier_present_lists[ind.tier].append(ind.id)
        else:
            absent_count += 1
            tier_absent_lists[ind.tier].append(ind.id)
        assessed_by_tier[ind.tier].append(assessed)

    log_deltas_total, drivers = _apply_intra_tier_damping(assessed_by_tier)
    return _DampedEvaluation(
        log_deltas_total=log_deltas_total,
        drivers=drivers,
        present_count=present_count,
        absent_count=absent_count,
        assessed_tiers=set(assessed_by_tier.keys()),
        tier_active_weights=tier_active_weights,
        tier_present_lists=tier_present_lists,
        tier_absent_lists=tier_absent_lists,
    )


def compute_indicator_drivers(
    indicator_states: dict[str, dict[str, Any]],
    assets: LoadedAssets,
) -> list[dict[str, Any]]:
    """Compute full damped log-likelihood attribution across all assessed indicators."""
    return _evaluate_damped_indicators(indicator_states, assets).drivers


def _build_tier_breakdown(
    assets: LoadedAssets,
    evaluation: _DampedEvaluation,
    covered_tiers: list[str] | set[str] | None,
) -> tuple[list[dict[str, Any]], int, int, list[str]]:
    """Build priority-ordered per-tier severity risk indices and blind spots."""
    explicitly_covered = set(covered_tiers or ()) | evaluation.assessed_tiers
    tier_max_weights: dict[str, float] = defaultdict(float)
    for ind in assets.indicators_by_id.values():
        tier_max_weights[ind.tier] += ind.severity_weight

    tier_breakdown: list[dict[str, Any]] = []
    core_tiers_total = 0
    core_tiers_covered = 0
    blind_spots: list[str] = []

    for tier_obj in assets.tiers_by_id.values():
        t_id = tier_obj["id"]
        is_core = bool(tier_obj.get("core_ci_tier", False))
        is_covered = t_id in explicitly_covered
        if is_core:
            core_tiers_total += 1
            if is_covered:
                core_tiers_covered += 1
        if not is_covered:
            blind_spots.append(tier_obj["label"])

        max_w = tier_max_weights.get(t_id, 1.0)
        # Saturate tier index around 65% of max theoretical tier weight so
        # multi-indicator triggers register clearly without requiring every sub-pattern.
        raw_ratio = evaluation.tier_active_weights.get(t_id, 0.0) / max(max_w * 0.65, 1.0)
        tier_score = round(min(raw_ratio, 1.0) * 100.0, 1)

        tier_breakdown.append(
            {
                "tier_id": t_id,
                "label": tier_obj["label"],
                "core_ci_tier": is_core,
                "covered": is_covered,
                "risk_index": tier_score,
                "active_indicators": sorted(evaluation.tier_present_lists.get(t_id, ())),
                "disconfirming_indicators": sorted(
                    evaluation.tier_absent_lists.get(t_id, ())
                ),
            }
        )
    return tier_breakdown, core_tiers_total, core_tiers_covered, blind_spots


def score_indicators(
    indicator_states: dict[str, dict[str, Any]],
    assets: LoadedAssets,
    risk_profile: str = "standard",
    covered_tiers: list[str] | set[str] | None = None,
) -> dict[str, Any]:
    """Evaluate assessed indicators through the damped Bayesian Threat Matrix."""
    prior_profiles = assets.taxonomy["prior_profiles"]
    if not isinstance(risk_profile, str) or risk_profile not in prior_profiles:
        raise ValidationError(
            f"Unknown risk_profile {risk_profile!r}. "
            f"Allowed values: {sorted(prior_profiles.keys())}."
        )

    priors = {h: float(prior_profiles[risk_profile][h]) for h in HYPOTHESIS_IDS}
    evaluation = _evaluate_damped_indicators(indicator_states, assets)

    log_posteriors = {
        h: math.log(max(priors[h], _EPSILON)) + evaluation.log_deltas_total[h]
        for h in HYPOTHESIS_IDS
    }
    posteriors = _log_sum_exp(log_posteriors)
    winning_id = max(HYPOTHESIS_IDS, key=lambda h: posteriors[h])
    hyp_meta = {h["id"]: h for h in assets.taxonomy["hypotheses"]}

    tier_breakdown, core_tiers_total, core_tiers_covered, blind_spots = (
        _build_tier_breakdown(assets, evaluation, covered_tiers)
    )

    # Composite threat score blends threat posterior probability with active breadth.
    non_benign_prob = 1.0 - posteriors["tier_1_benign"]
    active_tier_count = sum(1 for row in tier_breakdown if row["active_indicators"])
    breadth_factor = min(active_tier_count / 4.0, 1.0)
    if evaluation.present_count == 0:
        composite_risk_score = round(non_benign_prob * 35.0, 1)
    else:
        composite_risk_score = round(
            min((0.75 * non_benign_prob + 0.25 * breadth_factor) * 100.0, 100.0), 1
        )

    coverage_pct = round(
        (core_tiers_covered / max(core_tiers_total, 1)) * 100.0, 1
    )
    insufficient_data = core_tiers_covered < 3
    max_post = posteriors[winning_id]

    if insufficient_data or max_post < 0.60:
        confidence_level = "low"
    elif core_tiers_covered >= 4 and max_post >= 0.80:
        confidence_level = "high"
    else:
        confidence_level = "moderate"

    top_drivers = [
        {
            "id": drv["id"],
            "name": drv["name"],
            "tier": drv["tier"],
            "status": drv["status"],
            "confidence": drv["confidence"],
            "damping_factor": drv["damping_factor"],
            "log_likelihood_deltas": drv["log_likelihood_deltas"],
            "impact_spread": drv["impact_spread"],
        }
        for drv in evaluation.drivers[:10]
    ]

    logger.debug(
        "Scored %d present / %d absent indicators -> %s (%.2f%%)",
        evaluation.present_count,
        evaluation.absent_count,
        winning_id,
        posteriors[winning_id] * 100.0,
    )

    total_catalog = len(assets.indicators_by_id)
    return {
        "risk_profile": risk_profile,
        "priors": priors,
        "posteriors": {h: round(posteriors[h], 6) for h in HYPOTHESIS_IDS},
        "classification": {
            "id": winning_id,
            "label": hyp_meta[winning_id]["label"],
            "description": hyp_meta[winning_id]["description"],
        },
        "composite_risk_score": composite_risk_score,
        "confidence": {
            "level": confidence_level,
            "insufficient_data": insufficient_data,
            "core_tiers_covered": core_tiers_covered,
            "core_tiers_total": core_tiers_total,
            "coverage_percent": coverage_pct,
        },
        "indicators_summary": {
            "total_catalog_indicators": total_catalog,
            "present_count": evaluation.present_count,
            "absent_count": evaluation.absent_count,
            "unassessed_count": total_catalog
            - evaluation.present_count
            - evaluation.absent_count,
        },
        "tier_breakdown": tier_breakdown,
        "blind_spots": blind_spots,
        "top_drivers": top_drivers,
    }

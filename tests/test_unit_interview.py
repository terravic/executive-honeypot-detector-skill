"""Unit tests for the Dynamic Interview Core state machine and adaptive probing."""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts import SessionError
from scripts.interview_engine import (
    create_session,
    load_session_from_file,
    load_session_from_json,
    process_turn,
    save_session_to_file,
    select_next_probe,
    validate_session_dict,
)
from scripts.bayesian_scorer import score_indicators
from scripts.taxonomy_engine import load_and_validate_assets


def test_interview_never_repeats_probes_and_advances_across_all_tiers() -> None:
    assets = load_and_validate_assets()
    session = create_session(risk_profile="standard", assets=assets)
    asked_sequence: list[str] = list(session["asked_probe_ids"])

    neutral_turns = [
        "We met through an alumni gathering in our local city and nothing felt unusual.",
        "She works at a verifiable regional university hospital and I met her family.",
        "She never probes work or proprietary technical details.",
        "Relationship pacing has been completely normal and gradual over months.",
        "Devices remain strictly locked with zero unmonitored access or cable requests.",
        "There have been zero financial requests, loans, or wealth stories.",
    ]

    for text in neutral_turns:
        res = process_turn(session, text, assets=assets)
        session = res["session"]
        if res["next_probe"] is not None:
            p_id = res["next_probe"]["probe_id"]
            assert p_id not in asked_sequence
            asked_sequence.append(p_id)
        if res["ready_for_synthesis"]:
            break

    assert len(asked_sequence) == len(set(asked_sequence))
    assert session["stage"] == "ready_for_synthesis"
    assert len(session["covered_tiers"]) >= 5


def test_high_risk_technical_trigger_immediately_escalates_technical_probe() -> None:
    assets = load_and_validate_assets()
    session = create_session(risk_profile="high_exposure", assets=assets)

    res = process_turn(
        session,
        "We met at a hotel bar overseas, and yesterday she asked to charge her phone on my laptop via USB.",
        assets=assets,
    )
    assert res["next_probe"] is not None
    assert res["next_probe"]["tier"] == "tier_5_technical"
    assert res["next_probe"]["reason"] == "triggered_indicator_followup"


def test_pause_resume_session_roundtrip_and_corrupted_json_handling(
    tmp_path: Path,
) -> None:
    assets = load_and_validate_assets()
    session = create_session(
        risk_profile="standard",
        sensitive_terms=["Avery Placeholder"],
        assets=assets,
    )
    res = process_turn(
        session,
        "Avery Placeholder met me at an overseas summit hotel lounge.",
        assets=assets,
    )
    session_file = tmp_path / "paused_session.json"
    save_session_to_file(res["session"], session_file)

    reloaded = load_session_from_file(session_file)
    assert reloaded["session_id"] == res["session"]["session_id"]
    assert reloaded["turn_count"] == 1
    assert "Avery Placeholder" not in reloaded["turn_history"][0]["sanitized_excerpt"]

    with pytest.raises(SessionError):
        load_session_from_json("{not valid json")
    with pytest.raises(SessionError):
        load_session_from_json('{"partial": true}')


def test_process_turn_sanitizes_structured_observation_evidence_and_counts_redactions() -> None:
    assets = load_and_validate_assets()
    session = create_session(
        risk_profile="standard",
        sensitive_terms=["Avery Placeholder", "Apex Corp"],
        assets=assets,
    )
    res = process_turn(
        session,
        "Short factual update without PII.",
        structured_observations=[
            {
                "id": "AV-01",
                "status": "present",
                "confidence": 0.9,
                "evidence": (
                    "Avery Placeholder from Apex Corp emailed secret@example.invalid "
                    "and called 555-0199 from 192.0.2.42."
                ),
            }
        ],
        assets=assets,
    )
    ev = res["session"]["indicators"]["AV-01"]["evidence_excerpt"]
    for forbidden in (
        "Avery Placeholder",
        "Apex Corp",
        "secret@example.invalid",
        "555-0199",
        "192.0.2.42",
    ):
        assert forbidden not in ev
    assert res["session"]["redaction_count"] >= 5
    assert res["turn_analysis"]["redactions_applied"] >= 5


def test_validate_session_dict_rejects_corrupt_types_and_nan_confidence() -> None:
    assets = load_and_validate_assets()
    base = create_session(risk_profile="standard", assets=assets)

    corruptions = [
        {"risk_profile": "bogus_profile"},
        {"stage": ["inception"]},
        {"turn_count": True},
        {"redaction_count": -1},
        {"pending_followup_probes": "not-a-list"},
        {"inferred_canary_domain": ["unhashable"]},
        {"last_probe_tier": ["unhashable"]},
        {"indicators": {"AV-01": {"status": ["present"], "confidence": 0.9}}},
        {"indicators": {"AV-01": {"status": "present", "confidence": 0.9, "tier": ["bad"]}}},
        {"indicators": {"AV-01": {"status": "present", "confidence": float("nan")}}},
        {"indicators": {"AV-01": {"status": "present", "confidence": 5.0}}},
        {"indicators": {"AV-01": {"status": "present", "confidence": True}}},
        {"turn_history": [{"turn": "bad", "sanitized_excerpt": "x"}]},
        {"turn_history": [{"turn": 1, "redactions_in_turn": True}]},
        {"turn_history": [{"turn": 1, "matched_indicator_ids": [{"id": "AV-01"}]}]},
    ]
    for patch in corruptions:
        bad = {**base, **patch}
        with pytest.raises(SessionError):
            validate_session_dict(bad, assets=assets)


def test_load_session_from_file_handles_utf8_bom(tmp_path: Path) -> None:
    import json

    assets = load_and_validate_assets()
    session = create_session(risk_profile="standard", assets=assets)
    bom_file = tmp_path / "bom_session.json"
    bom_file.write_bytes(b"\xef\xbb\xbf" + json.dumps(session).encode("utf-8"))
    reloaded = load_session_from_file(bom_file, assets=assets)
    assert reloaded["session_id"] == session["session_id"]


def test_select_next_probe_triggers_early_stop_with_4_core_tiers_and_high_certainty() -> None:
    assets = load_and_validate_assets()
    session = create_session(risk_profile="high_exposure", assets=assets)
    # Cover 5 core CI tiers (leaving tier_6_financial uncovered) with high CI posterior.
    session["covered_tiers"] = [
        "tier_1_approach",
        "tier_2_legend",
        "tier_3_elicitation",
        "tier_4_intimacy",
        "tier_5_technical",
    ]
    session["indicators"] = {
        "AV-01": {"id": "AV-01", "tier": "tier_1_approach", "status": "present", "confidence": 0.95},
        "LV-02": {"id": "LV-02", "tier": "tier_2_legend", "status": "present", "confidence": 0.95},
        "IE-01": {"id": "IE-01", "tier": "tier_3_elicitation", "status": "present", "confidence": 0.95},
        "IA-01": {"id": "IA-01", "tier": "tier_4_intimacy", "status": "present", "confidence": 0.95},
        "TP-02": {"id": "TP-02", "tier": "tier_5_technical", "status": "present", "confidence": 0.95},
    }
    snap = score_indicators(
        session["indicators"],
        assets=assets,
        risk_profile="high_exposure",
        covered_tiers=session["covered_tiers"],
    )
    assert max(snap["posteriors"].values()) >= 0.92
    assert select_next_probe(session, snap, assets) is None

    # If an urgent technical probe (priority >= 35) is pending, do not stop early.
    session["pending_followup_probes"] = ["PROBE_TP_DEVICES"]
    probe = select_next_probe(session, snap, assets)
    assert probe is not None
    assert probe["probe_id"] == "PROBE_TP_DEVICES"

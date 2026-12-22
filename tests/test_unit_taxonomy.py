"""Unit tests for the 32-indicator taxonomy loader, validator, and hybrid matcher."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from scripts import TaxonomyError, ValidationError
from scripts.sanitizer import MAX_NARRATIVE_LENGTH
from scripts.taxonomy_engine import (
    EXPECTED_INDICATOR_COUNT,
    extract_indicators,
    load_and_validate_assets,
    validate_structured_observations,
)


def test_load_and_validate_assets_has_exact_32_indicators() -> None:
    assets = load_and_validate_assets()
    assert len(assets.indicators_by_id) == EXPECTED_INDICATOR_COUNT
    assert len(assets.tiers_by_id) == 6
    assert set(assets.taxonomy["prior_profiles"].keys()) == {"standard", "high_exposure"}


def test_corrupted_taxonomy_missing_file_raises_taxonomy_error(tmp_path: Path) -> None:
    with pytest.raises(TaxonomyError):
        load_and_validate_assets(tmp_path)


def test_invalid_indicator_count_raises_taxonomy_error(tmp_path: Path) -> None:
    assets = load_and_validate_assets()
    bad_tax = json.loads(json.dumps(assets.taxonomy))
    bad_tax["indicators"] = bad_tax["indicators"][:10]
    (tmp_path / "indicators_taxonomy.json").write_text(
        json.dumps(bad_tax), encoding="utf-8"
    )
    (tmp_path / "probes_and_countermeasures.json").write_text(
        json.dumps(assets.probes_config), encoding="utf-8"
    )
    (tmp_path / "report_template.md").write_text("template", encoding="utf-8")

    with pytest.raises(TaxonomyError):
        load_and_validate_assets(tmp_path)


def test_extract_indicators_detects_positive_and_negation_patterns() -> None:
    assets = load_and_validate_assets()
    text = (
        "We met unexpectedly at a hotel bar during an overseas conference in Geneva. "
        "She asked to charge her phone on my laptop via USB. "
        "However, she has never asked for money or loans."
    )
    res = extract_indicators(text, assets)
    merged = res["merged_indicators"]

    assert merged["AV-01"]["status"] == "present"
    assert merged["TP-02"]["status"] == "present"
    assert merged["FF-03"]["status"] == "absent"
    assert any(r["rule_id"] == "RULE_TECHNICAL_EXPOSURE" for r in res["triggered_rules"])


def test_extract_indicators_flags_conflicts_and_rejects_bad_observations() -> None:
    assets = load_and_validate_assets()
    with pytest.raises(ValidationError):
        extract_indicators(
            "Met at an overseas hotel bar.",
            assets,
            structured_observations=[{"id": "NONEXISTENT-99", "status": "present"}],
        )
    with pytest.raises(ValidationError):
        extract_indicators(
            "Met at an overseas hotel bar.",
            assets,
            structured_observations=[
                {"id": "AV-01", "status": "present", "confidence": 1.5}
            ],
        )

    # Structured negation conflicting with regex hit sets conflict_flagged = True.
    res = extract_indicators(
        "We met at a hotel lounge during a summit abroad.",
        assets,
        structured_observations=[
            {"id": "AV-01", "status": "absent", "confidence": 0.90}
        ],
    )
    assert res["merged_indicators"]["AV-01"]["status"] == "absent"
    assert res["merged_indicators"]["AV-01"]["conflict_flagged"] is True


def test_extract_indicators_sanitizes_structured_observation_evidence() -> None:
    assets = load_and_validate_assets()
    res = extract_indicators(
        "Neutral baseline context.",
        assets,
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
        sensitive_terms=["Avery Placeholder", "Apex Corp"],
    )
    excerpt = res["merged_indicators"]["AV-01"]["evidence_excerpt"]
    for forbidden in (
        "Avery Placeholder",
        "Apex Corp",
        "secret@example.invalid",
        "555-0199",
        "192.0.2.42",
    ):
        assert forbidden not in excerpt
    assert "[REDACTED_ENTITY]" in excerpt
    assert "[REDACTED_EMAIL]" in excerpt


def test_validate_structured_observations_rejects_booleans_nan_and_duplicates() -> None:
    assets = load_and_validate_assets()
    bad_payloads = [
        [{"id": "AV-01", "status": "present", "confidence": True}],
        [{"id": "AV-01", "status": "present", "confidence": float("nan")}],
        [{"id": "AV-01", "status": "present", "confidence": float("inf")}],
        [{"id": "AV-01", "status": "present", "evidence": ["not", "a", "string"]}],
        [{"id": ["AV-01"], "status": "present", "confidence": 0.9}],
        [{"id": "AV-01", "status": ["present"], "confidence": 0.9}],
        [
            {"id": "AV-01", "status": "present", "confidence": 0.9},
            {"id": "AV-01", "status": "absent", "confidence": 0.9},
        ],
    ]
    for payload in bad_payloads:
        with pytest.raises(ValidationError):
            validate_structured_observations(payload, assets.indicators_by_id)


def test_load_and_validate_assets_enforces_executor_parity(tmp_path: Path) -> None:
    assets = load_and_validate_assets()

    def _write_assets(
        subdir: str,
        tax_override: dict | None = None,
        probes_override: dict | None = None,
        template_text: str | None = None,
    ) -> Path:
        d = tmp_path / subdir
        d.mkdir()
        (d / "indicators_taxonomy.json").write_text(
            json.dumps(tax_override if tax_override is not None else assets.taxonomy),
            encoding="utf-8",
        )
        (d / "probes_and_countermeasures.json").write_text(
            json.dumps(
                probes_override if probes_override is not None else assets.probes_config
            ),
            encoding="utf-8",
        )
        (d / "report_template.md").write_text(
            template_text if template_text is not None else assets.report_template,
            encoding="utf-8",
        )
        return d

    no_hyps = json.loads(json.dumps(assets.taxonomy))
    no_hyps.pop("hypotheses")
    with pytest.raises(TaxonomyError):
        load_and_validate_assets(_write_assets("no_hyps", tax_override=no_hyps))

    for key in ("inception_prompt", "canary_protocols", "legal_disclaimer"):
        bad_probes = json.loads(json.dumps(assets.probes_config))
        bad_probes.pop(key)
        with pytest.raises(TaxonomyError):
            load_and_validate_assets(_write_assets(f"no_{key}", probes_override=bad_probes))

    with pytest.raises(TaxonomyError):
        load_and_validate_assets(
            _write_assets("bad_tpl", template_text="Broken {unknown_field} placeholder")
        )

    # Non-integer priority on tiers/probes and unhashable IDs must raise TaxonomyError.
    bad_tier_prio = json.loads(json.dumps(assets.taxonomy))
    bad_tier_prio["tiers"][0]["priority"] = "high"
    with pytest.raises(TaxonomyError):
        load_and_validate_assets(_write_assets("bad_tier_prio", tax_override=bad_tier_prio))

    bad_probe_prio = json.loads(json.dumps(assets.probes_config))
    first_probe = next(iter(bad_probe_prio["probes"]))
    bad_probe_prio["probes"][first_probe]["priority"] = True
    with pytest.raises(TaxonomyError):
        load_and_validate_assets(_write_assets("bad_probe_prio", probes_override=bad_probe_prio))

    bad_unhashable_tier = json.loads(json.dumps(assets.taxonomy))
    bad_unhashable_tier["indicators"][0]["tier"] = ["tier_1_approach"]
    with pytest.raises(TaxonomyError):
        load_and_validate_assets(_write_assets("bad_unhash_ind", tax_override=bad_unhashable_tier))

    # UTF-8 BOM-encoded JSON assets must load cleanly.
    bom_dir = tmp_path / "bom_assets"
    bom_dir.mkdir()
    (bom_dir / "indicators_taxonomy.json").write_bytes(
        b"\xef\xbb\xbf" + json.dumps(assets.taxonomy).encode("utf-8")
    )
    (bom_dir / "probes_and_countermeasures.json").write_bytes(
        b"\xef\xbb\xbf" + json.dumps(assets.probes_config).encode("utf-8")
    )
    (bom_dir / "report_template.md").write_bytes(
        b"\xef\xbb\xbf" + assets.report_template.encode("utf-8")
    )
    bom_loaded = load_and_validate_assets(bom_dir)
    assert len(bom_loaded.indicators_by_id) == EXPECTED_INDICATOR_COUNT


def test_extract_indicators_redos_latency_and_bounded_patterns() -> None:
    assets = load_and_validate_assets()
    for ind in assets.taxonomy["indicators"]:
        for key in ("positive_patterns", "negation_patterns"):
            for pat in ind.get(key, []):
                assert ".*" not in pat and ".+" not in pat, f"Unbounded wildcard in {ind['id']}"

    adversarial_20k = ("conference " * 1818)[:20000]
    t0 = time.perf_counter()
    extract_indicators(adversarial_20k, assets)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.35, f"20KB repeated-keyword extraction took {elapsed:.3f}s"


def test_validate_structured_observations_rejects_null_bytes_and_oversized_evidence() -> None:
    assets = load_and_validate_assets()
    with pytest.raises(ValidationError):
        validate_structured_observations(
            [{"id": "AV-01", "status": "present", "confidence": 0.9, "evidence": "bad\x00ev"}],
            assets.indicators_by_id,
        )
    with pytest.raises(ValidationError):
        validate_structured_observations(
            [
                {
                    "id": "AV-01",
                    "status": "present",
                    "confidence": 0.9,
                    "evidence": "x" * (MAX_NARRATIVE_LENGTH + 1),
                }
            ],
            assets.indicators_by_id,
        )


def test_indicator_id_errors_distinguish_missing_from_duplicate(tmp_path: Path) -> None:
    assets = load_and_validate_assets()

    def _write(subdir: str, tax: dict) -> Path:
        d = tmp_path / subdir
        d.mkdir()
        (d / "indicators_taxonomy.json").write_text(json.dumps(tax), encoding="utf-8")
        (d / "probes_and_countermeasures.json").write_text(
            json.dumps(assets.probes_config), encoding="utf-8"
        )
        (d / "report_template.md").write_text(assets.report_template, encoding="utf-8")
        return d

    missing_id_tax = json.loads(json.dumps(assets.taxonomy))
    missing_id_tax["indicators"][0]["id"] = ""
    with pytest.raises(TaxonomyError, match="Missing or invalid indicator id"):
        load_and_validate_assets(_write("missing_id", missing_id_tax))

    dup_id_tax = json.loads(json.dumps(assets.taxonomy))
    dup_id_tax["indicators"][1]["id"] = dup_id_tax["indicators"][0]["id"]
    with pytest.raises(TaxonomyError, match="Duplicate indicator id"):
        load_and_validate_assets(_write("dup_id", dup_id_tax))

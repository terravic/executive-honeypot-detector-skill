"""Automated verification for standalone dashboard builder, theme tokens,
OPSEC scrubbing, and Python-vs-JS engine parity across all synthetic scenarios.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from scripts import build_dashboard
from scripts.sanitizer import MAX_JSON_FILE_BYTES, sanitize_text

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BUILDER_CLI = PROJECT_ROOT / "scripts" / "build_dashboard.py"
HONEYPOT_CLI = PROJECT_ROOT / "scripts" / "honeypot_cli.py"
FIXTURES_PATH = PROJECT_ROOT / "tests" / "fixtures" / "synthetic_scenarios.json"

_PICTOGRAPH_PATTERN = re.compile(
    "["
    "\U0001F300-\U0001F9FF"
    "\U0001FA00-\U0001FAFF"
    "\u2600-\u26FF"
    "\u2700-\u27BF"
    "\uFE0F"
    "]"
)


def _extract_embedded_bundle(html: str) -> dict[str, Any]:
    match = re.search(
        r'<script id="dashboard-data" type="application/json">(.*?)</script>',
        html,
        re.DOTALL,
    )
    assert match is not None, "Missing embedded #dashboard-data JSON script."
    raw = match.group(1).replace("<\\/", "</")
    return json.loads(raw)


def _run_py(
    script: Path,
    args: list[str],
    env_overrides: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    if env_overrides:
        env.update(env_overrides)
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        check=False,
    )


def test_build_dashboard_default_scenarios_and_design_tokens(tmp_path: Path) -> None:
    out_html = tmp_path / "dashboard.html"
    proc = _run_py(BUILDER_CLI, ["--output", str(out_html)])
    assert proc.returncode == 0, proc.stderr
    meta = json.loads(proc.stdout)
    assert meta["status"] == "ok"
    assert meta["dataset_count"] == 5
    assert meta["default_dataset_id"] == "scenario_c_ci_honeypot"
    assert meta["system_theme"] in {"light", "dark"}
    assert out_html.is_file()

    html = out_html.read_text(encoding="utf-8")

    # Verify light and dark surface, border, and text hex tokens.
    for token in (
        "#FAFAF9",
        "#FFFFFF",
        "#E7E5E4",
        "#1C1917",
        "#787774",
        "#0D0E11",
        "#16171D",
        "#292A30",
        "#ECE8E2",
        "#9A9895",
    ):
        assert token in html, f"Missing theme token: {token}"

    # Verify semantic data visualization palette tokens.
    for color in ("#0D9488", "#D97706", "#4F46E5", "#059669", "#E11D48"):
        assert color in html, f"Missing semantic palette color: {color}"

    # Verify 3-icon theme selector IDs and system OS tracking hooks.
    for selector_id in ("theme-btn-light", "theme-btn-dark", "theme-btn-system"):
        assert f'id="{selector_id}"' in html
    assert "prefers-color-scheme: dark" in html

    # Verify typography and tabular monospaced numeric formatting.
    for font_token in ("Instrument Serif", "DM Sans", "IBM Plex Mono", "tabular-nums"):
        assert font_token in html
    assert "Roboto" not in html

    # Verify dual-mode interview and live update controls exist.
    for ctrl in (
        'id="btn-start-interview"',
        'id="btn-purge-ram"',
        'id="interview-workspace"',
        "window.updateDashboardData",
    ):
        assert ctrl in html

    # Verify domain-accurate 3D visualization title and plain-text output hygiene.
    assert "Interactive Threat Topology &amp; Indicator Map" in html
    assert _PICTOGRAPH_PATTERN.search(html) is None, "Unexpected pictograph character detected"

    # Verify embedded empirical data bundle integrity and OPSEC scrubbing.
    bundle = _extract_embedded_bundle(html)
    assert len(bundle["datasets"]) == 5
    assert len(bundle["catalog"]["taxonomy"]["indicators"]) == 32

    scenarios_raw = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))["scenarios"]
    by_id = {d["id"]: d for d in bundle["datasets"]}
    for sc in scenarios_raw:
        ds = by_id[sc["id"]]
        posteriors = ds["report"]["posteriors"]
        assert abs(sum(posteriors.values()) - 1.0) < 1e-4
        assert len(ds["trajectory"]) == len(sc["turns"]) + 1
        if "forbidden_output_tokens" in sc:
            for token in sc["forbidden_output_tokens"]:
                assert token not in html, f"OPSEC token leaked into dashboard.html: {token}"


def test_build_dashboard_from_live_session_and_report_json(tmp_path: Path) -> None:
    session_file = tmp_path / "ephemeral_session.json"
    report_json = tmp_path / "diagnostic_report.json"

    init_proc = _run_py(
        HONEYPOT_CLI,
        [
            "init-session",
            "--risk-profile",
            "high_exposure",
            "--sensitive-terms",
            "Morgan Placeholder",
            "--session-file",
            str(session_file),
        ],
    )
    assert init_proc.returncode == 0, init_proc.stderr

    turn_proc = _run_py(
        HONEYPOT_CLI,
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative",
            "Morgan Placeholder approached me at a Geneva summit hotel lounge and asked to charge her phone on my laptop via USB.",
            "--observations-json",
            '[{"id":"AV-01","status":"present","confidence":0.9},{"id":"TP-02","status":"present","confidence":0.95}]',
        ],
    )
    assert turn_proc.returncode == 0, turn_proc.stderr

    # 1. Build directly from ephemeral session before purge.
    sess_dash = tmp_path / "from_session.html"
    b1 = _run_py(
        BUILDER_CLI,
        ["--session-file", str(session_file), "--output", str(sess_dash), "--no-scenarios"],
    )
    assert b1.returncode == 0, b1.stderr
    b1_meta = json.loads(b1.stdout)
    assert b1_meta["default_dataset_id"] == "live_session"
    assert b1_meta["dataset_count"] == 1
    sess_html = sess_dash.read_text(encoding="utf-8")
    assert "Morgan Placeholder" not in sess_html

    # 2. Generate report & purge session, then build from standalone report JSON.
    rep_proc = _run_py(
        HONEYPOT_CLI,
        [
            "generate-report",
            "--session-file",
            str(session_file),
            "--output-json",
            str(report_json),
            "--purge-session",
        ],
    )
    assert rep_proc.returncode == 0, rep_proc.stderr
    assert not session_file.exists()

    rep_dash = tmp_path / "from_report.html"
    b2 = _run_py(
        BUILDER_CLI,
        ["--report-json", str(report_json), "--output", str(rep_dash), "--no-scenarios"],
    )
    assert b2.returncode == 0, b2.stderr
    b2_meta = json.loads(b2.stdout)
    assert b2_meta["default_dataset_id"] == "imported_report"
    assert rep_dash.is_file()

    # 3. Path traversal rejection returns exit code 2.
    bad = _run_py(BUILDER_CLI, ["--output", "../escape_dashboard.html"])
    assert bad.returncode == 2


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js runtime not available")
def test_js_in_browser_interview_engine_matches_python_exact_parity(tmp_path: Path) -> None:
    """Run all 5 synthetic scenarios through the embedded JS HoneypotEngine in Node.js
    and verify exact parity with the Python backend outputs."""
    out_html = tmp_path / "parity_dashboard.html"
    proc = _run_py(BUILDER_CLI, ["--output", str(out_html)])
    assert proc.returncode == 0, proc.stderr
    html = out_html.read_text(encoding="utf-8")
    bundle = _extract_embedded_bundle(html)

    # Extract section 1 (HoneypotEngine) directly from the generated dashboard script.
    script_match = re.search(
        r"(/\* =+\s*1\. DETERMINISTIC IN-BROWSER DIAGNOSTIC ENGINE.*?window\.HoneypotEngine = \{.*?\};)",
        html,
        re.DOTALL,
    )
    assert script_match is not None, "Could not locate HoneypotEngine block in dashboard.html"
    engine_code = script_match.group(1)

    js_harness = f"""
const window = {{}};
{engine_code}
const fs = require('fs');
const catalog = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const scenarios = JSON.parse(fs.readFileSync(process.argv[3], 'utf8')).scenarios;
const compiled = window.HoneypotEngine.compileCatalog(catalog);
const out = {{}};

for (const sc of scenarios) {{
  let sess = window.HoneypotEngine.createBrowserSession(sc.risk_profile, sc.sensitive_terms || [], compiled);
  const turnSnapshots = [];
  for (const t of sc.turns) {{
    const res = window.HoneypotEngine.processBrowserTurn(sess, t.narrative, t.observations || null, compiled);
    sess = res.session;
    turnSnapshots.push({{
      posteriors: res.risk_snapshot.posteriors,
      score: res.risk_snapshot.composite_risk_score,
      redactions: res.turn_analysis.redactions_applied,
      next_probe_id: res.next_probe ? res.next_probe.probe_id : null
    }});
  }}
  const rep = window.HoneypotEngine.buildReportFromSession(sess, compiled, true);
  out[sc.id] = {{ report: rep, turns: turnSnapshots }};
}}
process.stdout.write(JSON.stringify(out));
"""

    catalog_file = tmp_path / "catalog.json"
    harness_file = tmp_path / "parity_check.js"
    catalog_file.write_text(json.dumps(bundle["catalog"]), encoding="utf-8")
    harness_file.write_text(js_harness, encoding="utf-8")

    node_proc = subprocess.run(
        ["node", str(harness_file), str(catalog_file), str(FIXTURES_PATH)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert node_proc.returncode == 0, node_proc.stderr
    js_results = json.loads(node_proc.stdout)

    py_by_id = {d["id"]: d for d in bundle["datasets"]}
    scenarios_raw = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))["scenarios"]

    for sc in scenarios_raw:
        sc_id = sc["id"]
        py_rep = py_by_id[sc_id]["report"]
        js_rep = js_results[sc_id]["report"]

        assert js_rep["classification"]["id"] == py_rep["classification"]["id"], sc_id
        for h_id in ("tier_1_benign", "tier_2_commercial_fraud", "tier_3_ci_honeypot"):
            assert abs(js_rep["posteriors"][h_id] - py_rep["posteriors"][h_id]) < 1e-4, (
                f"{sc_id}.{h_id}: JS={js_rep['posteriors'][h_id]} vs PY={py_rep['posteriors'][h_id]}"
            )
        assert abs(js_rep["composite_risk_score"] - py_rep["composite_risk_score"]) <= 0.1, sc_id
        assert js_rep["indicators_summary"] == py_rep["indicators_summary"], sc_id
        assert js_rep["confidence"] == py_rep["confidence"], sc_id
        assert js_rep["opsec_metadata"]["redaction_count"] == py_rep["opsec_metadata"]["redaction_count"], sc_id
        assert js_rep["canary_protocol"]["recommended"] is py_rep["canary_protocol"]["recommended"], sc_id
        assert js_rep["canary_protocol"]["domain_key"] == py_rep["canary_protocol"]["domain_key"], sc_id

        # Verify turn-by-turn adaptive probe selection matches Python identically.
        py_turns = py_by_id[sc_id]["trajectory"][1:]
        js_turns = js_results[sc_id]["turns"]
        assert len(js_turns) == len(py_turns)
        for idx, (pt, jt) in enumerate(zip(py_turns, js_turns)):
            py_next = pt["next_probe"]["probe_id"] if pt["next_probe"] else None
            assert jt["next_probe_id"] == py_next, f"{sc_id} turn {idx + 1} probe mismatch"
            assert jt["redactions"] == pt["redactions_applied"], f"{sc_id} turn {idx + 1} redaction mismatch"

        if "forbidden_output_tokens" in sc:
            js_dump = json.dumps(js_rep)
            for token in sc["forbidden_output_tokens"]:
                assert token not in js_dump, f"JS engine leaked OPSEC token: {token}"


def test_dashboard_html_escapes_script_breakout_and_enforces_xss_and_runtime_guards(
    tmp_path: Path,
) -> None:
    session_file = tmp_path / "xss_session.json"
    init_p = _run_py(HONEYPOT_CLI, ["init-session", "--session-file", str(session_file)])
    assert init_p.returncode == 0, init_p.stderr
    turn_p = _run_py(
        HONEYPOT_CLI,
        [
            "analyze-turn",
            "--session-file",
            str(session_file),
            "--narrative",
            "Met at a Geneva hotel lounge <!-- <script>alert(1)</script> --> & tested.",
        ],
    )
    assert turn_p.returncode == 0, turn_p.stderr

    out_html = tmp_path / "xss_dash.html"
    build_p = _run_py(
        BUILDER_CLI,
        ["--session-file", str(session_file), "--output", str(out_html)],
    )
    assert build_p.returncode == 0, build_p.stderr
    html = out_html.read_text(encoding="utf-8")

    # Embedded JSON script must escape HTML-significant characters (<, >, &).
    script_m = re.search(
        r'<script id="dashboard-data" type="application/json">(.*?)</script>',
        html,
        re.DOTALL,
    )
    assert script_m is not None
    raw_json_block = script_m.group(1)
    assert "<!--" not in raw_json_block
    assert "<script>" not in raw_json_block
    assert "</script>" not in raw_json_block
    bundle = json.loads(raw_json_block)

    # Verify exact impact_spread parity between report.top_drivers and all_drivers.
    for ds in bundle["datasets"]:
        all_by_id = {d["id"]: d["impact_spread"] for d in ds["all_drivers"]}
        for drv in ds["report"]["top_drivers"]:
            assert drv["impact_spread"] == all_by_id[drv["id"]]

    # Verify template and pre-built dashboard.html security/runtime invariants.
    for html_path in (
        PROJECT_ROOT / "assets" / "dashboard_template.html",
        PROJECT_ROOT / "dashboard.html",
    ):
        src = html_path.read_text(encoding="utf-8")
        assert "fonts.googleapis.com" not in src
        assert 'glCanvas.getContext("2d")' not in src
        assert "webglcontextlost" in src
        assert "renderTurnLog();" not in src
        assert "renderTurnLog(getActiveDataset())" in src
        assert "resolved.origin !== window.location.origin" in src
        assert "pointercancel" in src
        assert 'aria-sort="' in src
        assert 'aria-label="Filter indicators by ID, name, or stage"' in src


def test_build_dashboard_report_json_validation_and_theme_resilience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out_html = tmp_path / "bad_out.html"

    for name, payload in (
        ("list.json", "[]"),
        ("missing_keys.json", '{"risk_profile": "standard"}'),
        (
            "bad_profile.json",
            json.dumps(
                {
                    "risk_profile": "bogus",
                    "classification": {"id": "tier_1_benign", "label": "x", "posture_summary": "y"},
                    "confidence": {
                        "level": "low",
                        "insufficient_data": True,
                        "core_tiers_covered": 0,
                        "core_tiers_total": 5,
                        "coverage_percent": 0.0,
                    },
                    "posteriors": {
                        "tier_1_benign": 0.9,
                        "tier_2_commercial_fraud": 0.05,
                        "tier_3_ci_honeypot": 0.05,
                    },
                    "composite_risk_score": 5.0,
                    "tier_breakdown": [],
                    "indicators_summary": {
                        "total_catalog_indicators": 32,
                        "present_count": 0,
                        "absent_count": 0,
                        "unassessed_count": 32,
                    },
                    "canary_protocol": {
                        "recommended": False,
                        "domain_key": "general_operations",
                        "domain_label": "General",
                        "script": "s",
                        "observation_criteria": "o",
                        "safety_guardrail": "g",
                    },
                    "opsec_metadata": {
                        "redaction_count": 0,
                        "turn_count": 0,
                        "session_purged": False,
                    },
                }
            ),
        ),
    ):
        bad_file = tmp_path / name
        bad_file.write_text(payload, encoding="utf-8")
        proc = _run_py(
            BUILDER_CLI,
            ["--report-json", str(bad_file), "--output", str(out_html), "--no-scenarios"],
        )
        assert proc.returncode == 2, f"{name}: {proc.stderr}"
        assert json.loads(proc.stderr)["error_type"] == "ValidationError"

    # Conflicting source flags fail closed with exit 2.
    conflict = _run_py(
        BUILDER_CLI,
        [
            "--session-json",
            "{}",
            "--report-json",
            str(tmp_path / "list.json"),
            "--output",
            str(out_html),
        ],
    )
    assert conflict.returncode == 2

    # Invalid HONEYPOT_SKILL_LOG_LEVEL fails closed with exit 2.
    bad_env = _run_py(
        BUILDER_CLI,
        ["--output", str(out_html)],
        env_overrides={"HONEYPOT_SKILL_LOG_LEVEL": "BASIC_FORMAT"},
    )
    assert bad_env.returncode == 2
    assert json.loads(bad_env.stderr)["error_type"] == "ValidationError"

    # detect_system_theme must not crash when Path.home() raises RuntimeError.
    with monkeypatch.context() as mp:
        mp.setattr(sys, "platform", "linux")
        mp.setattr(
            build_dashboard.subprocess,
            "run",
            lambda *a, **kw: (_ for _ in ()).throw(OSError("no gsettings")),
        )
        mp.setattr(
            build_dashboard.Path,
            "home",
            staticmethod(lambda: (_ for _ in ()).throw(RuntimeError("no home"))),
        )
        assert build_dashboard.detect_system_theme() == "light"

    # Explicit missing or malformed scenarios_path must fail closed with ValidationError.
    with pytest.raises(build_dashboard.ValidationError):
        build_dashboard.build_dashboard_bundle(
            include_reference_scenarios=True,
            scenarios_path=tmp_path / "missing_scenarios.json",
        )
    bad_sc = tmp_path / "bad_scenarios.json"
    bad_sc.write_text("[]", encoding="utf-8")
    with pytest.raises(build_dashboard.ValidationError):
        build_dashboard.build_dashboard_bundle(
            include_reference_scenarios=True,
            scenarios_path=bad_sc,
        )

    # Empty string, traversal, null-byte, and symlink scenarios_path must fail closed.
    for unsafe_path in ("", "../outside_scenarios.json", "bad\x00scenarios.json"):
        with pytest.raises(build_dashboard.ValidationError):
            build_dashboard.build_dashboard_bundle(
                include_reference_scenarios=True,
                scenarios_path=unsafe_path,
            )

    sc_link = tmp_path / "scenarios_link.json"
    try:
        sc_link.symlink_to(FIXTURES_PATH)
    except OSError:
        sc_link = None
    if sc_link is not None:
        with pytest.raises(build_dashboard.ValidationError):
            build_dashboard.build_dashboard_bundle(
                include_reference_scenarios=True,
                scenarios_path=sc_link,
            )

    # Bare-string sensitive_terms and malformed turns/observations must raise ValidationError.
    for idx, bad_payload in enumerate(
        (
            {
                "scenarios": [
                    {
                        "id": "sc_str_terms",
                        "label": "Bad Sensitive Terms",
                        "sensitive_terms": "Apex Corp",
                        "turns": [{"narrative": "Met at an overseas conference."}],
                    }
                ]
            },
            {
                "scenarios": [
                    {
                        "id": "sc_bad_turns",
                        "label": "Non-list Turns",
                        "turns": "not-a-list",
                    }
                ]
            },
            {
                "scenarios": [
                    {
                        "id": "sc_missing_narr",
                        "label": "Missing Narrative",
                        "turns": [{"observations": []}],
                    }
                ]
            },
            {
                "scenarios": [
                    {
                        "id": "sc_bad_obs_dict",
                        "label": "Falsy Dict Observations",
                        "turns": [{"narrative": "Met abroad.", "observations": {}}],
                    }
                ]
            },
            {
                "scenarios": [
                    {
                        "id": "sc_bad_obs_false",
                        "label": "Falsy Bool Observations",
                        "turns": [{"narrative": "Met abroad.", "observations": False}],
                    }
                ]
            },
        )
    ):
        sc_file = tmp_path / f"malformed_sc_{idx}.json"
        sc_file.write_text(json.dumps(bad_payload), encoding="utf-8")
        with pytest.raises(build_dashboard.ValidationError):
            build_dashboard.build_dashboard_bundle(
                include_reference_scenarios=True,
                scenarios_path=sc_file,
            )

    # Oversized scenarios file and FIFOs must be rejected without exhausting RAM or hanging.
    oversized_sc = tmp_path / "oversized_scenarios.json"
    oversized_sc.write_bytes(b" " * (MAX_JSON_FILE_BYTES + 1))
    with pytest.raises(build_dashboard.ValidationError):
        build_dashboard.build_dashboard_bundle(
            include_reference_scenarios=True,
            scenarios_path=oversized_sc,
        )

    if hasattr(os, "mkfifo"):
        sc_fifo = tmp_path / "scenarios.fifo"
        try:
            os.mkfifo(sc_fifo)
        except OSError:
            sc_fifo = None
        if sc_fifo is not None:
            with pytest.raises(build_dashboard.ValidationError):
                build_dashboard.build_dashboard_bundle(
                    include_reference_scenarios=True,
                    scenarios_path=sc_fifo,
                )

    # UTF-8 BOM report JSON must load cleanly; unhashable confidence.level must fail closed.
    sample_rep = json.loads(
        (PROJECT_ROOT / "examples" / "sample_report.json").read_text(encoding="utf-8")
    )
    bom_rep = tmp_path / "bom_report.json"
    bom_rep.write_bytes(b"\xef\xbb\xbf" + json.dumps(sample_rep).encode("utf-8"))
    bom_dash = tmp_path / "bom_dash.html"
    bom_proc = _run_py(
        BUILDER_CLI,
        ["--report-json", str(bom_rep), "--output", str(bom_dash), "--no-scenarios"],
    )
    assert bom_proc.returncode == 0, bom_proc.stderr
    assert bom_dash.is_file()

    bad_level_rep = json.loads(json.dumps(sample_rep))
    bad_level_rep["confidence"]["level"] = ["high"]
    bad_level_file = tmp_path / "bad_level_report.json"
    bad_level_file.write_text(json.dumps(bad_level_rep), encoding="utf-8")
    bad_level_proc = _run_py(
        BUILDER_CLI,
        ["--report-json", str(bad_level_file), "--output", str(out_html), "--no-scenarios"],
    )
    assert bad_level_proc.returncode == 2
    assert json.loads(bad_level_proc.stderr)["error_type"] == "ValidationError"


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js runtime not available")
def test_js_engine_unicode_sanitization_evidence_redaction_and_escaping(
    tmp_path: Path,
) -> None:
    tpl = (PROJECT_ROOT / "assets" / "dashboard_template.html").read_text(encoding="utf-8")
    engine_m = re.search(
        r"(/\* =+\s*1\. DETERMINISTIC IN-BROWSER DIAGNOSTIC ENGINE.*?window\.HoneypotEngine = \{.*?\};)",
        tpl,
        re.DOTALL,
    )
    escape_m = re.search(r"(function escapeHtml\(str\)\s*\{.*?\n    \})", tpl, re.DOTALL)
    assert engine_m is not None and escape_m is not None

    bundle = build_dashboard.build_dashboard_bundle(include_reference_scenarios=False, session=build_dashboard.create_session())
    cat_file = tmp_path / "cat.json"
    cat_file.write_text(json.dumps(bundle["catalog"]), encoding="utf-8")

    js_script = tmp_path / "js_regression.js"
    js_script.write_text(
        f"""
const window = {{}};
{engine_m.group(1)}
{escape_m.group(1)}
const fs = require('fs');
const catalog = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const compiled = window.HoneypotEngine.compileCatalog(catalog);

// 1. Unicode word-boundary redaction matches Python.
const uni = window.HoneypotEngine.sanitizeText("M\\u00fcller\\u00e4 and M\\u00fcller", ["M\\u00fcller"]);
if (uni.sanitized_text !== "M\\u00fcller\\u00e4 and [REDACTED_ENTITY]") {{
  throw new Error("Unicode mismatch: " + uni.sanitized_text);
}}

// 2. Negative half-value rounding symmetry.
if (roundTo(-1.00005, 4) !== -1.0001) {{
  throw new Error("roundTo mismatch: " + roundTo(-1.00005, 4));
}}

// 3. Structured observation evidence PII sanitization.
let sess = window.HoneypotEngine.createBrowserSession("standard", ["Avery Placeholder"], compiled);
const turn = window.HoneypotEngine.processBrowserTurn(sess, "Clean narrative.", [
  {{ id: "AV-01", status: "present", confidence: 0.9, evidence: "Avery Placeholder emailed secret@example.invalid" }}
], compiled);
const ev = turn.session.indicators["AV-01"].evidence_excerpt;
if (ev.includes("Avery Placeholder") || ev.includes("secret@example.invalid")) {{
  throw new Error("JS evidence PII leak: " + ev);
}}
if (turn.turn_analysis.redactions_applied < 2) {{
  throw new Error("JS observation redactions not counted");
}}

// 4. escapeHtml escapes single quotes and preserves falsy 0 / false.
if (escapeHtml("a'b\\"c<d>e&f") !== "a&#39;b&quot;c&lt;d&gt;e&amp;f") {{
  throw new Error("escapeHtml quote/entity failure");
}}
if (escapeHtml(0) !== "0" || escapeHtml(false) !== "false") {{
  throw new Error("escapeHtml falsy failure");
}}

// 5. scoreIndicators tolerates null indicator records & buildReportFromSession normalizes unknown canary domain.
const nullSafe = window.HoneypotEngine.scoreIndicators({{ "AV-01": null }}, compiled, "standard", []);
if (nullSafe.indicators_summary.present_count !== 0) {{
  throw new Error("null indicator record was not ignored");
}}
const customDomainSess = Object.assign({{}}, sess, {{ inferred_canary_domain: "nonexistent_domain" }});
const customRep = window.HoneypotEngine.buildReportFromSession(customDomainSess, compiled, false);
if (customRep.canary_protocol.domain_key !== "general_operations") {{
  throw new Error("JS canary domain_key not normalized: " + customRep.canary_protocol.domain_key);
}}

// 6. Linear-time URL/email sanitization and exact edge-case parity with Python.
const t0 = Date.now();
const advEmail = window.HoneypotEngine.sanitizeText("a.".repeat(10000), []);
const advAtEmail = window.HoneypotEngine.sanitizeText("a@" + "a.".repeat(5000), []);
const advUrl = window.HoneypotEngine.sanitizeText("http://".repeat(5000), []);
const elapsedMs = Date.now() - t0;
if (advEmail.redaction_count !== 0 || advAtEmail.redaction_count !== 0 || advUrl.redaction_count !== 0) {{
  throw new Error("Adversarial inputs unexpectedly triggered redactions");
}}
if (elapsedMs >= 250) {{
  throw new Error("JS adversarial URL/email sanitization too slow: " + elapsedMs + "ms");
}}
const edgePayload = [
  "Docs https://example.invalid/docs",
  "direct https://token=SYNTHETIC999",
  "auth https://portal.example.invalid/a?token=SECRET",
  "mail +alias@example.invalid ...exec@example.invalid \\u00fcexec@example.invalid",
  "alice@example.invalid-bob@example.invalid",
  "alice@example.invalid+bob@example.invalid",
  "alice@example.invalid.a@example.invalid",
  "https://example.invalid/share?to=alice@example.invalid%20bob@example.invalid"
].join(" ");
const edgeRes = window.HoneypotEngine.sanitizeText(edgePayload, []);
process.stdout.write(JSON.stringify({{
  ok: true,
  edge_text: edgeRes.sanitized_text,
  edge_count: edgeRes.redaction_count,
  edge_categories: edgeRes.redacted_categories
}}));
""",
        encoding="utf-8",
    )
    proc = subprocess.run(
        ["node", str(js_script), str(cat_file)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    js_out = json.loads(proc.stdout)
    assert js_out["ok"] is True

    edge_payload = " ".join(
        [
            "Docs https://example.invalid/docs",
            "direct https://token=SYNTHETIC999",
            "auth https://portal.example.invalid/a?token=SECRET",
            "mail +alias@example.invalid ...exec@example.invalid \u00fcexec@example.invalid",
            "alice@example.invalid-bob@example.invalid",
            "alice@example.invalid+bob@example.invalid",
            "alice@example.invalid.a@example.invalid",
            "https://example.invalid/share?to=alice@example.invalid%20bob@example.invalid",
        ]
    )
    py_edge = sanitize_text(edge_payload)
    assert js_out["edge_text"] == py_edge.sanitized_text
    assert js_out["edge_count"] == py_edge.redaction_count
    assert js_out["edge_categories"] == py_edge.redacted_categories
    for leaked in ("alice@example.invalid", "bob@example.invalid", "a@example.invalid"):
        assert leaked not in js_out["edge_text"]

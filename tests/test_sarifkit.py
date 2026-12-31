from __future__ import annotations

import json
import pathlib
import subprocess

from sarifkit import (
    SarifBuilder,
    SarifLog,
    Suppression,
    compute_line_fingerprint,
    diff_sarif_logs,
    fnv1a64_hex,
    junit_xml_to_sarif,
    merge_sarif_logs,
    normalize_artifact_uri,
    sarif_to_github_annotations,
    sarif_to_junit_xml,
    validate_sarif,
)
from sarifkit.cli import run_cli


def test_fnv1a64_cross_language_parity_with_ci_report_kit() -> None:
    # Verify exact byte-for-byte parity with Node ci-report-kit computeLineFingerprint
    node_code = (
        "import('file:///tmp/vovanmix-toolchain/node_modules/ci-report-kit/dist/index.js')"
        ".then(m => console.log(m.computeLineFingerprint({lineContent: '  const secret = 42;  ', ruleId: 'SEC001'})))"
    )
    out = subprocess.check_output(["node", "-e", node_code], text=True).strip()
    py_fp = compute_line_fingerprint("  const secret = 42;  ", rule_id="SEC001")
    assert py_fp == out


def test_suppression_errata_status_validation() -> None:
    b = SarifBuilder("sec-scan", tool_version="1.0.0", workspace_root="/repo")
    b.add_rule("SEC01", short_description="Hardcoded token", default_level="error")
    b.add_finding(
        rule_id="SEC01",
        message="Token detected",
        file="/repo/src/auth.py",
        start_line=10,
        suppressions=[Suppression(kind="inSource", status="accepted", justification="test fixture")],
    )
    log = b.build()
    assert validate_sarif(log) == []

    # Invalid Suppression.status must be caught (sarif-python-om#9 errata support)
    bad = log.to_dict()
    bad["runs"][0]["results"][0]["suppressions"][0]["status"] = "bogusStatus"
    issues = validate_sarif(bad)
    assert any("Suppression.status" in i.message for i in issues)


def test_diff_line_shift_invariance_with_git_patch() -> None:
    base_b = SarifBuilder("linter")
    base_b.add_rule("R1", default_level="error")
    base_b.add_finding(
        rule_id="R1",
        message="Unsafe eval",
        file="src/app.py",
        start_line=10,
        line_content_for_fingerprint="eval(user_input)",
    )
    base_log = base_b.build()

    # Head inserts 4 new lines at top of src/app.py, shifting finding from line 10 -> line 14,
    # and adds one brand-new finding at line 3.
    head_b = SarifBuilder("linter")
    head_b.add_rule("R1", default_level="error")
    head_b.add_finding(
        rule_id="R1",
        message="Unsafe eval",
        file="src/app.py",
        start_line=14,
        line_content_for_fingerprint="eval(user_input)",
    )
    head_b.add_finding(
        rule_id="R1",
        message="New eval",
        file="src/app.py",
        start_line=3,
        line_content_for_fingerprint="eval(other)",
    )
    head_log = head_b.build()

    patch = "\n".join(
        [
            "--- a/src/app.py",
            "+++ b/src/app.py",
            "@@ -1,3 +1,7 @@",
            " import os",
            "+import sys",
            "+eval(other)",
            "+x = 1",
            "+y = 2",
            " def main():",
            "     pass",
        ]
    )
    diff = diff_sarif_logs(base_log, head_log, unified_diff=patch)
    assert len(diff.unchanged_results) == 1
    assert len(diff.new_results) == 1
    assert diff.new_results[0][1].message.text == "New eval"
    assert len(diff.fixed_results) == 0


def test_merge_null_location_safety_and_junit_roundtrip(tmp_path: pathlib.Path) -> None:
    b1 = SarifBuilder("scanner", tool_version="1.0")
    b1.add_rule("R1", default_level="error")
    b1.add_finding(rule_id="R1", message="Global config issue")  # No physicalLocation!
    b1.add_finding(rule_id="R1", message="File issue", file="a/b.py", start_line=12)

    b2 = SarifBuilder("scanner", tool_version="1.0")
    b2.add_rule("R1", default_level="error")
    b2.add_finding(rule_id="R1", message="File issue", file="a/b.py", start_line=12)  # duplicate shard

    merged = merge_sarif_logs([b1.build(), b2.build()])
    assert len(merged.runs) == 1
    assert len(merged.runs[0].results) == 2

    junit_xml = sarif_to_junit_xml(merged)
    roundtripped = junit_xml_to_sarif(junit_xml)
    assert validate_sarif(roundtripped) == []
    assert len(roundtripped.runs[0].results) == 2

    anns = sarif_to_github_annotations(merged)
    assert len(anns) == 2
    assert any("file=a/b.py,line=12" in a for a in anns)

    # CLI test
    f_base = tmp_path / "base.sarif"
    f_head = tmp_path / "head.sarif"
    f_base.write_text(b1.build().to_json(), encoding="utf-8")
    f_head.write_text(merged.to_json(), encoding="utf-8")
    assert run_cli(["validate", str(f_head)]) == 0
    assert run_cli(["diff", str(f_base), str(f_head), "--fail-on", "error"]) == 0
    assert normalize_artifact_uri("file:///C:/repo/src/../src/index.ts", "C:/repo") == "src/index.ts"

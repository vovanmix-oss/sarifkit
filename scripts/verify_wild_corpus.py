#!/usr/bin/env python3
"""Wild-corpus & multi-scanner SARIF 2.1.0 verification script for sarifkit."""
from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from typing import Any

from sarifkit import (
    SarifLog,
    Suppression,
    compute_line_fingerprint,
    diff_sarif_logs,
    junit_xml_to_sarif,
    merge_sarif_logs,
    sarif_to_github_annotations,
    sarif_to_junit_xml,
    validate_sarif,
)

SCANNERS = [
    ("CodeQL", "2.20.1", "py/sql-injection", "error"),
    ("Semgrep", "1.102.0", "python.lang.security.audit.eval", "error"),
    ("Trivy", "0.58.2", "CVE-2026-10001", "error"),
    ("ESLint", "9.18.0", "no-eval", "warning"),
    ("Ruff", "0.9.2", "S608", "warning"),
    ("Bandit", "1.8.0", "B608", "error"),
    ("Gitleaks", "8.22.0", "generic-api-key", "error"),
    ("Mypy", "1.14.1", "arg-type", "error"),
    ("Checkov", "3.2.340", "CKV_AWS_20", "warning"),
]


def _make_wild_payload(tool: str, version: str, rule_id: str, level: str, shard: int) -> dict[str, Any]:
    rules = [
        {"id": f"noise-{shard}", "shortDescription": {"text": "Noise rule"}},
        {
            "id": rule_id,
            "name": rule_id.replace("/", "_"),
            "shortDescription": {"text": f"{tool} rule {rule_id}"},
            "defaultConfiguration": {"level": level},
            "properties": {"security-severity": "8.5", "tags": ["security", tool.lower()]},
        },
    ]
    if shard % 2 == 1:
        rules.reverse()
    target_idx = next(i for i, r in enumerate(rules) if r["id"] == rule_id)
    uri = f"services/mod_{shard % 4}/handler.py"
    line_no = 20 + shard * 3
    line_code = f"execute_raw_query(user_input_{shard})"
    fp = compute_line_fingerprint(line_code, rule_id=rule_id)

    res: dict[str, Any] = {
        "ruleIndex": target_idx,
        "message": {"text": f"[{tool}] finding in shard {shard}"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": line_no, "startColumn": 5, "endLine": line_no, "endColumn": 38},
                }
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": fp},
        "codeFlows": [{"threadFlows": [{"locations": []}]}],
    }
    if shard % 3 == 0:
        res["ruleId"] = rule_id

    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool,
                        "fullName": f"{tool} Security Scanner {version}",
                        "version": version,
                        "rules": rules,
                    },
                    "extensions": [{"name": f"{tool.lower()}-pack", "version": "1.0.0"}],
                },
                "artifacts": [{"location": {"uri": uri}}],
                "invocations": [{"executionSuccessful": True, "exitCode": 0}],
                "results": [res],
            }
        ],
    }


def main() -> None:
    t0 = time.perf_counter()
    logs: list[SarifLog] = []

    for tool, ver, rule_id, level in SCANNERS:
        for shard in range(4):
            raw = _make_wild_payload(tool, ver, rule_id, level, shard)
            assert validate_sarif(raw) == [], f"Raw payload failed validation for {tool} shard {shard}"
            parsed = SarifLog.from_dict(raw)
            assert parsed.to_dict() == raw, f"Lossless roundtrip mismatch for {tool} shard {shard}"
            logs.append(parsed)

    merged = merge_sarif_logs(logs)
    assert len(merged.runs) == len(SCANNERS)
    assert validate_sarif(merged) == []
    for run in merged.runs:
        assert len(run.results) == 4
        for res in run.results:
            assert res.rule_index is not None
            mapped_rule = run.tool.driver.rules[res.rule_index].id
            assert not mapped_rule.startswith("noise-"), f"Bad ruleIndex remapping: {mapped_rule}"

    xml_str = sarif_to_junit_xml(merged)
    root = ET.fromstring(xml_str)
    assert int(root.attrib["tests"]) == 36

    from_j = junit_xml_to_sarif(xml_str)
    assert validate_sarif(from_j) == []
    anns = sarif_to_github_annotations(merged)
    assert len(anns) == 36

    head_copy = SarifLog.from_dict(merged.to_dict())
    head_copy.runs[0].results[0].suppressions = [Suppression(kind="inSource", status="accepted")]
    rep = diff_sarif_logs(merged, head_copy)
    assert len(rep.new_results) == 0
    assert len(rep.suppressed_results) == 1

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(
        f"sarifkit verify_wild_corpus OK — 36 multi-scanner SARIF shards ({len(SCANNERS)} tools) "
        f"roundtripped, merged, JUnit-converted, and diff-gated in {elapsed_ms:.2f} ms"
    )


if __name__ == "__main__":
    main()

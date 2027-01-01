from __future__ import annotations

import contextlib
import io
import json
import pathlib
import xml.etree.ElementTree as ET
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import sarifkit
from sarifkit import (
    ArtifactChange,
    ArtifactContent,
    ArtifactLocation,
    Fix,
    Invocation,
    Location,
    Message,
    MultiformatMessage,
    PhysicalLocation,
    Region,
    Replacement,
    ReportingConfiguration,
    ReportingDescriptor,
    Result,
    Run,
    SarifBuilder,
    SarifLog,
    Suppression,
    Tool,
    ToolComponent,
    compute_line_fingerprint,
    diff_sarif_logs,
    junit_xml_to_sarif,
    merge_sarif_logs,
    normalize_artifact_uri,
    parse_unified_diff_renames,
    sarif_to_github_annotations,
    sarif_to_junit_xml,
    validate_sarif,
)
from sarifkit.cli import main, run_cli


def test_version_matches_pyproject() -> None:
    assert sarifkit.__version__ == "0.1.1"


def test_validator_catches_all_region_and_schema_edge_cases() -> None:
    assert len(validate_sarif("not-a-dict")) == 1
    assert any(i.path == "$.version" for i in validate_sarif({"version": "2.0.0", "runs": []}))
    assert any(i.path == "$.runs" for i in validate_sarif({"version": "2.1.0", "runs": "bad"}))
    assert any(i.path == "$.runs[0]" for i in validate_sarif({"version": "2.1.0", "runs": ["bad"]}))

    bad_run: dict[str, Any] = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "  ", "rules": "not-an-array"}},
                "results": "not-an-array",
            },
            {
                "tool": {
                    "driver": {
                        "name": "scanner",
                        "rules": [
                            {"name": "missing-id"},
                            {"id": "R1", "defaultConfiguration": {"level": "bogus"}},
                            {"id": "R1"},
                        ],
                    }
                },
                "results": [
                    "not-an-object",
                    {
                        "ruleId": "R1",
                        "ruleIndex": True,
                        "level": "fatal",
                        "kind": "weird",
                        "baselineState": "stale",
                        "message": "bad-msg",
                        "partialFingerprints": {"k": 123},
                        "fingerprints": "not-a-dict",
                        "suppressions": "not-a-list",
                        "locations": "not-a-list",
                    },
                    {
                        "message": {"text": 123, "id": False},
                        "suppressions": [
                            "bad-supp",
                            {"kind": "invalidKind", "status": None},
                        ],
                        "locations": [
                            "bad-loc",
                            {"physicalLocation": "bad-ploc"},
                            {"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": "bad-reg"}},
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.py"},
                                    "region": {
                                        "startLine": 5,
                                        "endLine": 3,
                                        "startColumn": 1,
                                        "endColumn": 0,
                                        "charOffset": -1,
                                        "charLength": True,
                                    },
                                }
                            },
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.py"},
                                    "region": {
                                        "startLine": 5,
                                        "endLine": 5,
                                        "startColumn": 10,
                                        "endColumn": 4,
                                    },
                                }
                            },
                            {"message": {"text": "logical-only"}},
                            {"physicalLocation": {"artifactLocation": {"uri": "no-region.py"}}},
                        ],
                    },
                ],
            },
        ],
    }
    issues = validate_sarif(bad_run)
    paths = {i.path for i in issues}
    expected_paths = {
        "$.runs[0].tool.driver.name",
        "$.runs[0].tool.driver.rules",
        "$.runs[0].results",
        "$.runs[1].tool.driver.rules[0].id",
        "$.runs[1].tool.driver.rules[1].defaultConfiguration.level",
        "$.runs[1].tool.driver.rules[2].id",
        "$.runs[1].results[0]",
        "$.runs[1].results[1].message",
        "$.runs[1].results[1].level",
        "$.runs[1].results[1].kind",
        "$.runs[1].results[1].baselineState",
        "$.runs[1].results[1].ruleIndex",
        "$.runs[1].results[1].partialFingerprints",
        "$.runs[1].results[1].fingerprints",
        "$.runs[1].results[1].suppressions",
        "$.runs[1].results[1].locations",
        "$.runs[1].results[2].message.text",
        "$.runs[1].results[2].message.id",
        "$.runs[1].results[2].message",
        "$.runs[1].results[2].suppressions[0]",
        "$.runs[1].results[2].suppressions[1].kind",
        "$.runs[1].results[2].suppressions[1].status",
        "$.runs[1].results[2].locations[0]",
        "$.runs[1].results[2].locations[1].physicalLocation",
        "$.runs[1].results[2].locations[2].region",
        "$.runs[1].results[2].locations[3].region.endLine",
        "$.runs[1].results[2].locations[3].region.endColumn",
        "$.runs[1].results[2].locations[3].region.charOffset",
        "$.runs[1].results[2].locations[3].region.charLength",
        "$.runs[1].results[2].locations[4].region.endColumn",
    }
    assert expected_paths.issubset(paths)


def test_lossless_model_roundtrip_and_type_guards() -> None:
    rich_doc: dict[str, Any] = {
        "$schema": sarifkit.SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "inlineExternalProperties": [{"guid": "11111111-1111-1111-1111-111111111111"}],
        "properties": {"org": "vovanmix-oss"},
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL",
                        "fullName": "CodeQL CLI 2.20",
                        "version": "2.20.0",
                        "semanticVersion": "2.20.0",
                        "organization": "GitHub",
                        "properties": {"engine": "ql"},
                        "rules": [
                            {
                                "id": "py/sql-injection",
                                "name": "SqlInjection",
                                "shortDescription": {"text": "SQLi", "markdown": "**SQLi**"},
                                "fullDescription": {"text": "Full SQLi"},
                                "help": {"text": "Parameterize"},
                                "helpUri": "https://example.com/sqli",
                                "defaultConfiguration": {"level": "error", "enabled": True, "rank": 95.0},
                                "relationships": [{"target": {"id": "CWE-89"}}],
                                "properties": {"tags": ["security"]},
                            }
                        ],
                    },
                    "extensions": [{"name": "pack-ext", "version": "1.0.0"}],
                },
                "artifacts": [{"location": {"uri": "src/db.py"}, "length": 420}],
                "taxonomies": [{"name": "CWE", "version": "4.14"}],
                "invocations": [{"executionSuccessful": True, "commandLine": "codeql analyze", "exitCode": 0}],
                "automationDetails": {"id": "ci/pr-42"},
                "properties": {"shard": 1},
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "ruleIndex": 0,
                        "kind": "fail",
                        "baselineState": "unchanged",
                        "guid": "22222222-2222-2222-2222-222222222222",
                        "message": {"text": "Untrusted query", "arguments": ["user_id"]},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "src/db.py", "uriBaseId": "%SRCROOT%", "index": 0},
                                    "region": {
                                        "startLine": 12,
                                        "startColumn": 5,
                                        "endLine": 12,
                                        "endColumn": 30,
                                        "snippet": {
                                            "text": "cursor.execute(q)",
                                            "rendered": {"text": "cursor.execute(q)"},
                                        },
                                    },
                                    "contextRegion": {"startLine": 10, "endLine": 15},
                                },
                                "message": {"text": "Sink"},
                            }
                        ],
                        "codeFlows": [{"threadFlows": [{"locations": []}]}],
                        "relatedLocations": [{"id": 1, "message": {"text": "Source"}}],
                        "taxa": [{"id": "CWE-89", "index": 0}],
                        "fixes": [
                            {
                                "description": {"text": "Use params"},
                                "artifactChanges": [
                                    {
                                        "artifactLocation": {"uri": "src/db.py"},
                                        "replacements": [
                                            {
                                                "deletedRegion": {"startLine": 12, "endLine": 12},
                                                "insertedContent": {"text": "cursor.execute(q, (uid,))"},
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ],
    }
    parsed = SarifLog.from_dict(rich_doc)
    roundtripped = parsed.to_dict()
    assert roundtripped == rich_doc
    assert validate_sarif(parsed) == []

    run = parsed.runs[0]
    assert run.effective_level(Result(message=Message(text="ok"), kind="pass")) == "none"
    assert run.effective_level(Result(message=Message(text="x"), rule_index=True)) == "warning"  # type: ignore[arg-type]
    assert run.effective_level(Result(message=Message(text="x"), rule_id="py/sql-injection")) == "error"
    assert run.effective_level(Result(message=Message(text="x"), rule_id="unknown")) == "warning"

    for bad_cls, bad_val in [
        (SarifLog, []),
        (SarifLog, {"version": "2.1.0", "runs": None}),
        (ReportingDescriptor, {"name": "missing-id"}),
        (Run, {"tool": {}, "results": "not-a-list"}),
        (Message, "bad"),
        (MultiformatMessage, "bad"),
        (ReportingConfiguration, "bad"),
        (ToolComponent, "bad"),
        (Tool, "bad"),
        (ArtifactLocation, "bad"),
        (ArtifactContent, "bad"),
        (Region, "bad"),
        (PhysicalLocation, "bad"),
        (Location, "bad"),
        (Suppression, "bad"),
        (Replacement, "bad"),
        (ArtifactChange, "bad"),
        (Fix, "bad"),
        (Invocation, "bad"),
        (Result, "bad"),
    ]:
        with pytest.raises(ValueError):
            bad_cls.from_dict(bad_val)  # type: ignore[attr-defined]
    with pytest.raises(ValueError):
        SarifLog.from_json("[]")


def test_merge_remaps_rule_index_only_results_and_preserves_run_metadata() -> None:
    assert merge_sarif_logs([]).runs == []

    shard1 = SarifLog.from_dict(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "trivy",
                            "version": "0.58",
                            "fullName": "Trivy Scanner",
                            "rules": [{"id": "R_A"}, {"id": "R_B"}],
                        },
                        "extensions": [{"name": "ext-1", "version": "1.0"}],
                    },
                    "invocations": [{"executionSuccessful": True, "exitCode": 0}],
                    "automationDetails": {"id": "job-1"},
                    "artifacts": [{"location": {"uri": "Dockerfile"}}],
                    "properties": {"a": 1},
                    "results": [{"ruleIndex": 1, "message": {"text": "Found B"}}],
                }
            ],
        }
    )
    shard2 = SarifLog.from_dict(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "trivy",
                            "version": "0.58",
                            "rules": [{"id": "R_C"}, {"id": "R_A"}],
                        },
                        "extensions": [{"name": "ext-2", "version": "1.0"}],
                    },
                    "invocations": [{"executionSuccessful": True, "exitCode": 0}],
                    "properties": {"b": 2},
                    "results": [{"ruleIndex": 0, "message": {"text": "Found C"}, "codeFlows": []}],
                }
            ],
        }
    )

    uncombined = merge_sarif_logs([shard1, shard2], combine_runs_by_tool=False)
    assert len(uncombined.runs) == 2

    merged = merge_sarif_logs([shard1, shard2])
    assert len(merged.runs) == 1
    m_run = merged.runs[0]
    assert [r.id for r in m_run.tool.driver.rules] == ["R_A", "R_B", "R_C"]
    assert m_run.results[0].rule_index == 1
    assert m_run.results[1].rule_index == 2
    assert "codeFlows" in m_run.results[1].to_dict()
    assert m_run.tool.driver.to_dict()["fullName"] == "Trivy Scanner"
    assert len(m_run.tool.extensions or []) == 2
    assert len(m_run.invocations or []) == 2
    assert m_run.automation_details == {"id": "job-1"}
    assert m_run.properties == {"a": 1, "b": 2}
    assert "artifacts" in m_run.to_dict()


def test_diff_handles_renames_fingerprint_priority_suppressions_and_markdown() -> None:
    base_ren = (
        SarifBuilder("ruff")
        .add_finding(rule_id="F401", message="unused", file="src/old_name.py", start_line=8, snippet="import os")
        .build()
    )
    head_ren = (
        SarifBuilder("ruff")
        .add_finding(rule_id="F401", message="unused", file="src/new_name.py", start_line=8, snippet="import os")
        .build()
    )
    rename_patch = "\n".join(
        [
            "diff --git a/src/old_name.py b/src/new_name.py",
            "similarity index 100%",
            "rename from src/old_name.py",
            "rename to src/new_name.py",
        ]
    )
    assert parse_unified_diff_renames(rename_patch) == {"src/new_name.py": "src/old_name.py"}
    rep_ren = diff_sarif_logs(base_ren, head_ren, unified_diff=rename_patch)
    assert len(rep_ren.unchanged_results) == 1
    assert len(rep_ren.new_results) == 0
    assert len(rep_ren.fixed_results) == 0

    base_shift = (
        SarifBuilder("semgrep")
        .add_rule("S1", default_level="error")
        .add_finding(
            rule_id="S1",
            message="dangerous call | pipe",
            file="src/app.py",
            start_line=10,
            line_content_for_fingerprint="danger(x())",
        )
        .add_finding(
            rule_id="S1",
            message="fixed call",
            file="src/app.py",
            start_line=30,
            line_content_for_fingerprint="danger(old_removed())",
        )
        .add_finding(
            rule_id="S1",
            message="suppressed base",
            file="src/app.py",
            start_line=40,
            suppressions=[Suppression(kind="inSource", status="accepted")],
        )
        .build()
    )
    head_shift = (
        SarifBuilder("semgrep")
        .add_rule("S1", default_level="error")
        .add_finding(
            rule_id="S1",
            message="dangerous call | pipe",
            file="src/app.py",
            start_line=10,
            line_content_for_fingerprint="danger(y())",
        )
        .add_finding(
            rule_id="S1",
            message="dangerous call | pipe",
            file="src/app.py",
            start_line=12,
            line_content_for_fingerprint="danger(x())",
        )
        .add_finding(
            rule_id="S1",
            message="suppressed head",
            file="src/app.py",
            start_line=42,
            suppressions=[Suppression(kind="inSource", status="accepted")],
        )
        .build()
    )
    patch = "\n".join(
        [
            '--- "a/src/app.py"',
            '+++ "b/src/app.py"',
            "@@ -9,3 +9,5 @@",
            " def f():",
            "+    danger(y())",
            "+    noop()",
            "     danger(x())",
            "     return 1",
            "--- a/src/deleted.py",
            "+++ /dev/null",
            "@@ -1,2 +0,0 @@",
            "-dead = 1",
            "-dead = 2",
        ]
    )
    rep = diff_sarif_logs(base_shift, head_shift, unified_diff=patch)
    assert len(rep.unchanged_results) == 1
    assert len(rep.new_results) == 1
    assert len(rep.fixed_results) == 1
    assert len(rep.suppressed_results) == 1
    new_res = rep.new_results[0][1]
    assert new_res.locations is not None
    assert new_res.locations[0].physical_location is not None
    assert new_res.locations[0].physical_location.region is not None
    assert new_res.locations[0].physical_location.region.start_line == 10
    md = rep.to_markdown()
    assert "src/app.py:10" in md
    assert "\\|" in md


def test_convert_xml10_driver_sanitization_cdata_comments_and_annotations() -> None:
    clean_log = SarifLog(
        runs=[
            Run(
                tool=Tool(driver=ToolComponent(name="scan\x00\x07tool")),
                results=[
                    Result(
                        rule_id="R1",
                        message=Message(text="suppressed"),
                        suppressions=[Suppression(kind="inSource", status="accepted")],
                    )
                ],
            )
        ]
    )
    xml_out = sarif_to_junit_xml(clean_log)
    parsed_xml = ET.fromstring(xml_out)
    assert parsed_xml.attrib["tests"] == "1"
    assert parsed_xml.attrib["failures"] == "0"

    valid_comment_junit = (
        '<?xml version="1.0"?><!-- note: <!DOCTYPE html> ignored -->'
        '<testsuites><testsuite name="pytest"><testcase name="t1">'
        '<failure type="AssertionError" message="boom"><![CDATA[saw <!DOCTYPE foo> in File "src/mod.py", line 42]]></failure>'
        "</testcase></testsuite></testsuites>"
    )
    sarif_from_j = junit_xml_to_sarif(valid_comment_junit)
    assert len(sarif_from_j.runs[0].results) == 1
    loc = sarif_from_j.runs[0].results[0].locations[0].physical_location  # type: ignore[index]
    assert loc is not None and loc.artifact_location.uri == "src/mod.py"
    assert loc.region is not None and loc.region.start_line == 42

    with pytest.raises(ValueError, match="DOCTYPE"):
        junit_xml_to_sarif('<!DOCTYPE lolz [<!ENTITY lol "lol">]><testsuite name="s"/>')

    b = (
        SarifBuilder("eslint", automation_id="lint/1")
        .add_invocation(execution_successful=False, exit_code=1)
        .add_rule("R1", default_level="note")
        .add_rule("R1", default_level="note")
        .add_finding(
            rule_id="R1",
            message="line1\nline2%100",
            file="src/a,b:c.ts",
            start_line=4,
            end_line=6,
            start_column=2,
            end_column=9,
            snippet="const x = 1;",
        )
        .add_finding(rule_id="R2", message="skipped none", level="none")
        .add_finding(
            rule_id="R3",
            message="suppressed",
            suppressions=[Suppression(kind="external", status="accepted")],
        )
    )
    anns = sarif_to_github_annotations(b.build())
    assert len(anns) == 1
    assert anns[0].startswith("::notice file=src/a%2Cb%3Ac.ts,line=4,endLine=6,col=2,endColumn=9,title=R1::line1%0Aline2%25100")


def test_fingerprint_windows_case_insensitive_and_special_uris() -> None:
    assert normalize_artifact_uri("C:/repo/src/a.py", "c:/repo") == "src/a.py"
    assert normalize_artifact_uri("c:\\repo\\src\\a.py", "C:\\repo") == "src/a.py"
    assert normalize_artifact_uri("file://localhost/C:/repo/src/a.py", "file:///c:/repo") == "src/a.py"
    assert normalize_artifact_uri("file://server/share/dir/a.py") == "server/share/dir/a.py"
    assert normalize_artifact_uri("C:/repo", "c:/repo") == "."
    assert normalize_artifact_uri("././", None) == "."
    assert normalize_artifact_uri("../../../etc/passwd") == "etc/passwd"


def test_cli_stdin_all_subcommands_and_error_exit_codes(tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log = (
        SarifBuilder("bandit", tool_version="1.8")
        .add_rule("B101", default_level="error")
        .add_finding(rule_id="B101", message="assert used", file="app.py", start_line=5)
        .build()
    )
    sarif_json = log.to_json()

    monkeypatch.setattr("sys.stdin", io.StringIO(sarif_json))
    assert run_cli(["validate", "-"]) == 0

    monkeypatch.setattr("sys.stdin", io.StringIO('{"version":"2.0","runs":[]}'))
    err_buf = io.StringIO()
    with contextlib.redirect_stderr(err_buf):
        assert run_cli(["validate", "-"]) == 1
    assert "$.version" in err_buf.getvalue()

    f1 = tmp_path / "s1.sarif"
    f1.write_text(sarif_json, encoding="utf-8")
    merged_out = tmp_path / "out" / "merged.sarif"
    assert run_cli(["merge", str(f1), "-", "-o", str(merged_out)]) == 2
    monkeypatch.setattr("sys.stdin", io.StringIO(sarif_json))
    assert run_cli(["merge", str(f1), "-", "-o", str(merged_out)]) == 0
    assert merged_out.exists()

    empty_file = tmp_path / "empty.sarif"
    empty_file.write_text(SarifBuilder("bandit").build().to_json(), encoding="utf-8")
    out_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf):
        assert run_cli(["diff", str(empty_file), str(f1), "--json", "--fail-on", "error"]) == 1
    diff_payload = json.loads(out_buf.getvalue())
    assert len(diff_payload["new"]) == 1

    md_buf = io.StringIO()
    with contextlib.redirect_stdout(md_buf):
        assert run_cli(["diff", str(empty_file), str(f1), "--fail-on", "none"]) == 0
    assert "SARIF Differential Gate Summary" in md_buf.getvalue()

    junit_file = tmp_path / "rep.xml"
    assert run_cli(["to-junit", str(f1), "-o", str(junit_file)]) == 0
    round_sarif = tmp_path / "from_j.sarif"
    assert run_cli(["from-junit", str(junit_file), "-o", str(round_sarif)]) == 0
    ann_buf = io.StringIO()
    with contextlib.redirect_stdout(ann_buf):
        assert run_cli(["annotate", str(round_sarif)]) == 0
    assert "::error" in ann_buf.getvalue()

    bad_xml = tmp_path / "bad.xml"
    bad_xml.write_text("<unclosed", encoding="utf-8")
    assert run_cli(["from-junit", str(bad_xml)]) == 2

    list_json = tmp_path / "list.sarif"
    list_json.write_text("[]", encoding="utf-8")
    assert run_cli(["merge", str(list_json)]) == 2

    assert run_cli(["--unknown-flag"]) == 2
    monkeypatch.setattr("sys.argv", ["sarifkit", "validate", str(f1)])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 0


@settings(max_examples=120, deadline=None)
@given(
    raw_path=st.text(alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/_-.\\:%", min_size=0, max_size=60),
    line_text=st.text(min_size=0, max_size=80),
    rule_id=st.from_regex(r"[A-Z]{2,5}[0-9]{2,4}", fullmatch=True),
)
def test_property_uri_idempotence_and_fingerprint_crlf_invariance(
    raw_path: str, line_text: str, rule_id: str
) -> None:
    norm1 = normalize_artifact_uri(raw_path)
    norm2 = normalize_artifact_uri(norm1)
    assert norm1 == norm2
    assert not norm1.startswith("/")
    assert ".." not in norm1.split("/")

    fp_lf = compute_line_fingerprint(line_text.replace("\r\n", "\n"), rule_id=rule_id)
    fp_crlf = compute_line_fingerprint(line_text.replace("\n", "\r\n"), rule_id=rule_id)
    assert fp_lf == fp_crlf

    log = (
        SarifBuilder("prop-tool")
        .add_rule(rule_id, default_level="warning")
        .add_finding(rule_id=rule_id, message="msg", file=norm1, start_line=1, snippet=line_text)
        .build()
    )
    assert validate_sarif(log) == []
    xml_doc = sarif_to_junit_xml(log)
    ET.fromstring(xml_doc)

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import xml.etree.ElementTree as ET

from .convert import junit_xml_to_sarif, sarif_to_github_annotations, sarif_to_junit_xml
from .diff import diff_sarif_logs
from .merge import merge_sarif_logs
from .model import SarifLog
from .validator import validate_sarif

LEVEL_RANK = {"none": 0, "note": 1, "warning": 2, "error": 3}


def _read_input(source: str) -> str:
    if source == "-":
        return sys.stdin.read()
    return pathlib.Path(source).read_text(encoding="utf-8")


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sarifkit", description="OASIS SARIF 2.1.0 toolkit and CI gate.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_val = sub.add_parser("validate", help="Validate SARIF 2.1.0 file")
    p_val.add_argument("input")
    p_val.add_argument("--json", dest="as_json", action="store_true", help="Emit validation result as JSON")

    p_merge = sub.add_parser("merge", help="Merge multiple SARIF 2.1.0 files")
    p_merge.add_argument("inputs", nargs="+")
    p_merge.add_argument("-o", "--output", default="-")

    p_diff = sub.add_parser("diff", help="Diff base vs head SARIF with optional git unified diff")
    p_diff.add_argument("base")
    p_diff.add_argument("head")
    p_diff.add_argument("--patch", default=None, help="Optional git unified diff file for line-shift tolerance")
    p_diff.add_argument("--fail-on", choices=["error", "warning", "note", "none"], default="error")
    p_diff.add_argument("--format", choices=["markdown", "json"], default="markdown")
    p_diff.add_argument("--json", dest="as_json", action="store_true", help="Alias for --format json")

    p_j = sub.add_parser("to-junit", help="Convert SARIF 2.1.0 to JUnit XML")
    p_j.add_argument("input")
    p_j.add_argument("-o", "--output", default="-")

    p_fj = sub.add_parser("from-junit", help="Convert JUnit XML to SARIF 2.1.0")
    p_fj.add_argument("input")
    p_fj.add_argument("-o", "--output", default="-")

    p_ann = sub.add_parser("annotate", help="Emit GitHub Actions workflow commands")
    p_ann.add_argument("input")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    try:
        if args.cmd == "validate":
            raw = json.loads(_read_input(args.input))
            issues = validate_sarif(raw)
            if args.as_json:
                sys.stdout.write(
                    json.dumps(
                        {
                            "valid": len(issues) == 0,
                            "issueCount": len(issues),
                            "issues": [{"path": iss.path, "message": iss.message} for iss in issues],
                        },
                        indent=2,
                    )
                    + "\n"
                )
                return 1 if issues else 0
            if issues:
                for iss in issues:
                    sys.stderr.write(f"{iss.path}: {iss.message}\n")
                return 1
            return 0

        if args.cmd == "merge":
            logs = [SarifLog.from_json(_read_input(p)) for p in args.inputs]
            merged = merge_sarif_logs(logs)
            _emit(args.output, merged.to_json() + "\n")
            return 0

        if args.cmd == "diff":
            base = SarifLog.from_json(_read_input(args.base))
            head = SarifLog.from_json(_read_input(args.head))
            patch = _read_input(args.patch) if args.patch else None
            rep = diff_sarif_logs(base, head, unified_diff=patch)
            fmt = "json" if args.as_json else args.format
            if fmt == "markdown":
                sys.stdout.write(rep.to_markdown())
            else:
                sys.stdout.write(
                    json.dumps(
                        {
                            "new": [r.to_dict() for _, r in rep.new_results],
                            "fixed": [r.to_dict() for _, r in rep.fixed_results],
                            "unchangedCount": len(rep.unchanged_results),
                            "suppressedCount": len(rep.suppressed_results),
                        },
                        indent=2,
                    )
                    + "\n"
                )
            if args.fail_on != "none":
                threshold = LEVEL_RANK[args.fail_on]
                for run, res in rep.new_results:
                    if LEVEL_RANK.get(run.effective_level(res), 2) >= threshold:
                        return 1
            return 0

        if args.cmd == "to-junit":
            log = SarifLog.from_json(_read_input(args.input))
            _emit(args.output, sarif_to_junit_xml(log))
            return 0

        if args.cmd == "from-junit":
            xml = _read_input(args.input)
            _emit(args.output, junit_xml_to_sarif(xml).to_json() + "\n")
            return 0

        default_log = SarifLog.from_json(_read_input(args.input))
        for line in sarif_to_github_annotations(default_log):
            sys.stdout.write(line + "\n")
        return 0
    except (OSError, json.JSONDecodeError, ValueError, ET.ParseError) as exc:
        sys.stderr.write(f"sarifkit error: {exc}\n")
        return 2


def _emit(target: str, text: str) -> None:
    if target == "-":
        sys.stdout.write(text)
    else:
        p = pathlib.Path(target)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def main() -> None:
    raise SystemExit(run_cli())

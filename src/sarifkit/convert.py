from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from .model import SarifBuilder, SarifLog

_INVALID_XML10_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\uD800-\uDFFF\uFFFE\uFFFF]")
_XML_COMMENT_OR_CDATA_RE = re.compile(r"<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>")
_XML_DTD_RE = re.compile(r"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_STACK_LOC_RE = re.compile(
    r'(?:File\s+"([^"]+)",\s+line\s+(\d+))|(?:([A-Za-z0-9_./\\-]+\.[A-Za-z0-9]+):(\d+)(?::(\d+))?)'
)


def _clean_xml(s: str) -> str:
    return _INVALID_XML10_RE.sub("", s)


def sarif_to_junit_xml(log: SarifLog, *, fail_on_levels: set[str] | None = None) -> str:
    levels = {"error", "warning"} if fail_on_levels is None else fail_on_levels
    root = ET.Element("testsuites")
    total_tests = 0
    total_failures = 0

    for run in log.runs:
        driver_name = _clean_xml(run.tool.driver.name)
        suite = ET.SubElement(root, "testsuite", {"name": driver_name})
        s_tests = 0
        s_fails = 0
        for res in run.results:
            if res.suppressions and all(s.status in (None, "accepted") for s in res.suppressions):
                continue
            lvl = run.effective_level(res)
            uri = ""
            ln = 1
            if res.locations and res.locations[0].physical_location:
                ploc = res.locations[0].physical_location
                uri = ploc.artifact_location.uri or ""
                if ploc.region and ploc.region.start_line:
                    ln = ploc.region.start_line

            s_tests += 1
            tc = ET.SubElement(
                suite,
                "testcase",
                {
                    "name": _clean_xml(
                        f"{res.rule_id or 'finding'} ({uri}:{ln})" if uri else (res.rule_id or "finding")
                    ),
                    "classname": _clean_xml(uri) if uri else driver_name,
                    "file": _clean_xml(uri),
                    "line": str(ln),
                },
            )
            if lvl in levels:
                s_fails += 1
                fail_el = ET.SubElement(
                    tc,
                    "failure",
                    {"type": _clean_xml(res.rule_id or lvl), "message": _clean_xml(res.message.text)},
                )
                fail_el.text = _clean_xml(f"[{lvl.upper()}] {res.rule_id or ''}: {res.message.text} ({uri}:{ln})")

        if s_tests == 0:
            s_tests = 1
            ET.SubElement(suite, "testcase", {"name": "clean-scan", "classname": driver_name})

        suite.set("tests", str(s_tests))
        suite.set("failures", str(s_fails))
        total_tests += s_tests
        total_failures += s_fails

    root.set("tests", str(total_tests))
    root.set("failures", str(total_failures))
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def junit_xml_to_sarif(xml_text: str, *, tool_name: str = "junit", workspace_root: str | None = None) -> SarifLog:
    stripped = _XML_COMMENT_OR_CDATA_RE.sub("", xml_text)
    if _XML_DTD_RE.search(stripped):
        raise ValueError("XML DOCTYPE and custom entities are forbidden.")
    root = ET.fromstring(_clean_xml(xml_text))
    suites = [root] if root.tag.endswith("testsuite") else list(root.iter("testsuite"))

    builder = SarifBuilder(tool_name=tool_name, workspace_root=workspace_root)
    for suite in suites:
        suite_name = suite.attrib.get("name", "testsuite")
        for tc in suite.findall("testcase"):
            tc_name = tc.attrib.get("name", "test")
            file_attr = tc.attrib.get("file")
            line_attr = tc.attrib.get("line")
            for tag in ("failure", "error"):
                for el in tc.findall(tag):
                    msg = el.attrib.get("message") or (el.text or "").strip() or f"{tc_name} failed"
                    body = (el.text or "").strip()
                    f_path = file_attr
                    ln = int(line_attr) if (line_attr and line_attr.isdigit()) else None
                    if not f_path and body:
                        m = _STACK_LOC_RE.search(body)
                        if m:
                            f_path = m.group(1) or m.group(3)
                            ln_str = m.group(2) or m.group(4)
                            ln = int(ln_str) if ln_str and ln_str.isdigit() else 1
                    rule_id = f"{suite_name}/{el.attrib.get('type') or tag}"
                    builder.add_finding(
                        rule_id=rule_id,
                        message=msg,
                        level="error",
                        file=f_path or suite_name,
                        start_line=ln or 1,
                    )
    return builder.build()


def _escape_gh_data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_gh_prop(s: str) -> str:
    return _escape_gh_data(s).replace(":", "%3A").replace(",", "%2C")


def sarif_to_github_annotations(log: SarifLog) -> list[str]:
    commands: list[str] = []
    for run in log.runs:
        for res in run.results:
            if res.suppressions and all(s.status in (None, "accepted") for s in res.suppressions):
                continue
            lvl = run.effective_level(res)
            if lvl == "none":
                continue
            cmd = "error" if lvl == "error" else ("warning" if lvl == "warning" else "notice")
            props: list[str] = []
            if res.locations and res.locations[0].physical_location:
                ploc = res.locations[0].physical_location
                if ploc.artifact_location.uri:
                    props.append(f"file={_escape_gh_prop(ploc.artifact_location.uri)}")
                if ploc.region:
                    if ploc.region.start_line:
                        props.append(f"line={ploc.region.start_line}")
                    if ploc.region.end_line:
                        props.append(f"endLine={ploc.region.end_line}")
                    if ploc.region.start_column:
                        props.append(f"col={ploc.region.start_column}")
                    if ploc.region.end_column:
                        props.append(f"endColumn={ploc.region.end_column}")
            if res.rule_id:
                props.append(f"title={_escape_gh_prop(res.rule_id)}")
            prop_str = (" " + ",".join(props)) if props else ""
            commands.append(f"::{cmd}{prop_str}::{_escape_gh_data(res.message.text)}")
    return commands

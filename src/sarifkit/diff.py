from __future__ import annotations

import re
from dataclasses import dataclass, field

from .fingerprint import normalize_artifact_uri
from .model import Result, Run, SarifLog

_DIFF_FILE_A_RE = re.compile(r"^---\s+(?:a/)?(.+)$")
_DIFF_FILE_B_RE = re.compile(r"^\+\+\+\s+(?:b/)?(.+)$")
_DIFF_RENAME_FROM_RE = re.compile(r"^rename from\s+(.+)$")
_DIFF_RENAME_TO_RE = re.compile(r"^rename to\s+(.+)$")
_DIFF_HUNK_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")


@dataclass
class HunkDelta:
    old_start: int
    old_count: int
    new_start: int
    new_count: int


def _clean_diff_header_path(raw: str, prefix: str) -> str | None:
    path = raw.split("\t", 1)[0].strip()
    if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
        path = path[1:-1]
    if path.startswith(prefix):
        path = path[len(prefix) :]
    return None if path == "/dev/null" else normalize_artifact_uri(path)


def parse_unified_diff_renames(patch_text: str) -> dict[str, str]:
    """Extracts head_uri -> base_uri file rename mappings from a git unified diff."""
    renames: dict[str, str] = {}
    pending_rename_from: str | None = None
    pending_a_file: str | None = None

    for raw_line in patch_text.splitlines():
        if raw_line.startswith("diff --git "):
            pending_rename_from = None
            pending_a_file = None
            continue
        rf = _DIFF_RENAME_FROM_RE.match(raw_line)
        if rf:
            pending_rename_from = _clean_diff_header_path(rf.group(1), "")
            continue
        rt = _DIFF_RENAME_TO_RE.match(raw_line)
        if rt and pending_rename_from:
            new_uri = _clean_diff_header_path(rt.group(1), "")
            if new_uri and new_uri != pending_rename_from:
                renames[new_uri] = pending_rename_from
            pending_rename_from = None
            continue
        ma = _DIFF_FILE_A_RE.match(raw_line)
        if ma:
            pending_a_file = _clean_diff_header_path(ma.group(1), "a/")
            continue
        mb = _DIFF_FILE_B_RE.match(raw_line)
        if mb:
            b_file = _clean_diff_header_path(mb.group(1), "b/")
            if pending_a_file and b_file and pending_a_file != b_file:
                renames.setdefault(b_file, pending_a_file)
            pending_a_file = None
    return renames


def _parse_unified_diff_details(
    patch_text: str,
) -> tuple[dict[str, list[tuple[int, int]]], dict[str, set[int]]]:
    file_maps: dict[str, dict[int, int]] = {}
    added_lines: dict[str, set[int]] = {}
    current_file: str | None = None
    old_ln = 0
    new_ln = 0
    in_hunk = False

    def _flush_hunk_end() -> None:
        if in_hunk and current_file:
            file_maps[current_file][new_ln] = old_ln

    for raw_line in patch_text.splitlines():
        if raw_line.startswith("+++ "):
            _flush_hunk_end()
            m = _DIFF_FILE_B_RE.match(raw_line)
            if m:
                current_file = _clean_diff_header_path(m.group(1), "b/")
                if current_file:
                    file_maps.setdefault(current_file, {})
                    added_lines.setdefault(current_file, set())
            in_hunk = False
            continue
        if raw_line.startswith("--- "):
            _flush_hunk_end()
            in_hunk = False
            continue
        hm = _DIFF_HUNK_RE.match(raw_line)
        if hm and current_file:
            _flush_hunk_end()
            old_start = int(hm.group(1))
            old_count = int(hm.group(2)) if hm.group(2) is not None else 1
            new_start = int(hm.group(3))
            new_count = int(hm.group(4)) if hm.group(4) is not None else 1
            old_ln = old_start + 1 if old_count == 0 else old_start
            new_ln = new_start + 1 if new_count == 0 else new_start
            in_hunk = True
            file_maps[current_file][new_ln - 1] = old_ln - 1
            continue
        if not in_hunk or not current_file:
            continue
        if raw_line.startswith(" "):
            file_maps[current_file][new_ln] = old_ln
            old_ln += 1
            new_ln += 1
        elif raw_line.startswith("-"):
            old_ln += 1
        elif raw_line.startswith("+"):
            added_lines[current_file].add(new_ln)
            new_ln += 1
    _flush_hunk_end()

    anchors_by_file: dict[str, list[tuple[int, int]]] = {}
    for fpath, lmap in file_maps.items():
        pts = sorted((nl, nl - ol) for nl, ol in lmap.items() if nl >= 0 and ol >= 0)
        if pts:
            anchors_by_file[fpath] = pts
    return anchors_by_file, added_lines


def parse_unified_diff_line_map(patch_text: str) -> dict[str, list[tuple[int, int]]]:
    """Maps exact unchanged lines from head_line -> base_line per file from a unified git diff."""
    anchors, _ = _parse_unified_diff_details(patch_text)
    return anchors


def _remap_head_to_base_line(uri: str, head_line: int, anchors_by_file: dict[str, list[tuple[int, int]]]) -> int:
    pts = anchors_by_file.get(uri)
    if not pts or head_line <= 0:
        return head_line
    delta = 0
    for nl, d in pts:
        if nl <= head_line:
            delta = d
        else:
            break
    return max(1, head_line - delta)


def _is_suppressed(res: Result) -> bool:
    if not res.suppressions:
        return False
    return all(s.status in (None, "accepted") for s in res.suppressions)


def _extract_coords(res: Result) -> tuple[str, int]:
    if res.locations:
        ploc = res.locations[0].physical_location
        if ploc and ploc.artifact_location:
            uri = normalize_artifact_uri(ploc.artifact_location.uri or "")
            sl = ploc.region.start_line if (ploc.region and ploc.region.start_line) else 0
            return (uri, sl)
    return ("", 0)


@dataclass
class SarifDiffReport:
    new_results: list[tuple[Run, Result]] = field(default_factory=list)
    fixed_results: list[tuple[Run, Result]] = field(default_factory=list)
    unchanged_results: list[tuple[Run, Result]] = field(default_factory=list)
    suppressed_results: list[tuple[Run, Result]] = field(default_factory=list)

    def to_markdown(self) -> str:
        lines = [
            "### SARIF Differential Gate Summary",
            "",
            f"- **New findings**: {len(self.new_results)}",
            f"- **Fixed findings**: {len(self.fixed_results)}",
            f"- **Unchanged findings**: {len(self.unchanged_results)}",
            f"- **Suppressed findings**: {len(self.suppressed_results)}",
        ]
        if self.new_results:
            lines.append("")
            lines.append("| Severity | Rule | Location | Message |")
            lines.append("| :--- | :--- | :--- | :--- |")
            for run, res in self.new_results[:50]:
                uri, ln = _extract_coords(res)
                loc = f"`{uri}:{ln}`" if uri else "-"
                lvl = run.effective_level(res)
                msg = res.message.text.replace("|", "\\|").replace("\n", " ")
                lines.append(f"| **{lvl}** | `{res.rule_id or '-'}` | {loc} | {msg} |")
        return "\n".join(lines) + "\n"


def diff_sarif_logs(
    base: SarifLog,
    head: SarifLog,
    *,
    unified_diff: str | None = None,
) -> SarifDiffReport:
    anchors, added_lines = _parse_unified_diff_details(unified_diff) if unified_diff else ({}, {})
    renames = parse_unified_diff_renames(unified_diff) if unified_diff else {}
    report = SarifDiffReport()

    base_by_fp: dict[tuple[str, str, str], list[tuple[Run, Result, int]]] = {}
    base_by_loc: dict[tuple[str, str, int, str], list[tuple[Run, Result, str]]] = {}

    for run in base.runs:
        for res in run.results:
            if _is_suppressed(res):
                continue
            uri, ln = _extract_coords(res)
            rule_key = res.rule_id or ""
            fp = (res.partial_fingerprints or {}).get("primaryLocationLineHash", "")
            if fp:
                base_by_fp.setdefault((rule_key, uri, fp), []).append((run, res, ln))
            base_by_loc.setdefault((rule_key, uri, ln, res.message.text), []).append((run, res, fp))

    matched_base_ids: set[int] = set()
    active_head: list[tuple[Run, Result, str, int, str, int, str]] = []

    for run in head.runs:
        for res in run.results:
            if _is_suppressed(res):
                report.suppressed_results.append((run, res))
                continue
            head_uri, head_ln = _extract_coords(res)
            base_uri = renames.get(head_uri, head_uri)
            remapped_ln = _remap_head_to_base_line(head_uri, head_ln, anchors)
            fp = (res.partial_fingerprints or {}).get("primaryLocationLineHash", "")
            active_head.append((run, res, head_uri, head_ln, base_uri, remapped_ln, fp))

    matched_head_indices: set[int] = set()

    # Pass 1: Match content-addressed primaryLocationLineHash globally before any line-only fallback
    for idx, (_run, _res, _head_uri, _head_ln, base_uri, remapped_ln, fp) in enumerate(active_head):
        if not fp:
            continue
        rule_key = _res.rule_id or ""
        fp_candidates = [
            item
            for item in base_by_fp.get((rule_key, base_uri, fp), [])
            if id(item[1]) not in matched_base_ids
        ]
        if fp_candidates:
            exact = next((item for item in fp_candidates if item[2] == remapped_ln), fp_candidates[0])
            matched_base_ids.add(id(exact[1]))
            matched_head_indices.add(idx)

    # Pass 2: Coordinate fallback for unmatched findings on unchanged lines
    for idx, (run, res, head_uri, head_ln, base_uri, remapped_ln, _fp) in enumerate(active_head):
        if idx in matched_head_indices:
            report.unchanged_results.append((run, res))
            continue
        is_added_line = head_ln > 0 and head_ln in added_lines.get(head_uri, set())
        matched = False
        if not is_added_line:
            rule_key = res.rule_id or ""
            loc_candidates = base_by_loc.get((rule_key, base_uri, remapped_ln, res.message.text), [])
            for _b_run, b_res, _b_fp in loc_candidates:
                if id(b_res) in matched_base_ids:
                    continue
                matched_base_ids.add(id(b_res))
                matched = True
                break
        if matched:
            report.unchanged_results.append((run, res))
        else:
            report.new_results.append((run, res))

    for run in base.runs:
        for res in run.results:
            if not _is_suppressed(res) and id(res) not in matched_base_ids:
                report.fixed_results.append((run, res))

    return report

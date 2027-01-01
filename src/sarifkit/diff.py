from __future__ import annotations

import re
from dataclasses import dataclass, field

from .fingerprint import normalize_artifact_uri
from .model import Result, Run, SarifLog

_DIFF_FILE_B_RE = re.compile(r"^\+\+\+\s+(?:b/)?(.+)$")
_DIFF_HUNK_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")


@dataclass
class HunkDelta:
    old_start: int
    old_count: int
    new_start: int
    new_count: int


def parse_unified_diff_line_map(patch_text: str) -> dict[str, list[tuple[int, int]]]:
    """Maps exact unchanged lines from head_line -> base_line per file from a unified git diff."""
    file_maps: dict[str, dict[int, int]] = {}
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
                path = m.group(1).split("\t", 1)[0].strip()
                if len(path) >= 2 and path[0] == '"' and path[-1] == '"':
                    path = path[1:-1]
                if path.startswith("b/"):
                    path = path[2:]
                current_file = None if path == "/dev/null" else normalize_artifact_uri(path)
                if current_file:
                    file_maps.setdefault(current_file, {})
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
            # Record anchor before hunk so lines shifted purely below previous hunks can interpolate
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
            new_ln += 1
    _flush_hunk_end()

    # Convert each file's mapped anchors to sorted (new_line, delta_new_minus_old) pairs
    anchors_by_file: dict[str, list[tuple[int, int]]] = {}
    for fpath, lmap in file_maps.items():
        pts = sorted((nl, nl - ol) for nl, ol in lmap.items() if nl >= 0 and ol >= 0)
        if pts:
            anchors_by_file[fpath] = pts
    return anchors_by_file


def _remap_head_to_base_line(uri: str, head_line: int, anchors_by_file: dict[str, list[tuple[int, int]]]) -> int:
    pts = anchors_by_file.get(uri)
    if not pts or head_line <= 0:
        return head_line
    # Find nearest anchor <= head_line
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
    anchors = parse_unified_diff_line_map(unified_diff) if unified_diff else {}
    report = SarifDiffReport()

    # Build multiset of base signatures: prefer (rule_id, uri, line_fingerprint), fallback to (rule_id, uri, base_line)
    base_by_fp: dict[tuple[str, str, str], list[tuple[Run, Result]]] = {}
    base_by_loc: dict[tuple[str, str, int, str], list[tuple[Run, Result]]] = {}

    for run in base.runs:
        for res in run.results:
            if _is_suppressed(res):
                continue
            uri, ln = _extract_coords(res)
            fp = (res.partial_fingerprints or {}).get("primaryLocationLineHash", "")
            if fp:
                base_by_fp.setdefault((res.rule_id or "", uri, fp), []).append((run, res))
            base_by_loc.setdefault((res.rule_id or "", uri, ln, res.message.text), []).append((run, res))

    matched_base_ids: set[int] = set()

    for run in head.runs:
        for res in run.results:
            if _is_suppressed(res):
                report.suppressed_results.append((run, res))
                continue
            uri, head_ln = _extract_coords(res)
            remapped_ln = _remap_head_to_base_line(uri, head_ln, anchors)
            fp = (res.partial_fingerprints or {}).get("primaryLocationLineHash", "")

            matched = False
            loc_candidates = base_by_loc.get((res.rule_id or "", uri, remapped_ln, res.message.text), [])
            for b_run, b_res in loc_candidates:
                if id(b_res) not in matched_base_ids:
                    matched_base_ids.add(id(b_res))
                    matched = True
                    break

            if not matched and fp:
                fp_candidates = base_by_fp.get((res.rule_id or "", uri, fp), [])
                for b_run, b_res in fp_candidates:
                    if id(b_res) not in matched_base_ids:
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

from __future__ import annotations

import re
from urllib.parse import unquote

_WS_RUN_RE = re.compile(r"\s+")
_DRIVE_RE = re.compile(r"^([A-Za-z]):")


def fnv1a64_hex(text: str) -> str:
    """Deterministic 64-bit FNV-1a digest matching ci-report-kit fnv1a64Hex."""
    h = 0xCBF29CE484222325
    for byte in text.encode("utf-8"):
        h ^= byte
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def compute_line_fingerprint(
    line_content: str,
    *,
    rule_id: str | None = None,
    scope_index: int = 1,
) -> str:
    """Computes GitHub Code Scanning compatible primaryLocationLineHash (<16-hex>:<scope>)."""
    normalized = _WS_RUN_RE.sub(" ", line_content.strip())
    seed = f"{rule_id}\0{normalized}" if rule_id else normalized
    return f"{fnv1a64_hex(seed)}:{max(1, int(scope_index))}"


def _strip_file_scheme(path_str: str) -> str:
    if path_str.startswith("file://localhost/"):
        return path_str[len("file://localhost/") :]
    if path_str.startswith("file:///"):
        return path_str[len("file:///") :]
    if path_str.startswith("file://"):
        return path_str[len("file://") :]
    return path_str


def _lower_drive(path_str: str) -> str:
    return _DRIVE_RE.sub(lambda m: f"{m.group(1).lower()}:", path_str)


def normalize_artifact_uri(raw_path: str, workspace_root: str | None = None) -> str:
    """Normalizes Windows/file:// paths into clean workspace-relative POSIX URIs."""
    p = _strip_file_scheme(unquote(raw_path.strip()).replace("\\", "/"))

    if workspace_root:
        ws = _strip_file_scheme(unquote(workspace_root.strip()).replace("\\", "/")).rstrip("/")
        p_cmp = _lower_drive(p)
        ws_cmp = _lower_drive(ws)
        ws_no_lead = ws_cmp.lstrip("/")
        p_no_lead = _lower_drive(p.lstrip("/"))
        if p_cmp == ws_cmp or (ws_no_lead and p_no_lead == ws_no_lead):
            return "."
        if ws_cmp and p_cmp.startswith(ws_cmp + "/"):
            p = p[len(ws) + 1 :]
        elif ws_no_lead and p_no_lead.startswith(ws_no_lead + "/"):
            p = p.lstrip("/")[len(ws_no_lead) + 1 :]

    p = re.sub(r"^[A-Za-z]:/+", "", p).lstrip("/")
    while p.startswith("./"):
        p = p[2:]
    if not p:
        return "."

    parts: list[str] = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts) if parts else "."

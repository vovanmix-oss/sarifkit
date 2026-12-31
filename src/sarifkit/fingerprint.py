from __future__ import annotations

import posixpath
import re
from urllib.parse import unquote

_WS_RUN_RE = re.compile(r"\s+")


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


def normalize_artifact_uri(raw_path: str, workspace_root: str | None = None) -> str:
    """Normalizes Windows/file:// paths into clean workspace-relative POSIX URIs."""
    p = unquote(raw_path.strip()).replace("\\", "/")
    if p.startswith("file://localhost/"):
        p = p[len("file://localhost/") :]
    elif p.startswith("file:///"):
        p = p[len("file:///") :]
    elif p.startswith("file://"):
        p = p[len("file://") :]

    # Strip Windows drive letter prefix if workspace_root also stripped or bare
    if workspace_root:
        ws = workspace_root.strip().replace("\\", "/").rstrip("/")
        if ws.startswith("file:///"):
            ws = ws[len("file:///") :]
        ws_no_lead = ws.lstrip("/")
        p_no_lead = p.lstrip("/")
        if p == ws or p_no_lead == ws_no_lead:
            return "."
        if p.startswith(ws + "/"):
            p = p[len(ws) + 1 :]
        elif ws_no_lead and p_no_lead.startswith(ws_no_lead + "/"):
            p = p_no_lead[len(ws_no_lead) + 1 :]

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

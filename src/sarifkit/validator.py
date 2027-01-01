from __future__ import annotations

from dataclasses import dataclass
from typing import Any, TypeGuard

from .model import SarifLog

VALID_LEVELS = {"error", "warning", "note", "none"}
VALID_KINDS = {"notApplicable", "pass", "fail", "review", "open", "informational"}
VALID_BASELINE_STATES = {"new", "unchanged", "updated", "absent"}
VALID_SUPPRESSION_KINDS = {"inSource", "external"}
VALID_SUPPRESSION_STATUSES = {"accepted", "underReview", "rejected"}


@dataclass
class ValidationIssue:
    path: str
    message: str


def _is_int(v: Any) -> TypeGuard[int]:
    return isinstance(v, int) and not isinstance(v, bool)


def _validate_str_map(val: Any, path: str, issues: list[ValidationIssue]) -> None:
    if not isinstance(val, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in val.items()):
        issues.append(ValidationIssue(path, "Must be an object mapping strings to strings."))


def validate_sarif(payload: Any) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    if isinstance(payload, SarifLog):
        data = payload.to_dict()
    elif isinstance(payload, dict):
        data = payload
    else:
        return [ValidationIssue("$", "SARIF root must be a JSON object.")]

    if data.get("version") != "2.1.0":
        issues.append(ValidationIssue("$.version", f"Expected '2.1.0', got {data.get('version')!r}."))

    runs = data.get("runs")
    if not isinstance(runs, list):
        issues.append(ValidationIssue("$.runs", "runs must be an array."))
        return issues

    for r_idx, run in enumerate(runs):
        r_path = f"$.runs[{r_idx}]"
        if not isinstance(run, dict):
            issues.append(ValidationIssue(r_path, "Run entry must be an object."))
            continue
        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        if not isinstance(driver, dict) or not isinstance(driver.get("name"), str) or not driver["name"].strip():
            issues.append(ValidationIssue(f"{r_path}.tool.driver.name", "driver.name must be a non-empty string."))

        rules: Any = driver.get("rules", []) if isinstance(driver, dict) else []
        rule_ids: set[str] = set()
        if not isinstance(rules, list):
            issues.append(ValidationIssue(f"{r_path}.tool.driver.rules", "rules must be an array."))
        else:
            for rl_idx, rl in enumerate(rules):
                if not isinstance(rl, dict) or not isinstance(rl.get("id"), str) or not rl["id"]:
                    issues.append(ValidationIssue(f"{r_path}.tool.driver.rules[{rl_idx}].id", "Rule id required."))
                else:
                    if rl["id"] in rule_ids:
                        issues.append(
                            ValidationIssue(
                                f"{r_path}.tool.driver.rules[{rl_idx}].id",
                                f"Duplicate rule id {rl['id']!r}.",
                            )
                        )
                    rule_ids.add(rl["id"])
                dcfg = rl.get("defaultConfiguration") if isinstance(rl, dict) else None
                if isinstance(dcfg, dict) and "level" in dcfg and dcfg["level"] not in VALID_LEVELS:
                    issues.append(
                        ValidationIssue(
                            f"{r_path}.tool.driver.rules[{rl_idx}].defaultConfiguration.level",
                            f"Invalid level {dcfg['level']!r}.",
                        )
                    )

        results = run.get("results", [])
        if not isinstance(results, list):
            issues.append(ValidationIssue(f"{r_path}.results", "results must be an array."))
            continue

        for res_idx, res in enumerate(results):
            p = f"{r_path}.results[{res_idx}]"
            if not isinstance(res, dict):
                issues.append(ValidationIssue(p, "Result must be an object."))
                continue
            msg = res.get("message")
            if not isinstance(msg, dict):
                issues.append(ValidationIssue(f"{p}.message", "Result message must be an object."))
            else:
                has_text = "text" in msg
                has_id = "id" in msg
                text_valid = isinstance(msg.get("text"), str) and len(msg["text"]) > 0
                id_valid = isinstance(msg.get("id"), str) and len(msg["id"]) > 0
                if has_text and not isinstance(msg["text"], str):
                    issues.append(ValidationIssue(f"{p}.message.text", "message.text must be a string."))
                if has_id and not isinstance(msg["id"], str):
                    issues.append(ValidationIssue(f"{p}.message.id", "message.id must be a string."))
                if not text_valid and not id_valid:
                    issues.append(ValidationIssue(f"{p}.message", "Result message requires non-empty text or id."))

            if "level" in res and res["level"] not in VALID_LEVELS:
                issues.append(ValidationIssue(f"{p}.level", f"Invalid level {res['level']!r}."))
            if "kind" in res and res["kind"] not in VALID_KINDS:
                issues.append(ValidationIssue(f"{p}.kind", f"Invalid kind {res['kind']!r}."))
            if "baselineState" in res and res["baselineState"] not in VALID_BASELINE_STATES:
                issues.append(
                    ValidationIssue(f"{p}.baselineState", f"Invalid baselineState {res['baselineState']!r}.")
                )
            if "ruleIndex" in res:
                ri = res["ruleIndex"]
                if not _is_int(ri) or ri < 0 or not isinstance(rules, list) or ri >= len(rules):
                    issues.append(ValidationIssue(f"{p}.ruleIndex", f"Out-of-bounds ruleIndex {ri!r}."))
            if "partialFingerprints" in res:
                _validate_str_map(res["partialFingerprints"], f"{p}.partialFingerprints", issues)
            if "fingerprints" in res:
                _validate_str_map(res["fingerprints"], f"{p}.fingerprints", issues)

            if "suppressions" in res:
                supps = res["suppressions"]
                if not isinstance(supps, list):
                    issues.append(ValidationIssue(f"{p}.suppressions", "suppressions must be an array."))
                else:
                    for s_idx, s in enumerate(supps):
                        sp = f"{p}.suppressions[{s_idx}]"
                        if not isinstance(s, dict):
                            issues.append(ValidationIssue(sp, "Suppression must be an object."))
                            continue
                        if s.get("kind") not in VALID_SUPPRESSION_KINDS:
                            issues.append(
                                ValidationIssue(
                                    f"{sp}.kind",
                                    f"Suppression.kind must be one of {sorted(VALID_SUPPRESSION_KINDS)}, got {s.get('kind')!r}.",
                                )
                            )
                        if "status" in s and s["status"] not in VALID_SUPPRESSION_STATUSES:
                            issues.append(
                                ValidationIssue(
                                    f"{sp}.status",
                                    f"Suppression.status must be one of {sorted(VALID_SUPPRESSION_STATUSES)}, got {s.get('status')!r}.",
                                )
                            )

            if "locations" in res:
                locs = res["locations"]
                if not isinstance(locs, list):
                    issues.append(ValidationIssue(f"{p}.locations", "locations must be an array."))
                else:
                    for l_idx, loc in enumerate(locs):
                        lp = f"{p}.locations[{l_idx}]"
                        if not isinstance(loc, dict):
                            issues.append(ValidationIssue(lp, "Location must be an object."))
                            continue
                        if "physicalLocation" not in loc:
                            continue
                        ploc = loc["physicalLocation"]
                        if not isinstance(ploc, dict):
                            issues.append(ValidationIssue(f"{lp}.physicalLocation", "physicalLocation must be an object."))
                            continue
                        if "region" not in ploc:
                            continue
                        reg = ploc["region"]
                        if not isinstance(reg, dict):
                            issues.append(ValidationIssue(f"{lp}.region", "region must be an object."))
                            continue
                        sl = reg.get("startLine")
                        sc = reg.get("startColumn")
                        el = reg.get("endLine")
                        ec = reg.get("endColumn")
                        co = reg.get("charOffset")
                        cl = reg.get("charLength")
                        if sl is not None and (not _is_int(sl) or sl < 1):
                            issues.append(ValidationIssue(f"{lp}.region.startLine", "Must be >= 1."))
                        if sc is not None and (not _is_int(sc) or sc < 1):
                            issues.append(ValidationIssue(f"{lp}.region.startColumn", "Must be >= 1."))
                        if el is not None and (not _is_int(el) or el < 1):
                            issues.append(ValidationIssue(f"{lp}.region.endLine", "Must be >= 1."))
                        if ec is not None and (not _is_int(ec) or ec < 1):
                            issues.append(ValidationIssue(f"{lp}.region.endColumn", "Must be >= 1."))
                        if co is not None and (not _is_int(co) or co < 0):
                            issues.append(ValidationIssue(f"{lp}.region.charOffset", "Must be >= 0."))
                        if cl is not None and (not _is_int(cl) or cl < 0):
                            issues.append(ValidationIssue(f"{lp}.region.charLength", "Must be >= 0."))
                        if _is_int(sl) and _is_int(el) and el < sl:
                            issues.append(ValidationIssue(f"{lp}.region.endLine", "endLine < startLine."))
                        if _is_int(sl) and _is_int(el) and sl == el and _is_int(sc) and _is_int(ec) and ec < sc:
                            issues.append(ValidationIssue(f"{lp}.region.endColumn", "endColumn < startColumn."))

    return issues

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .model import SarifLog

VALID_LEVELS = {"error", "warning", "note", "none"}
VALID_KINDS = {"notApplicable", "pass", "fail", "review", "open", "informational"}
VALID_SUPPRESSION_KINDS = {"inSource", "external"}
VALID_SUPPRESSION_STATUSES = {"accepted", "underReview", "rejected"}


@dataclass
class ValidationIssue:
    path: str
    message: str


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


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
        rules = driver.get("rules", []) if isinstance(driver, dict) else []
        rule_ids: set[str] = set()
        if isinstance(rules, list):
            for rl_idx, rl in enumerate(rules):
                if not isinstance(rl, dict) or not isinstance(rl.get("id"), str) or not rl["id"]:
                    issues.append(ValidationIssue(f"{r_path}.tool.driver.rules[{rl_idx}].id", "Rule id required."))
                else:
                    if rl["id"] in rule_ids:
                        issues.append(
                            ValidationIssue(f"{r_path}.tool.driver.rules[{rl_idx}].id", f"Duplicate rule id {rl['id']!r}.")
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
            if not isinstance(msg, dict) or (not msg.get("text") and not msg.get("id")):
                issues.append(ValidationIssue(f"{p}.message", "Result message requires non-empty text or id."))
            if "level" in res and res["level"] not in VALID_LEVELS:
                issues.append(ValidationIssue(f"{p}.level", f"Invalid level {res['level']!r}."))
            if "kind" in res and res["kind"] not in VALID_KINDS:
                issues.append(ValidationIssue(f"{p}.kind", f"Invalid kind {res['kind']!r}."))
            if "ruleIndex" in res:
                ri = res["ruleIndex"]
                if not _is_int(ri) or ri < 0 or (isinstance(rules, list) and ri >= len(rules)):
                    issues.append(ValidationIssue(f"{p}.ruleIndex", f"Out-of-bounds ruleIndex {ri!r}."))

            # Validate §3.35.3 Suppressions (kind + status enum)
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
                        if "status" in s and s["status"] is not None and s["status"] not in VALID_SUPPRESSION_STATUSES:
                            issues.append(
                                ValidationIssue(
                                    f"{sp}.status",
                                    f"Suppression.status must be one of {sorted(VALID_SUPPRESSION_STATUSES)}, got {s.get('status')!r}.",
                                )
                            )

            locs = res.get("locations")
            if isinstance(locs, list):
                for l_idx, loc in enumerate(locs):
                    if not isinstance(loc, dict):
                        continue
                    ploc = loc.get("physicalLocation")
                    if not isinstance(ploc, dict):
                        continue
                    reg = ploc.get("region")
                    if isinstance(reg, dict):
                        sl = reg.get("startLine")
                        sc = reg.get("startColumn")
                        el = reg.get("endLine")
                        ec = reg.get("endColumn")
                        if sl is not None and (not _is_int(sl) or sl < 1):
                            issues.append(ValidationIssue(f"{p}.locations[{l_idx}].region.startLine", "Must be >= 1."))
                        if sc is not None and (not _is_int(sc) or sc < 1):
                            issues.append(ValidationIssue(f"{p}.locations[{l_idx}].region.startColumn", "Must be >= 1."))
                        if _is_int(sl) and _is_int(el) and el < sl:
                            issues.append(
                                ValidationIssue(f"{p}.locations[{l_idx}].region.endLine", "endLine < startLine.")
                            )
                        if (
                            isinstance(sl, int)
                            and isinstance(el, int)
                            and sl == el
                            and _is_int(sc)
                            and _is_int(ec)
                            and ec < sc
                        ):
                            issues.append(
                                ValidationIssue(f"{p}.locations[{l_idx}].region.endColumn", "endColumn < startColumn.")
                            )

    return issues

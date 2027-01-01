from __future__ import annotations

from typing import Any, TypeGuard

from .model import Invocation, ReportingDescriptor, Result, Run, SarifLog, Tool, ToolComponent


def _is_strict_int(v: Any) -> TypeGuard[int]:
    return isinstance(v, int) and not isinstance(v, bool)


def _resolve_rule_id(run: Run, res: Result) -> str:
    if res.rule_id:
        return res.rule_id
    rules = run.tool.driver.rules
    if _is_strict_int(res.rule_index) and 0 <= res.rule_index < len(rules):
        return rules[res.rule_index].id
    return ""


def _result_dedup_key(
    run: Run, res: Result
) -> tuple[str, str, int, int, str, str, str, tuple[tuple[str, str], ...]]:
    uri = ""
    sl = 0
    sc = 0
    if res.locations:
        loc0 = res.locations[0]
        if loc0 and loc0.physical_location and loc0.physical_location.artifact_location:
            uri = loc0.physical_location.artifact_location.uri or ""
            reg = loc0.physical_location.region
            if reg:
                sl = reg.start_line or 0
                sc = reg.start_column or 0
    fp = (res.partial_fingerprints or {}).get("primaryLocationLineHash", "")
    rule_id = _resolve_rule_id(run, res)
    lvl = run.effective_level(res)
    supps = tuple(sorted((s.kind, s.status or "") for s in (res.suppressions or [])))
    return (rule_id, uri, sl, sc, fp, res.message.text, lvl, supps)


def merge_sarif_logs(
    logs: list[SarifLog],
    *,
    combine_runs_by_tool: bool = True,
    deduplicate_results: bool = True,
) -> SarifLog:
    if not logs:
        return SarifLog(runs=[])
    if not combine_runs_by_tool:
        all_runs: list[Run] = []
        for lg in logs:
            all_runs.extend(lg.runs)
        return SarifLog(runs=all_runs)

    grouped_order: list[str] = []
    drivers: dict[str, ToolComponent] = {}
    extensions_map: dict[str, dict[str, ToolComponent]] = {}
    rules_map: dict[str, dict[str, ReportingDescriptor]] = {}
    results_map: dict[str, list[tuple[Result, str]]] = {}
    invocations_map: dict[str, list[Invocation]] = {}
    automation_map: dict[str, dict[str, Any] | None] = {}
    properties_map: dict[str, dict[str, Any]] = {}
    extra_map: dict[str, dict[str, Any]] = {}
    seen_keys: dict[str, set[tuple[Any, ...]]] = {}

    for lg in logs:
        for run in lg.runs:
            t_key = f"{run.tool.driver.name}@{run.tool.driver.version or ''}"
            if t_key not in drivers:
                grouped_order.append(t_key)
                drivers[t_key] = ToolComponent(
                    name=run.tool.driver.name,
                    version=run.tool.driver.version,
                    semantic_version=run.tool.driver.semantic_version,
                    information_uri=run.tool.driver.information_uri,
                    organization=run.tool.driver.organization,
                    rules=[],
                    properties=dict(run.tool.driver.properties) if run.tool.driver.properties else None,
                    _extra=dict(run.tool.driver._extra),
                )
                extensions_map[t_key] = {}
                rules_map[t_key] = {}
                results_map[t_key] = []
                invocations_map[t_key] = []
                automation_map[t_key] = None
                properties_map[t_key] = {}
                extra_map[t_key] = {}
                seen_keys[t_key] = set()

            for ext in run.tool.extensions or []:
                ext_key = f"{ext.name}@{ext.version or ''}"
                extensions_map[t_key].setdefault(ext_key, ext)

            if run.invocations:
                invocations_map[t_key].extend(run.invocations)
            if automation_map[t_key] is None and run.automation_details is not None:
                automation_map[t_key] = dict(run.automation_details)
            if run.properties:
                properties_map[t_key].update(run.properties)
            for ek, ev in run._extra.items():
                if ek not in extra_map[t_key]:
                    extra_map[t_key][ek] = ev

            for r_desc in run.tool.driver.rules:
                rules_map[t_key].setdefault(r_desc.id, r_desc)

            for res in run.results:
                orig_rule_id = _resolve_rule_id(run, res)
                key = _result_dedup_key(run, res)
                if deduplicate_results and key in seen_keys[t_key]:
                    continue
                seen_keys[t_key].add(key)
                results_map[t_key].append((res, orig_rule_id))

    merged_runs: list[Run] = []
    for t_key in grouped_order:
        drv = drivers[t_key]
        ordered_rules = list(rules_map[t_key].values())
        idx_by_id = {r.id: idx for idx, r in enumerate(ordered_rules)}
        drv.rules = ordered_rules

        reindexed: list[Result] = []
        for res, orig_rule_id in results_map[t_key]:
            r_copy = Result.from_dict(res.to_dict())
            if orig_rule_id and orig_rule_id in idx_by_id:
                r_copy.rule_index = idx_by_id[orig_rule_id]
            reindexed.append(r_copy)

        exts = list(extensions_map[t_key].values()) or None
        invs = invocations_map[t_key] or None
        props = properties_map[t_key] or None
        merged_runs.append(
            Run(
                tool=Tool(driver=drv, extensions=exts),
                results=reindexed,
                invocations=invs,
                automation_details=automation_map[t_key],
                properties=props,
                _extra=extra_map[t_key],
            )
        )

    return SarifLog(runs=merged_runs)

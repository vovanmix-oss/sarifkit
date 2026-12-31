from __future__ import annotations

from .model import ReportingDescriptor, Result, Run, SarifLog, Tool, ToolComponent


def _result_dedup_key(res: Result) -> tuple[str, str, int, int, str, str]:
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
    return (res.rule_id or "", uri, sl, sc, fp, res.message.text)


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
    rules_map: dict[str, dict[str, ReportingDescriptor]] = {}
    results_map: dict[str, list[Result]] = {}
    seen_keys: dict[str, set[tuple[str, str, int, int, str, str]]] = {}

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
                )
                rules_map[t_key] = {}
                results_map[t_key] = []
                seen_keys[t_key] = set()

            for r_desc in run.tool.driver.rules:
                rules_map[t_key].setdefault(r_desc.id, r_desc)

            for res in run.results:
                key = _result_dedup_key(res)
                if deduplicate_results and key in seen_keys[t_key]:
                    continue
                seen_keys[t_key].add(key)
                results_map[t_key].append(res)

    merged_runs: list[Run] = []
    for t_key in grouped_order:
        drv = drivers[t_key]
        ordered_rules = list(rules_map[t_key].values())
        idx_by_id = {r.id: idx for idx, r in enumerate(ordered_rules)}
        drv.rules = ordered_rules

        reindexed: list[Result] = []
        for res in results_map[t_key]:
            r_copy = Result.from_dict(res.to_dict())
            if r_copy.rule_id and r_copy.rule_id in idx_by_id:
                r_copy.rule_index = idx_by_id[r_copy.rule_id]
            reindexed.append(r_copy)
        merged_runs.append(Run(tool=Tool(driver=drv), results=reindexed))

    return SarifLog(runs=merged_runs)

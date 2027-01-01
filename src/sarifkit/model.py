from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, TypeGuard

from .fingerprint import compute_line_fingerprint, normalize_artifact_uri

SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"


def _is_strict_int(v: Any) -> TypeGuard[int]:
    return isinstance(v, int) and not isinstance(v, bool)


def _clean_dict(pairs: list[tuple[str, Any]], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if extra:
        out.update(extra)
    for k, v in pairs:
        if v is not None:
            out[k] = v
    return out


def _extract_extra(d: dict[str, Any], known: set[str]) -> dict[str, Any]:
    return {k: v for k, v in d.items() if k not in known}


@dataclass
class Message:
    text: str
    markdown: str | None = None
    id: str | None = None
    arguments: list[str] | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("text", self.text if (self.text or not self.id) else None),
                ("markdown", self.markdown),
                ("id", self.id),
                ("arguments", self.arguments),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Message:
        if not isinstance(d, dict):
            raise ValueError("Message must be an object.")
        return cls(
            text=str(d.get("text", "")),
            markdown=d.get("markdown"),
            id=d.get("id"),
            arguments=list(d["arguments"]) if isinstance(d.get("arguments"), list) else None,
            _extra=_extract_extra(d, {"text", "markdown", "id", "arguments"}),
        )


@dataclass
class MultiformatMessage:
    text: str
    markdown: str | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict([("text", self.text), ("markdown", self.markdown)], self._extra)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> MultiformatMessage:
        if not isinstance(d, dict):
            raise ValueError("MultiformatMessage must be an object.")
        return cls(
            text=str(d.get("text", "")),
            markdown=d.get("markdown"),
            _extra=_extract_extra(d, {"text", "markdown"}),
        )


@dataclass
class ReportingConfiguration:
    level: str | None = None
    enabled: bool | None = None
    rank: float | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [("level", self.level), ("enabled", self.enabled), ("rank", self.rank)],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ReportingConfiguration:
        if not isinstance(d, dict):
            raise ValueError("ReportingConfiguration must be an object.")
        return cls(
            level=d.get("level"),
            enabled=d.get("enabled"),
            rank=d.get("rank"),
            _extra=_extract_extra(d, {"level", "enabled", "rank"}),
        )


@dataclass
class ReportingDescriptor:
    id: str
    name: str | None = None
    short_description: MultiformatMessage | None = None
    full_description: MultiformatMessage | None = None
    help_uri: str | None = None
    help: MultiformatMessage | None = None
    default_configuration: ReportingConfiguration | None = None
    properties: dict[str, Any] | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("id", self.id),
                ("name", self.name),
                ("shortDescription", self.short_description.to_dict() if self.short_description else None),
                ("fullDescription", self.full_description.to_dict() if self.full_description else None),
                ("helpUri", self.help_uri),
                ("help", self.help.to_dict() if self.help else None),
                (
                    "defaultConfiguration",
                    self.default_configuration.to_dict() if self.default_configuration else None,
                ),
                ("properties", self.properties),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ReportingDescriptor:
        if not isinstance(d, dict) or not isinstance(d.get("id"), str) or not d["id"]:
            raise ValueError("ReportingDescriptor requires a non-empty string 'id'.")
        known = {
            "id",
            "name",
            "shortDescription",
            "fullDescription",
            "helpUri",
            "help",
            "defaultConfiguration",
            "properties",
        }
        return cls(
            id=d["id"],
            name=d.get("name"),
            short_description=MultiformatMessage.from_dict(d["shortDescription"])
            if isinstance(d.get("shortDescription"), dict)
            else None,
            full_description=MultiformatMessage.from_dict(d["fullDescription"])
            if isinstance(d.get("fullDescription"), dict)
            else None,
            help_uri=d.get("helpUri"),
            help=MultiformatMessage.from_dict(d["help"]) if isinstance(d.get("help"), dict) else None,
            default_configuration=ReportingConfiguration.from_dict(d["defaultConfiguration"])
            if isinstance(d.get("defaultConfiguration"), dict)
            else None,
            properties=dict(d["properties"]) if isinstance(d.get("properties"), dict) else None,
            _extra=_extract_extra(d, known),
        )


@dataclass
class ToolComponent:
    name: str
    version: str | None = None
    semantic_version: str | None = None
    information_uri: str | None = None
    organization: str | None = None
    rules: list[ReportingDescriptor] = field(default_factory=list)
    properties: dict[str, Any] | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("name", self.name),
                ("version", self.version),
                ("semanticVersion", self.semantic_version),
                ("informationUri", self.information_uri),
                ("organization", self.organization),
                ("rules", [r.to_dict() for r in self.rules] if self.rules else None),
                ("properties", self.properties),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ToolComponent:
        if not isinstance(d, dict):
            raise ValueError("ToolComponent must be an object.")
        raw_rules = d.get("rules")
        known = {"name", "version", "semanticVersion", "informationUri", "organization", "rules", "properties"}
        return cls(
            name=str(d.get("name", "")),
            version=d.get("version"),
            semantic_version=d.get("semanticVersion"),
            information_uri=d.get("informationUri"),
            organization=d.get("organization"),
            rules=[
                ReportingDescriptor.from_dict(r)
                for r in raw_rules
                if isinstance(r, dict) and isinstance(r.get("id"), str) and r["id"]
            ]
            if isinstance(raw_rules, list)
            else [],
            properties=dict(d["properties"]) if isinstance(d.get("properties"), dict) else None,
            _extra=_extract_extra(d, known),
        )


@dataclass
class Tool:
    driver: ToolComponent
    extensions: list[ToolComponent] | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("driver", self.driver.to_dict()),
                ("extensions", [e.to_dict() for e in self.extensions] if self.extensions else None),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Tool:
        if not isinstance(d, dict):
            raise ValueError("Tool must be an object.")
        exts = d.get("extensions")
        drv = d.get("driver")
        return cls(
            driver=ToolComponent.from_dict(drv) if isinstance(drv, dict) else ToolComponent(name=""),
            extensions=[ToolComponent.from_dict(e) for e in exts if isinstance(e, dict)]
            if isinstance(exts, list)
            else None,
            _extra=_extract_extra(d, {"driver", "extensions"}),
        )


@dataclass
class ArtifactLocation:
    uri: str | None = None
    uri_base_id: str | None = None
    index: int | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [("uri", self.uri), ("uriBaseId", self.uri_base_id), ("index", self.index)],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ArtifactLocation:
        if not isinstance(d, dict):
            raise ValueError("ArtifactLocation must be an object.")
        return cls(
            uri=d.get("uri"),
            uri_base_id=d.get("uriBaseId"),
            index=d.get("index"),
            _extra=_extract_extra(d, {"uri", "uriBaseId", "index"}),
        )


@dataclass
class ArtifactContent:
    text: str | None = None
    rendered: MultiformatMessage | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [("text", self.text), ("rendered", self.rendered.to_dict() if self.rendered else None)],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ArtifactContent:
        if not isinstance(d, dict):
            raise ValueError("ArtifactContent must be an object.")
        return cls(
            text=d.get("text"),
            rendered=MultiformatMessage.from_dict(d["rendered"])
            if isinstance(d.get("rendered"), dict)
            else None,
            _extra=_extract_extra(d, {"text", "rendered"}),
        )


@dataclass
class Region:
    start_line: int | None = None
    start_column: int | None = None
    end_line: int | None = None
    end_column: int | None = None
    char_offset: int | None = None
    char_length: int | None = None
    snippet: ArtifactContent | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("startLine", self.start_line),
                ("startColumn", self.start_column),
                ("endLine", self.end_line),
                ("endColumn", self.end_column),
                ("charOffset", self.char_offset),
                ("charLength", self.char_length),
                ("snippet", self.snippet.to_dict() if self.snippet else None),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Region:
        if not isinstance(d, dict):
            raise ValueError("Region must be an object.")
        known = {"startLine", "startColumn", "endLine", "endColumn", "charOffset", "charLength", "snippet"}
        return cls(
            start_line=d.get("startLine"),
            start_column=d.get("startColumn"),
            end_line=d.get("endLine"),
            end_column=d.get("endColumn"),
            char_offset=d.get("charOffset"),
            char_length=d.get("charLength"),
            snippet=ArtifactContent.from_dict(d["snippet"]) if isinstance(d.get("snippet"), dict) else None,
            _extra=_extract_extra(d, known),
        )


@dataclass
class PhysicalLocation:
    artifact_location: ArtifactLocation
    region: Region | None = None
    context_region: Region | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("artifactLocation", self.artifact_location.to_dict()),
                ("region", self.region.to_dict() if self.region else None),
                ("contextRegion", self.context_region.to_dict() if self.context_region else None),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> PhysicalLocation:
        if not isinstance(d, dict):
            raise ValueError("PhysicalLocation must be an object.")
        aloc = d.get("artifactLocation")
        return cls(
            artifact_location=ArtifactLocation.from_dict(aloc) if isinstance(aloc, dict) else ArtifactLocation(),
            region=Region.from_dict(d["region"]) if isinstance(d.get("region"), dict) else None,
            context_region=Region.from_dict(d["contextRegion"])
            if isinstance(d.get("contextRegion"), dict)
            else None,
            _extra=_extract_extra(d, {"artifactLocation", "region", "contextRegion"}),
        )


@dataclass
class Location:
    physical_location: PhysicalLocation | None = None
    message: Message | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("physicalLocation", self.physical_location.to_dict() if self.physical_location else None),
                ("message", self.message.to_dict() if self.message else None),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Location:
        if not isinstance(d, dict):
            raise ValueError("Location must be an object.")
        return cls(
            physical_location=PhysicalLocation.from_dict(d["physicalLocation"])
            if isinstance(d.get("physicalLocation"), dict)
            else None,
            message=Message.from_dict(d["message"]) if isinstance(d.get("message"), dict) else None,
            _extra=_extract_extra(d, {"physicalLocation", "message"}),
        )


@dataclass
class Suppression:
    kind: str
    status: str | None = None
    justification: str | None = None
    guid: str | None = None
    location: Location | None = None
    properties: dict[str, Any] | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("kind", self.kind),
                ("status", self.status),
                ("justification", self.justification),
                ("guid", self.guid),
                ("location", self.location.to_dict() if self.location else None),
                ("properties", self.properties),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Suppression:
        if not isinstance(d, dict):
            raise ValueError("Suppression must be an object.")
        known = {"kind", "status", "justification", "guid", "location", "properties"}
        return cls(
            kind=str(d.get("kind", "")),
            status=d.get("status"),
            justification=d.get("justification"),
            guid=d.get("guid"),
            location=Location.from_dict(d["location"]) if isinstance(d.get("location"), dict) else None,
            properties=dict(d["properties"]) if isinstance(d.get("properties"), dict) else None,
            _extra=_extract_extra(d, known),
        )


@dataclass
class Replacement:
    deleted_region: Region
    inserted_content: ArtifactContent | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("deletedRegion", self.deleted_region.to_dict()),
                ("insertedContent", self.inserted_content.to_dict() if self.inserted_content else None),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Replacement:
        if not isinstance(d, dict):
            raise ValueError("Replacement must be an object.")
        del_reg = d.get("deletedRegion")
        return cls(
            deleted_region=Region.from_dict(del_reg) if isinstance(del_reg, dict) else Region(),
            inserted_content=ArtifactContent.from_dict(d["insertedContent"])
            if isinstance(d.get("insertedContent"), dict)
            else None,
            _extra=_extract_extra(d, {"deletedRegion", "insertedContent"}),
        )


@dataclass
class ArtifactChange:
    artifact_location: ArtifactLocation
    replacements: list[Replacement]
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("artifactLocation", self.artifact_location.to_dict()),
                ("replacements", [r.to_dict() for r in self.replacements]),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ArtifactChange:
        if not isinstance(d, dict):
            raise ValueError("ArtifactChange must be an object.")
        aloc = d.get("artifactLocation")
        raw_reps = d.get("replacements")
        return cls(
            artifact_location=ArtifactLocation.from_dict(aloc) if isinstance(aloc, dict) else ArtifactLocation(),
            replacements=[Replacement.from_dict(r) for r in raw_reps if isinstance(r, dict)]
            if isinstance(raw_reps, list)
            else [],
            _extra=_extract_extra(d, {"artifactLocation", "replacements"}),
        )


@dataclass
class Fix:
    artifact_changes: list[ArtifactChange]
    description: Message | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("description", self.description.to_dict() if self.description else None),
                ("artifactChanges", [c.to_dict() for c in self.artifact_changes]),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Fix:
        if not isinstance(d, dict):
            raise ValueError("Fix must be an object.")
        raw_changes = d.get("artifactChanges")
        return cls(
            description=Message.from_dict(d["description"]) if isinstance(d.get("description"), dict) else None,
            artifact_changes=[ArtifactChange.from_dict(c) for c in raw_changes if isinstance(c, dict)]
            if isinstance(raw_changes, list)
            else [],
            _extra=_extract_extra(d, {"description", "artifactChanges"}),
        )


@dataclass
class Invocation:
    execution_successful: bool
    command_line: str | None = None
    exit_code: int | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("executionSuccessful", self.execution_successful),
                ("commandLine", self.command_line),
                ("exitCode", self.exit_code),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Invocation:
        if not isinstance(d, dict):
            raise ValueError("Invocation must be an object.")
        return cls(
            execution_successful=bool(d.get("executionSuccessful", True)),
            command_line=d.get("commandLine"),
            exit_code=d.get("exitCode"),
            _extra=_extract_extra(d, {"executionSuccessful", "commandLine", "exitCode"}),
        )


@dataclass
class Result:
    message: Message
    rule_id: str | None = None
    rule_index: int | None = None
    level: str | None = None
    kind: str | None = None
    baseline_state: str | None = None
    locations: list[Location] | None = None
    partial_fingerprints: dict[str, str] | None = None
    fingerprints: dict[str, str] | None = None
    suppressions: list[Suppression] | None = None
    fixes: list[Fix] | None = None
    properties: dict[str, Any] | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("ruleId", self.rule_id),
                ("ruleIndex", self.rule_index),
                ("level", self.level),
                ("kind", self.kind),
                ("baselineState", self.baseline_state),
                ("message", self.message.to_dict()),
                ("locations", [loc.to_dict() for loc in self.locations] if self.locations is not None else None),
                ("partialFingerprints", self.partial_fingerprints),
                ("fingerprints", self.fingerprints),
                ("suppressions", [s.to_dict() for s in self.suppressions] if self.suppressions is not None else None),
                ("fixes", [f.to_dict() for f in self.fixes] if self.fixes is not None else None),
                ("properties", self.properties),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Result:
        if not isinstance(d, dict):
            raise ValueError("Result must be an object.")
        locs = d.get("locations")
        supps = d.get("suppressions")
        fixes = d.get("fixes")
        known = {
            "message",
            "ruleId",
            "ruleIndex",
            "level",
            "kind",
            "baselineState",
            "locations",
            "partialFingerprints",
            "fingerprints",
            "suppressions",
            "fixes",
            "properties",
        }
        return cls(
            message=Message.from_dict(d["message"]) if isinstance(d.get("message"), dict) else Message(text=""),
            rule_id=d.get("ruleId"),
            rule_index=d.get("ruleIndex"),
            level=d.get("level"),
            kind=d.get("kind"),
            baseline_state=d.get("baselineState"),
            locations=[Location.from_dict(x) for x in locs if isinstance(x, dict)]
            if isinstance(locs, list)
            else None,
            partial_fingerprints=dict(d["partialFingerprints"])
            if isinstance(d.get("partialFingerprints"), dict)
            else None,
            fingerprints=dict(d["fingerprints"]) if isinstance(d.get("fingerprints"), dict) else None,
            suppressions=[Suppression.from_dict(s) for s in supps if isinstance(s, dict)]
            if isinstance(supps, list)
            else None,
            fixes=[Fix.from_dict(f) for f in fixes if isinstance(f, dict)] if isinstance(fixes, list) else None,
            properties=dict(d["properties"]) if isinstance(d.get("properties"), dict) else None,
            _extra=_extract_extra(d, known),
        )


@dataclass
class Run:
    tool: Tool
    results: list[Result] = field(default_factory=list)
    invocations: list[Invocation] | None = None
    automation_details: dict[str, Any] | None = None
    properties: dict[str, Any] | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def effective_level(self, res: Result) -> str:
        if res.level:
            return res.level
        if res.kind in ("pass", "notApplicable", "informational"):
            return "none"
        rules = self.tool.driver.rules
        if _is_strict_int(res.rule_index) and 0 <= res.rule_index < len(rules):
            cfg = rules[res.rule_index].default_configuration
            if cfg and cfg.level:
                return cfg.level
        if res.rule_id:
            for r in rules:
                if r.id == res.rule_id and r.default_configuration and r.default_configuration.level:
                    return r.default_configuration.level
        return "warning"

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("tool", self.tool.to_dict()),
                ("invocations", [i.to_dict() for i in self.invocations] if self.invocations is not None else None),
                ("automationDetails", self.automation_details),
                ("results", [r.to_dict() for r in self.results]),
                ("properties", self.properties),
            ],
            self._extra,
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Run:
        if not isinstance(d, dict):
            raise ValueError("Run must be an object.")
        raw_results = d.get("results", [])
        if raw_results is not None and not isinstance(raw_results, list):
            raise ValueError("Run.results must be an array.")
        invs = d.get("invocations")
        raw_tool = d.get("tool")
        known = {"tool", "results", "invocations", "automationDetails", "properties"}
        return cls(
            tool=Tool.from_dict(raw_tool) if isinstance(raw_tool, dict) else Tool(driver=ToolComponent(name="")),
            results=[Result.from_dict(r) for r in (raw_results or []) if isinstance(r, dict)],
            invocations=[Invocation.from_dict(i) for i in invs if isinstance(i, dict)]
            if isinstance(invs, list)
            else None,
            automation_details=dict(d["automationDetails"])
            if isinstance(d.get("automationDetails"), dict)
            else None,
            properties=dict(d["properties"]) if isinstance(d.get("properties"), dict) else None,
            _extra=_extract_extra(d, known),
        )


@dataclass
class SarifLog:
    runs: list[Run]
    version: str = "2.1.0"
    schema_uri: str = SARIF_SCHEMA_URL
    properties: dict[str, Any] | None = None
    _extra: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("$schema", self.schema_uri),
                ("version", self.version),
                ("runs", [r.to_dict() for r in self.runs]),
                ("properties", self.properties),
            ],
            self._extra,
        )

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SarifLog:
        if not isinstance(d, dict):
            raise ValueError("SARIF root must be a JSON object.")
        raw_runs = d.get("runs", [])
        if not isinstance(raw_runs, list):
            raise ValueError("SARIF 'runs' must be an array.")
        known = {"$schema", "version", "runs", "properties"}
        return cls(
            version=str(d.get("version", "2.1.0")),
            schema_uri=str(d.get("$schema", SARIF_SCHEMA_URL)),
            runs=[Run.from_dict(r) for r in raw_runs if isinstance(r, dict)],
            properties=dict(d["properties"]) if isinstance(d.get("properties"), dict) else None,
            _extra=_extract_extra(d, known),
        )

    @classmethod
    def from_json(cls, raw: str) -> SarifLog:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("SARIF root must be a JSON object.")
        return cls.from_dict(parsed)


class SarifBuilder:
    def __init__(
        self,
        tool_name: str,
        *,
        tool_version: str | None = None,
        information_uri: str | None = None,
        workspace_root: str | None = None,
        automation_id: str | None = None,
    ) -> None:
        self.tool_name = tool_name
        self.tool_version = tool_version
        self.information_uri = information_uri
        self.workspace_root = workspace_root
        self.automation_id = automation_id
        self._rules_index: dict[str, int] = {}
        self._rules: list[ReportingDescriptor] = []
        self._results: list[Result] = []
        self._invocations: list[Invocation] = []

    def add_rule(
        self,
        rule_id: str,
        *,
        short_description: str | None = None,
        help_uri: str | None = None,
        default_level: str | None = None,
        properties: dict[str, Any] | None = None,
    ) -> SarifBuilder:
        if rule_id in self._rules_index:
            return self
        self._rules_index[rule_id] = len(self._rules)
        self._rules.append(
            ReportingDescriptor(
                id=rule_id,
                short_description=MultiformatMessage(text=short_description) if short_description else None,
                help_uri=help_uri,
                default_configuration=ReportingConfiguration(level=default_level) if default_level else None,
                properties=properties,
            )
        )
        return self

    def add_invocation(self, *, execution_successful: bool, exit_code: int | None = None) -> SarifBuilder:
        self._invocations.append(Invocation(execution_successful=execution_successful, exit_code=exit_code))
        return self

    def add_finding(
        self,
        *,
        rule_id: str,
        message: str,
        level: str | None = None,
        file: str | None = None,
        start_line: int | None = None,
        start_column: int | None = None,
        end_line: int | None = None,
        end_column: int | None = None,
        snippet: str | None = None,
        line_content_for_fingerprint: str | None = None,
        suppressions: list[Suppression] | None = None,
        fixes: list[Fix] | None = None,
        properties: dict[str, Any] | None = None,
    ) -> SarifBuilder:
        if rule_id not in self._rules_index:
            self.add_rule(rule_id)
        rule_idx = self._rules_index[rule_id]

        locs: list[Location] | None = None
        uri: str | None = None
        if file:
            uri = normalize_artifact_uri(file, self.workspace_root)
            region: Region | None = None
            if start_line is not None or snippet is not None:
                region = Region(
                    start_line=start_line,
                    start_column=start_column,
                    end_line=end_line,
                    end_column=end_column,
                    snippet=ArtifactContent(text=snippet) if snippet is not None else None,
                )
            locs = [Location(physical_location=PhysicalLocation(ArtifactLocation(uri=uri), region=region))]

        fp_basis = line_content_for_fingerprint or snippet or f"{uri or ''}:{start_line or 0}:{message}"
        fp = compute_line_fingerprint(fp_basis, rule_id=rule_id)

        self._results.append(
            Result(
                rule_id=rule_id,
                rule_index=rule_idx,
                level=level,
                message=Message(text=message),
                locations=locs,
                partial_fingerprints={"primaryLocationLineHash": fp},
                suppressions=suppressions,
                fixes=fixes,
                properties=properties,
            )
        )
        return self

    def build(self) -> SarifLog:
        driver = ToolComponent(
            name=self.tool_name,
            version=self.tool_version,
            information_uri=self.information_uri,
            rules=list(self._rules),
        )
        run = Run(
            tool=Tool(driver=driver),
            results=list(self._results),
            invocations=list(self._invocations) if self._invocations else None,
            automation_details={"id": self.automation_id} if self.automation_id else None,
        )
        return SarifLog(runs=[run])

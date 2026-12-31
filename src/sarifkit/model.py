from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from .fingerprint import compute_line_fingerprint, normalize_artifact_uri

SARIF_SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"


def _clean_dict(pairs: list[tuple[str, Any]], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if extra:
        out.update(extra)
    for k, v in pairs:
        if v is not None:
            out[k] = v
    return out


@dataclass
class Message:
    text: str
    markdown: str | None = None
    id: str | None = None
    arguments: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("text", self.text),
                ("markdown", self.markdown),
                ("id", self.id),
                ("arguments", self.arguments),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Message:
        return cls(
            text=str(d.get("text", "")),
            markdown=d.get("markdown"),
            id=d.get("id"),
            arguments=list(d["arguments"]) if isinstance(d.get("arguments"), list) else None,
        )


@dataclass
class MultiformatMessage:
    text: str
    markdown: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict([("text", self.text), ("markdown", self.markdown)])

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> MultiformatMessage:
        return cls(text=str(d.get("text", "")), markdown=d.get("markdown"))


@dataclass
class ReportingConfiguration:
    level: str | None = None
    enabled: bool | None = None
    rank: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict([("level", self.level), ("enabled", self.enabled), ("rank", self.rank)])

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ReportingConfiguration:
        return cls(level=d.get("level"), enabled=d.get("enabled"), rank=d.get("rank"))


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
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ReportingDescriptor:
        return cls(
            id=str(d["id"]),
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
        )


@dataclass
class ToolComponent:
    name: str
    version: str | None = None
    semantic_version: str | None = None
    information_uri: str | None = None
    organization: str | None = None
    rules: list[ReportingDescriptor] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("name", self.name),
                ("version", self.version),
                ("semanticVersion", self.semantic_version),
                ("informationUri", self.information_uri),
                ("organization", self.organization),
                ("rules", [r.to_dict() for r in self.rules] if self.rules else None),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ToolComponent:
        raw_rules = d.get("rules")
        return cls(
            name=str(d.get("name", "")),
            version=d.get("version"),
            semantic_version=d.get("semanticVersion"),
            information_uri=d.get("informationUri"),
            organization=d.get("organization"),
            rules=[ReportingDescriptor.from_dict(r) for r in raw_rules if isinstance(r, dict)]
            if isinstance(raw_rules, list)
            else [],
        )


@dataclass
class Tool:
    driver: ToolComponent
    extensions: list[ToolComponent] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("driver", self.driver.to_dict()),
                ("extensions", [e.to_dict() for e in self.extensions] if self.extensions else None),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Tool:
        exts = d.get("extensions")
        return cls(
            driver=ToolComponent.from_dict(d.get("driver") or {"name": ""}),
            extensions=[ToolComponent.from_dict(e) for e in exts if isinstance(e, dict)]
            if isinstance(exts, list)
            else None,
        )


@dataclass
class ArtifactLocation:
    uri: str | None = None
    uri_base_id: str | None = None
    index: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict([("uri", self.uri), ("uriBaseId", self.uri_base_id), ("index", self.index)])

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ArtifactLocation:
        return cls(uri=d.get("uri"), uri_base_id=d.get("uriBaseId"), index=d.get("index"))


@dataclass
class ArtifactContent:
    text: str | None = None
    rendered: MultiformatMessage | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [("text", self.text), ("rendered", self.rendered.to_dict() if self.rendered else None)]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ArtifactContent:
        return cls(
            text=d.get("text"),
            rendered=MultiformatMessage.from_dict(d["rendered"])
            if isinstance(d.get("rendered"), dict)
            else None,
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
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Region:
        return cls(
            start_line=d.get("startLine"),
            start_column=d.get("startColumn"),
            end_line=d.get("endLine"),
            end_column=d.get("endColumn"),
            char_offset=d.get("charOffset"),
            char_length=d.get("charLength"),
            snippet=ArtifactContent.from_dict(d["snippet"]) if isinstance(d.get("snippet"), dict) else None,
        )


@dataclass
class PhysicalLocation:
    artifact_location: ArtifactLocation
    region: Region | None = None
    context_region: Region | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("artifactLocation", self.artifact_location.to_dict()),
                ("region", self.region.to_dict() if self.region else None),
                ("contextRegion", self.context_region.to_dict() if self.context_region else None),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> PhysicalLocation:
        return cls(
            artifact_location=ArtifactLocation.from_dict(d.get("artifactLocation") or {}),
            region=Region.from_dict(d["region"]) if isinstance(d.get("region"), dict) else None,
            context_region=Region.from_dict(d["contextRegion"])
            if isinstance(d.get("contextRegion"), dict)
            else None,
        )


@dataclass
class Location:
    physical_location: PhysicalLocation | None = None
    message: Message | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("physicalLocation", self.physical_location.to_dict() if self.physical_location else None),
                ("message", self.message.to_dict() if self.message else None),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Location:
        return cls(
            physical_location=PhysicalLocation.from_dict(d["physicalLocation"])
            if isinstance(d.get("physicalLocation"), dict)
            else None,
            message=Message.from_dict(d["message"]) if isinstance(d.get("message"), dict) else None,
        )


@dataclass
class Suppression:
    """OASIS SARIF 2.1.0 §3.35 Suppression object (fixes microsoft/sarif-python-om#9)."""

    kind: str  # 'inSource' | 'external'
    status: str | None = None  # 'accepted' | 'underReview' | 'rejected'
    justification: str | None = None
    guid: str | None = None
    location: Location | None = None
    properties: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("kind", self.kind),
                ("status", self.status),
                ("justification", self.justification),
                ("guid", self.guid),
                ("location", self.location.to_dict() if self.location else None),
                ("properties", self.properties),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Suppression:
        return cls(
            kind=str(d.get("kind", "")),
            status=d.get("status"),
            justification=d.get("justification"),
            guid=d.get("guid"),
            location=Location.from_dict(d["location"]) if isinstance(d.get("location"), dict) else None,
            properties=dict(d["properties"]) if isinstance(d.get("properties"), dict) else None,
        )


@dataclass
class Replacement:
    deleted_region: Region
    inserted_content: ArtifactContent | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("deletedRegion", self.deleted_region.to_dict()),
                ("insertedContent", self.inserted_content.to_dict() if self.inserted_content else None),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Replacement:
        return cls(
            deleted_region=Region.from_dict(d.get("deletedRegion") or {}),
            inserted_content=ArtifactContent.from_dict(d["insertedContent"])
            if isinstance(d.get("insertedContent"), dict)
            else None,
        )


@dataclass
class ArtifactChange:
    artifact_location: ArtifactLocation
    replacements: list[Replacement]

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifactLocation": self.artifact_location.to_dict(),
            "replacements": [r.to_dict() for r in self.replacements],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> ArtifactChange:
        return cls(
            artifact_location=ArtifactLocation.from_dict(d.get("artifactLocation") or {}),
            replacements=[
                Replacement.from_dict(r) for r in d.get("replacements", []) if isinstance(r, dict)
            ],
        )


@dataclass
class Fix:
    artifact_changes: list[ArtifactChange]
    description: Message | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("description", self.description.to_dict() if self.description else None),
                ("artifactChanges", [c.to_dict() for c in self.artifact_changes]),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Fix:
        return cls(
            description=Message.from_dict(d["description"]) if isinstance(d.get("description"), dict) else None,
            artifact_changes=[
                ArtifactChange.from_dict(c) for c in d.get("artifactChanges", []) if isinstance(c, dict)
            ],
        )


@dataclass
class Invocation:
    execution_successful: bool
    command_line: str | None = None
    exit_code: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("executionSuccessful", self.execution_successful),
                ("commandLine", self.command_line),
                ("exitCode", self.exit_code),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Invocation:
        return cls(
            execution_successful=bool(d.get("executionSuccessful", True)),
            command_line=d.get("commandLine"),
            exit_code=d.get("exitCode"),
        )


@dataclass
class Result:
    message: Message
    rule_id: str | None = None
    rule_index: int | None = None
    level: str | None = None
    kind: str | None = None
    locations: list[Location] | None = None
    partial_fingerprints: dict[str, str] | None = None
    fingerprints: dict[str, str] | None = None
    suppressions: list[Suppression] | None = None
    fixes: list[Fix] | None = None
    properties: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return _clean_dict(
            [
                ("ruleId", self.rule_id),
                ("ruleIndex", self.rule_index),
                ("level", self.level),
                ("kind", self.kind),
                ("message", self.message.to_dict()),
                ("locations", [loc.to_dict() for loc in self.locations] if self.locations else None),
                ("partialFingerprints", self.partial_fingerprints),
                ("fingerprints", self.fingerprints),
                ("suppressions", [s.to_dict() for s in self.suppressions] if self.suppressions is not None else None),
                ("fixes", [f.to_dict() for f in self.fixes] if self.fixes else None),
                ("properties", self.properties),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Result:
        locs = d.get("locations")
        supps = d.get("suppressions")
        fixes = d.get("fixes")
        return cls(
            message=Message.from_dict(d["message"]) if isinstance(d.get("message"), dict) else Message(text=""),
            rule_id=d.get("ruleId"),
            rule_index=d.get("ruleIndex"),
            level=d.get("level"),
            kind=d.get("kind"),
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
        )


@dataclass
class Run:
    tool: Tool
    results: list[Result] = field(default_factory=list)
    invocations: list[Invocation] | None = None
    automation_details: dict[str, Any] | None = None
    properties: dict[str, Any] | None = None

    def effective_level(self, res: Result) -> str:
        if res.level:
            return res.level
        if res.kind in ("pass", "notApplicable", "informational"):
            return "none"
        rules = self.tool.driver.rules
        if res.rule_index is not None and 0 <= res.rule_index < len(rules):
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
                ("invocations", [i.to_dict() for i in self.invocations] if self.invocations else None),
                ("automationDetails", self.automation_details),
                ("results", [r.to_dict() for r in self.results]),
                ("properties", self.properties),
            ]
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Run:
        invs = d.get("invocations")
        return cls(
            tool=Tool.from_dict(d.get("tool") or {}),
            results=[Result.from_dict(r) for r in d.get("results", []) if isinstance(r, dict)],
            invocations=[Invocation.from_dict(i) for i in invs if isinstance(i, dict)]
            if isinstance(invs, list)
            else None,
            automation_details=dict(d["automationDetails"])
            if isinstance(d.get("automationDetails"), dict)
            else None,
            properties=dict(d["properties"]) if isinstance(d.get("properties"), dict) else None,
        )


@dataclass
class SarifLog:
    runs: list[Run]
    version: str = "2.1.0"
    schema_uri: str = SARIF_SCHEMA_URL

    def to_dict(self) -> dict[str, Any]:
        return {
            "$schema": self.schema_uri,
            "version": self.version,
            "runs": [r.to_dict() for r in self.runs],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> SarifLog:
        return cls(
            version=str(d.get("version", "2.1.0")),
            schema_uri=str(d.get("$schema", SARIF_SCHEMA_URL)),
            runs=[Run.from_dict(r) for r in d.get("runs", []) if isinstance(r, dict)],
        )

    @classmethod
    def from_json(cls, raw: str) -> SarifLog:
        return cls.from_dict(json.loads(raw))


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

# sarifkit

Zero-dependency, strictly typed Python 3.10+ SDK and CLI for **OASIS SARIF 2.1.0 + Errata 01** — a modern replacement for the unmaintained 2019 `sarif-om` (`jschema-to-python`) stack, sharing byte-identical FNV-1a `primaryLocationLineHash` fingerprints with [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit).

## Capabilities

- **Typed Dataclasses & Fluent `SarifBuilder`**: Lossless `SarifLog.from_dict()` / `.to_dict()` preserving custom `properties` bags and Errata 01 fields (`Suppression.status`, `Suppression.justification`, `Fix`, `Invocation`).
- **Strict OASIS SARIF 2.1.0 Validator**: Enforces §3.35.3 `Suppression.status` (`accepted` | `underReview` | `rejected`) and `kind` (`inSource` | `external`), `Region` coordinates, `ruleIndex` integrity, and default rule severity inheritance.
- **Line-Shift-Tolerant Baseline Diff Gate**: `diff_sarif_logs(base, head, unified_diff=patch)` parses git unified diff hunks (`@@ -a,b +c,d @@`) so shifting lines in a PR does not trigger false-positive "new finding" failures.
- **Multi-Shard Merger & Converters**: Deduplicating `merge_sarif_logs`, safe XML 1.0 `sarif_to_junit_xml` / `junit_xml_to_sarif`, and escaped GitHub Actions `::error`/`::warning` annotations.

## Installation

```bash
pip install sarifkit-py
```

## CLI Usage

```bash
sarifkit validate results.sarif
sarifkit merge shard-1.sarif shard-2.sarif -o combined.sarif
sarifkit diff baseline.sarif head.sarif --patch pr.diff --fail-on error
sarifkit to-junit results.sarif -o junit.xml
sarifkit annotate results.sarif
```

## License

MIT

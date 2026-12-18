"""Shared CI reporting helpers: formats, thresholds, baselines and ignores."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
FAIL_ON_CHOICES = ("none", "low", "medium", "high")
MINIMUM_CHOICES = ("low", "medium", "high")
FORMAT_CHOICES = ("text", "json", "sarif")
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


class GateError(ValueError):
    """Raised when a baseline, ignore file or option cannot be used."""


@dataclass
class GateOutcome:
    """Findings that remain active after filtering and suppression."""

    records: list[dict[str, Any]]
    kept_ids: set[int] = field(default_factory=set)
    kept: list[dict[str, Any]] = field(default_factory=list)
    suppressed: list[dict[str, Any]] = field(default_factory=list)
    threshold: int = 0

    def should_fail(self) -> bool:
        return self.threshold > 0 and any(
            SEVERITY_RANK.get(item["severity"], 0) >= self.threshold for item in self.kept
        )


def add_ci_options(parser: argparse.ArgumentParser, strict_help: str | None = None) -> None:
    """Register the common report, suppression and exit code options."""

    parser.add_argument(
        "--format",
        choices=FORMAT_CHOICES,
        default=None,
        help="output format: text, json or SARIF 2.1.0 (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default=None,
        help="exit non-zero when a finding reaches this severity (default: none)",
    )
    parser.add_argument(
        "--min-severity",
        choices=MINIMUM_CHOICES,
        default=None,
        help="do not report findings below this severity",
    )
    parser.add_argument(
        "--ignore",
        metavar="PATH",
        help="suppression file with lines '<code> [path-glob]' (# comments allowed)",
    )
    parser.add_argument(
        "--baseline",
        metavar="PATH",
        help="JSON baseline with accepted findings to suppress",
    )
    parser.add_argument(
        "--write-baseline",
        metavar="PATH",
        help="write the remaining active findings to a JSON baseline",
    )
    parser.add_argument("--strict", action="store_true", help=strict_help)


def fingerprint(code: str, message: str) -> str:
    """Stable identifier for an accepted finding; line numbers are excluded on purpose."""

    digest = hashlib.sha256(f"{code}\0{message}".encode()).hexdigest()
    return digest[:16]


def normalize(record: dict[str, Any]) -> dict[str, Any]:
    severity = str(record.get("severity", "low")).lower()
    if severity not in SEVERITY_RANK:
        severity = "low"
    line = record.get("line", 1)
    try:
        line_number = max(1, int(line))
    except (TypeError, ValueError):
        line_number = 1
    code = str(record.get("code", "unknown"))
    message = str(record.get("message", ""))
    path = str(record.get("path") or "-")
    return {
        **record,
        "severity": severity,
        "code": code,
        "message": message,
        "path": path,
        "line": line_number,
        "fingerprint": fingerprint(code, message),
    }


def load_ignore(path: str) -> list[tuple[str, str]]:
    """Parse an ignore file. Each line is '<code> [path-glob]' or 'code:path-glob'."""

    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise GateError(f"cannot read ignore file {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise GateError(f"cannot read ignore file {path}: not valid UTF-8 text") from exc
    rules: list[tuple[str, str]] = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" in line and " " not in line and "\t" not in line:
            code, pattern = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            code = parts[0]
            pattern = parts[1].strip() if len(parts) > 1 else "*"
        if not code or not pattern:
            raise GateError(f"{path}:{number}: expected '<code> [path-glob]'")
        rules.append((code, pattern))
    return rules


def is_ignored(record: dict[str, Any], rules: list[tuple[str, str]]) -> bool:
    path = record["path"]
    for code, pattern in rules:
        if code not in ("*", record["code"]):
            continue
        if pattern == "*" or fnmatch.fnmatch(path, pattern):
            return True
        if fnmatch.fnmatch(Path(path).name, pattern):
            return True
    return False


def load_baseline(path: str) -> set[str]:
    """Read a baseline and return the accepted fingerprints."""

    try:
        text = Path(path).read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise GateError(f"cannot read baseline {path}: {exc.strerror or exc}") from exc
    except UnicodeDecodeError as exc:
        raise GateError(f"cannot read baseline {path}: not valid UTF-8 text") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise GateError(f"cannot parse baseline {path}: {exc.msg}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        raise GateError(f"invalid baseline {path}: expected an object with a 'findings' list")
    accepted: set[str] = set()
    for entry in payload["findings"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("fingerprint"), str):
            raise GateError(f"invalid baseline {path}: every finding needs a string fingerprint")
        accepted.add(entry["fingerprint"])
    return accepted


def write_baseline(path: str, tool: str, version: str, records: list[dict[str, Any]]) -> None:
    payload = {
        "schema_version": 1,
        "tool": tool,
        "version": version,
        "finding_count": len(records),
        "findings": [
            {
                "fingerprint": item["fingerprint"],
                "code": item["code"],
                "severity": item["severity"],
                "path": item["path"],
                "message": item["message"],
            }
            for item in records
        ],
    }
    target = Path(path)
    try:
        target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        raise GateError(f"cannot write baseline {path}: {exc.strerror or exc}") from exc


def finalize(
    records: list[dict[str, Any]],
    args: argparse.Namespace,
    *,
    tool: str,
    version: str,
) -> GateOutcome:
    """Normalize, filter, suppress and evaluate findings according to CLI options."""

    normalized = [normalize({**record, "_index": index}) for index, record in enumerate(records)]
    minimum = SEVERITY_RANK[args.min_severity] if args.min_severity else 0
    candidates = [item for item in normalized if SEVERITY_RANK[item["severity"]] >= minimum]
    ignore_rules = load_ignore(args.ignore) if args.ignore else []
    accepted = load_baseline(args.baseline) if args.baseline else set()

    outcome = GateOutcome(records=candidates)
    for item in candidates:
        ignored = is_ignored(item, ignore_rules)
        baselined = item["fingerprint"] in accepted
        if ignored or baselined:
            reason = "ignore" if ignored else "baseline"
            outcome.suppressed.append({**item, "suppressed_by": reason})
            continue
        outcome.kept_ids.add(int(item["_index"]))
        outcome.kept.append(item)
    outcome.kept.sort(key=lambda item: int(item["_index"]))

    if args.write_baseline:
        write_baseline(args.write_baseline, tool, version, outcome.kept)
        print(
            f"baseline: wrote {len(outcome.kept)} findings to {args.write_baseline}",
            file=sys.stderr,
        )

    threshold = 0
    if args.fail_on and args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on]
    if args.strict:
        threshold = max(threshold, 1)
    outcome.threshold = threshold
    return outcome


def active_records(records: list[dict[str, Any]], outcome: GateOutcome) -> list[dict[str, Any]]:
    """Return normalized active findings (with ids) from a record list."""

    return [item for item in outcome.kept if int(item["_index"]) in outcome.kept_ids]


def build_sarif(
    tool: str,
    version: str,
    records: list[dict[str, Any]],
    *,
    suppressed_count: int = 0,
) -> dict[str, Any]:
    """Build a SARIF 2.1.0 log for normalized active findings."""

    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    levels = {"high": "error", "medium": "warning", "low": "note"}
    for item in records:
        rules.setdefault(
            item["code"],
            {
                "id": item["code"],
                "name": item["code"],
                "shortDescription": {"text": item["code"]},
                "defaultConfiguration": {"level": levels.get(item["severity"], "note")},
            },
        )
        results.append(
            {
                "ruleId": item["code"],
                "ruleIndex": list(rules).index(item["code"]),
                "level": levels.get(item["severity"], "note"),
                "message": {"text": item["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item["path"]},
                            "region": {"startLine": item["line"]},
                        }
                    }
                ],
                "partialFingerprints": {"auditFingerprint": item["fingerprint"]},
                "properties": {"severity": item["severity"]},
            }
        )
    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": tool,
                "version": version,
                "informationUri": f"https://github.com/noahv10fox-byte/{tool}",
                "rules": list(rules.values()),
            }
        },
        "results": results,
        "properties": {"suppressed_count": suppressed_count},
    }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


def emit_format(args: argparse.Namespace) -> str:
    """Resolve --format with the legacy --json flag."""

    if args.format is not None:
        return str(args.format)
    return "json" if getattr(args, "json", False) else "text"


def suppression_line(outcome: GateOutcome) -> str:
    if not outcome.suppressed:
        return ""
    ignore_count = sum(1 for item in outcome.suppressed if item["suppressed_by"] == "ignore")
    baseline_count = len(outcome.suppressed) - ignore_count
    return (
        f"suppressed: {len(outcome.suppressed)} (ignore={ignore_count}, baseline={baseline_count})"
    )

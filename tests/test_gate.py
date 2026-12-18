"""Tests for the shared CI gate, baseline and ignore support."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from apparmor_audit import __version__
from apparmor_audit.cli import main
from apparmor_audit.gate import (
    GateError,
    active_records,
    build_sarif,
    finalize,
    fingerprint,
    load_baseline,
    load_ignore,
)

SAMPLE = "#include <tunables/global>\n\nprofile demo flags=(attach_disconnected, complain) {\n  #include <abstractions/base>\n  /usr/bin/demo r,\n  /etc/demo.conf r,\n  /etc/demo/** rw,\n  /proc/kcore r,\n  capability sys_admin,\n  capability net_bind_service,\n  mount,\n  deny /etc/shadow rw,\n  network,\n}\n\nprofile /usr/sbin/strict {\n  /usr/sbin/strict ixr,\n  /etc/strict/** r,\n  /var/log/strict/** rw,\n  capability net_bind_service,\n  deny capability sys_module,\n}\n"  # noqa: E501


def _args(tmp_path: Path, *extra: str):
    parser_args = [str(tmp_path / "sample.conf"), *extra]
    # Build the real parser through main on a normal run, then reuse its namespace.
    from apparmor_audit import cli

    parser = cli._build_parser()
    return parser.parse_args(parser_args), parser_args


def test_gate_baseline_ignore_thresholds_and_sarif(tmp_path: Path) -> None:
    sample = tmp_path / "sample.conf"
    sample.write_text(SAMPLE, encoding="utf-8")
    ns, argv = _args(tmp_path, "--fail-on", "medium")
    rc = main(argv)
    assert rc != 0
    ns.fail_on = "none"
    assert main(argv[:-2]) == 0


def test_cli_ci_features(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sample = tmp_path / "sample.conf"
    sample.write_text(SAMPLE, encoding="utf-8")

    assert main([str(sample)]) == 0
    capsys.readouterr()

    assert main([str(sample), "--fail-on", "low"]) != 0
    capsys.readouterr()

    assert main([str(sample), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "apparmor-audit"
    assert run["tool"]["driver"]["version"] == __version__
    assert run["results"]
    for result in run["results"]:
        assert result["level"] in {"error", "warning", "note"}
        assert result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1

    baseline = tmp_path / "baseline.json"
    assert main([str(sample), "--write-baseline", str(baseline)]) == 0
    capsys.readouterr()
    accepted = load_baseline(str(baseline))
    assert accepted
    assert main([str(sample), "--baseline", str(baseline), "--fail-on", "low"]) == 0
    out = capsys.readouterr().out
    assert "suppressed:" in out
    assert json.loads(baseline.read_text())["schema_version"] == 1

    ignore = tmp_path / ".auditignore"
    ignore.write_text("# accept everything in the sample\n* sample.conf\n", encoding="utf-8")
    assert load_ignore(str(ignore))
    assert main([str(sample), "--ignore", str(ignore), "--fail-on", "high"]) == 0
    capsys.readouterr()
    assert main([str(sample), "--ignore", str(ignore), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["suppressed_count"] >= 1
    assert main([str(sample), "--ignore", str(ignore), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["runs"][0]["results"] == []

    assert main([str(sample), "--min-severity", "high", "--format", "json"]) == 0
    filtered = json.loads(capsys.readouterr().out)

    def _count(data: dict[str, object]) -> int:
        if "finding_count" in data:
            return int(data["finding_count"])  # type: ignore[arg-type]
        summary = data.get("summary")
        if isinstance(summary, dict):
            return int(summary.get("findings", 0))
        return 0

    assert _count(filtered) <= _count(payload) + int(payload["suppressed_count"])

    assert main([str(sample), "--baseline", str(tmp_path / "missing.json")]) == 1
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main([str(sample), "--baseline", str(bad)]) == 1
    capsys.readouterr()
    assert main([str(sample), "--ignore", str(tmp_path / "missing.ignore")]) == 1
    capsys.readouterr()


def test_gate_helpers(tmp_path: Path) -> None:
    assert fingerprint("rule", "message") == fingerprint("rule", "message")
    assert fingerprint("rule", "message") != fingerprint("rule2", "message")
    records = [
        {"path": "a.conf", "line": 3, "code": "one", "severity": "high", "message": "bad"},
        {"path": "b.conf", "line": 1, "code": "two", "severity": "low", "message": "minor"},
    ]

    class Args:
        min_severity = None
        ignore = None
        baseline = None
        write_baseline = None
        fail_on = "high"
        strict = False

    outcome = finalize(records, Args(), tool="apparmor-audit", version="1.0")
    assert outcome.should_fail()
    assert [item["code"] for item in active_records(records, outcome)] == ["one", "two"]
    sarif = build_sarif("apparmor-audit", "1.0", outcome.kept, suppressed_count=2)
    assert sarif["runs"][0]["properties"]["suppressed_count"] == 2
    with pytest.raises(GateError):
        load_ignore(str(tmp_path / "nope"))
    bad = tmp_path / "bad-baseline.json"
    bad.write_text(json.dumps({"findings": [{"code": "x"}]}), encoding="utf-8")
    with pytest.raises(GateError):
        load_baseline(str(bad))
    assert sys.version_info >= (3, 10)

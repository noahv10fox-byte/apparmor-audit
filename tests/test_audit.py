from __future__ import annotations

import io
import json
import sys

import pytest

from apparmor_audit.audit import (
    AuditError,
    audit_profile_text,
    render_text,
    result_to_dict,
)
from apparmor_audit.cli import main

MIXED_PROFILE = """\
#include <tunables/global>

profile demo flags=(attach_disconnected, complain) {
  #include <abstractions/base>
  /usr/bin/demo r,
  /etc/demo.conf r,
  /etc/demo/** rw,
  /proc/kcore r,
  capability sys_admin,
  capability net_bind_service,
  mount,
  deny /etc/shadow rw,
  network,
}

profile /usr/sbin/strict {
  /usr/sbin/strict ixr,
  /etc/strict/** r,
  /var/log/strict/** rw,
  capability net_bind_service,
  deny capability sys_module,
}
"""

CLEAN_PROFILE = """\
profile safe {
  /usr/bin/safe ixr,
  /etc/safe.conf r,
  capability net_bind_service,
  network inet stream,
}
"""


def test_mixed_profiles_findings() -> None:
    result = audit_profile_text(MIXED_PROFILE)
    assert result.profiles == ("demo", "/usr/sbin/strict")
    by_code = {}
    for finding in result.findings:
        by_code.setdefault(finding.code, []).append(finding)
    assert [f.severity for f in by_code["complain-mode"]] == ["high"]
    assert by_code["complain-mode"][0].profile == "demo"
    subtrees = {(f.profile, f.message.split()[-1]): f for f in by_code["subtree-file-access"]}
    assert ("demo", "/etc/demo/**") in subtrees
    assert subtrees[("demo", "/etc/demo/**")].severity == "high"
    assert ("/usr/sbin/strict", "/etc/strict/**") in subtrees
    assert subtrees[("/usr/sbin/strict", "/etc/strict/**")].severity == "medium"
    assert subtrees[("/usr/sbin/strict", "/var/log/strict/**")].severity == "high"
    sensitive = by_code["sensitive-path"]
    assert len(sensitive) == 1
    assert sensitive[0].severity == "high"
    assert "/proc/kcore" in sensitive[0].message
    caps = [f for f in by_code["dangerous-capability"]]
    assert len(caps) == 1
    assert "sys_admin" in caps[0].message
    assert by_code["dangerous-rule"][0].severity == "high"
    assert "'mount' rule" in by_code["dangerous-rule"][0].message
    assert by_code["broad-network"][0].severity == "medium"
    assert not any("shadow" in f.message for f in result.findings)
    assert not any("sys_module" in f.message for f in result.findings)


def test_clean_profile() -> None:
    result = audit_profile_text(CLEAN_PROFILE)
    assert result.profiles == ("safe",)
    assert result.findings == ()
    text = render_text(result)
    assert "profiles: 1 (safe)" in text
    assert "findings: 0 (high=0, medium=0, low=0)" in text
    assert "result: no AppArmor profile issues found by these static checks" in text


def test_broad_root_all_caps_and_rule_keywords() -> None:
    profile = """\
profile wide {
  /** rw,
  audit /* r,
  deny /** w,
  capability,
  ptrace,
  pivot_root,
  change_profile,
  umount,
}
"""
    result = audit_profile_text(profile)
    codes = {finding.code for finding in result.findings}
    assert {
        "broad-file-access",
        "all-capabilities",
        "dangerous-rule",
    } <= codes
    broad = [f for f in result.findings if f.code == "broad-file-access"]
    assert len(broad) == 2
    severities = sorted(f.severity for f in broad)
    assert severities == ["high", "medium"]
    rules = [f for f in result.findings if f.code == "dangerous-rule"]
    assert len(rules) == 4
    assert any("umount" in f.message and f.severity == "medium" for f in rules)
    assert not any("deny" in f.message for f in result.findings)


def test_continuations_owner_prefix_and_multiple_capabilities() -> None:
    profile = """\
profile multi {
  owner /usr/bin/tool r,
}
profile caps {
  capability dac_override \\
             sys_rawio,
}
"""
    result = audit_profile_text(profile)
    assert result.profiles == ("multi", "caps")
    assert len(result.findings) == 2
    assert all(f.code == "dangerous-capability" for f in result.findings)
    assert all(f.profile == "caps" for f in result.findings)
    messages = " ".join(f.message for f in result.findings)
    assert "dac_override" in messages
    assert "sys_rawio" in messages


def test_unnamed_rules_and_sensitive_prefixes() -> None:
    result = audit_profile_text(
        "/etc/app.conf r,\n/usr/bin/thing ixr,\n/sys/kernel/security/** rw,\n"
    )
    assert result.profiles == ("<unnamed>",)
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.code == "sensitive-path"
    assert finding.profile == "<unnamed>"
    assert "/sys/kernel/security/**" in finding.message


def test_empty_and_comment_only_inputs() -> None:
    for text in ("", "   \n", "# comment\n   # another\n"):
        with pytest.raises(AuditError, match="empty profile"):
            audit_profile_text(text)


def test_ignores_unknown_rules_and_profile_flags_enforce() -> None:
    profile = """\
profile plain flags=(attach_disconnected, enforce) {
  dbus send bus=session,
  /etc/plain.conf r,
  /usr/bin/plain ixr,
  include <abstractions/base>
  network inet dgram,
  /broken line,
  @{PROC}/stat r,
}
"""
    result = audit_profile_text(profile)
    assert result.profiles == ("plain",)
    assert result.findings == ()


def test_render_and_dict() -> None:
    result = audit_profile_text("/proc/kallsyms r,\nnetwork,\n")
    text = render_text(result)
    assert "profiles: 1 (<unnamed>)" in text
    assert "findings: 2 (high=0, medium=2, low=0)" in text
    assert "  [medium] sensitive-path:" in text
    assert "  [medium] broad-network:" in text
    assert "result: review the findings above" in text
    data = result_to_dict(result)
    assert data["profiles"] == ["<unnamed>"]
    assert data["finding_count"] == 2
    assert data["counts"] == {"high": 0, "medium": 2, "low": 0}
    assert data["findings"][0]["code"] == "sensitive-path"
    assert data["findings"][0]["profile"] == "<unnamed>"


def test_cli_file_json_strict_stdin_and_errors(
    tmp_path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    bad = tmp_path / "bad.profile"
    bad.write_text(MIXED_PROFILE, encoding="utf-8")
    good = tmp_path / "good.profile"
    good.write_text(CLEAN_PROFILE, encoding="utf-8")

    assert main([str(bad)]) == 0
    out = capsys.readouterr().out
    assert "profiles: 2" in out
    assert "[high] complain-mode:" in out
    assert main([str(bad), "--strict"]) == 1
    assert "result: review the findings above" in capsys.readouterr().out
    assert main([str(good), "--strict"]) == 0
    assert "no AppArmor profile issues found" in capsys.readouterr().out

    assert main([str(bad), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["finding_count"] == 8

    monkeypatch.setattr(sys, "stdin", io.StringIO(CLEAN_PROFILE))
    assert main(["-", "--json"]) == 0
    stdin_data = json.loads(capsys.readouterr().out)
    assert stdin_data["profiles"] == ["safe"]
    assert stdin_data["finding_count"] == 0

    empty = tmp_path / "empty.profile"
    empty.write_text("# only a comment\n", encoding="utf-8")
    assert main([str(empty)]) == 1
    assert "empty profile" in capsys.readouterr().err

    assert main([str(tmp_path / "missing.profile")]) == 1
    assert "cannot read" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "apparmor-audit 0.2.0"


def test_quoted_paths_with_spaces_and_comments() -> None:
    profile = """\
profile "my app" flags=(complain) {
  "/etc/shadow" r,
  "/opt/my app/" rw,
  "/etc/shadow # not a comment" r,
  /usr/bin/app r, # trailing comment
}
"""
    result = audit_profile_text(profile)
    assert result.profiles == ("my app",)
    assert any(f.code == "complain-mode" for f in result.findings)
    sensitive = [f for f in result.findings if f.code == "sensitive-path"]
    assert len(sensitive) == 1
    assert "/etc/shadow" in sensitive[0].message


def test_glob_and_variable_sensitive_paths() -> None:
    profile = """\
profile globs {
  /proc/*core r,
  @{PROC}/sysrq-trigger w,
  /var/run/docker.sock rw,
  /etc/{passwd,shadow} r,
  /root/.ssh/** r,
  /etc/ssh/ssh_host_rsa_key r,
}
"""
    result = audit_profile_text(profile)
    sensitive = [f for f in result.findings if f.code == "sensitive-path"]
    messages = " ".join(f.message for f in sensitive)
    for needle in (
        "/proc/*core",
        "@{PROC}/sysrq-trigger",
        "/var/run/docker.sock",
        "/etc/{passwd,shadow}",
        "/etc/ssh/ssh_host_rsa_key",
    ):
        assert needle in messages
    assert "/root/.ssh/**" in messages
    assert all(f.severity == "high" for f in sensitive)


def test_new_capabilities_and_change_hat() -> None:
    profile = """\
profile extra {
  capability net_raw, audit_control sys_nice,
  capability kill,
  change_hat,
  deny change_hat,
}
"""
    result = audit_profile_text(profile)
    caps = [f for f in result.findings if f.code == "dangerous-capability"]
    cap_messages = " ".join(f.message for f in caps)
    for name in ("net_raw", "audit_control", "sys_nice", "kill"):
        assert f"capability {name}:" in cap_messages
    rules = [f for f in result.findings if f.code == "dangerous-rule"]
    assert len(rules) == 1
    assert "change_hat" in rules[0].message


def test_hats_and_unknown_variables_do_not_crash() -> None:
    profile = """\
^myhat {
  @{UNKNOWN}/secret r,
  /opt/{a,b}/** rw,
}
"""
    result = audit_profile_text(profile)
    assert "^myhat" in result.profiles
    assert any(f.code == "subtree-file-access" for f in result.findings)


def test_multiple_files_and_directory_scan(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "clean.profile").write_text(CLEAN_PROFILE, encoding="utf-8")
    nested = tmp_path / "sub"
    nested.mkdir()
    (nested / "risky.profile").write_text("/etc/shadow r,\n", encoding="utf-8")
    (tmp_path / ".hidden").write_text("/etc/shadow r,\n", encoding="utf-8")

    assert main([str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "clean.profile" in out
    assert "risky.profile" in out
    assert ".hidden" not in out
    assert "total findings: 1 (high=1, medium=0, low=0)" in out

    assert main([str(tmp_path), "--strict"]) == 1
    capsys.readouterr()

    assert main([str(tmp_path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["file_count"] == 2
    assert data["finding_count"] == 1
    assert {item["path"] for item in data["files"]} == {
        str(tmp_path / "clean.profile"),
        str(nested / "risky.profile"),
    }


def test_binary_and_unreadable_inputs_are_reported(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    binary = tmp_path / "binary.profile"
    binary.write_bytes(b"\xff\xfe\x00\x01")
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    profile = tmp_path / "ok.profile"
    profile.write_text(CLEAN_PROFILE, encoding="utf-8")

    assert main([str(binary), str(profile)]) == 1
    captured = capsys.readouterr()
    assert "not valid UTF-8" in captured.err
    assert "profiles: 1 (safe)" in captured.out

    assert main([str(empty_dir)]) == 1
    assert "contains no files" in capsys.readouterr().err


def test_fuzz_random_text_never_crashes() -> None:
    import random

    rng = random.Random(1337)
    alphabet = 'abc /\\"{}*?@#,\n\t+-=()0123456789'
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 200)))
        try:
            result = audit_profile_text(text)
        except AuditError:
            continue
        data = result_to_dict(result)
        assert data["finding_count"] == len(result.findings)

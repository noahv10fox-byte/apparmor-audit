"""Static audit of AppArmor profile files."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

HEADER_RE = re.compile(
    r"^\s*(?:profile\s+)?(?P<name>[^\s{]+)\s*"
    r"(?:flags\s*=\s*\((?P<flags>[^)]*)\))?\s*\{?\s*$"
)
BROAD_ROOT_RE = re.compile(r"^/(?:\*\*|\*|\{\*,\*\*\}|\{\*\*,\*\})(?:/.*)?$")
CAPABILITY_RE = re.compile(r"^capability\b(?P<rules>.*)$")

DANGEROUS_CAPABILITIES: dict[str, tuple[str, str]] = {
    "bpf": ("medium", "can load eBPF programs"),
    "checkpoint_restore": ("medium", "can restore process checkpoints"),
    "dac_override": ("high", "can bypass file permission checks"),
    "dac_read_search": ("medium", "can bypass file read checks"),
    "mac_admin": ("high", "can change MAC policy"),
    "mac_override": ("high", "can bypass MAC checks"),
    "net_admin": ("medium", "can change network configuration"),
    "perfmon": ("medium", "can monitor performance events"),
    "sys_admin": ("high", "can perform broad system administration"),
    "sys_boot": ("high", "can reboot the system"),
    "sys_module": ("high", "can load and unload kernel modules"),
    "sys_ptrace": ("high", "can trace other processes"),
    "sys_rawio": ("high", "can access raw I/O and memory"),
    "sys_time": ("medium", "can change system time"),
    "syslog": ("medium", "can read kernel logs"),
}

DANGEROUS_PATHS: dict[str, tuple[str, str]] = {
    "/dev/kmem": ("high", "direct kernel memory device"),
    "/dev/mem": ("high", "direct physical memory device"),
    "/proc/kallsyms": ("medium", "kernel symbol addresses"),
    "/proc/kcore": ("high", "direct kernel memory"),
    "/proc/sysrq-trigger": ("high", "can trigger kernel SysRq actions"),
    "/sys/kernel/debug": ("high", "kernel debug interfaces"),
    "/sys/kernel/security": ("high", "kernel security interfaces"),
}

DANGEROUS_RULES: dict[str, tuple[str, str]] = {
    "change_profile": ("high", "can switch to another profile"),
    "mount": ("high", "can mount filesystems"),
    "pivot_root": ("high", "can replace the root mount namespace"),
    "ptrace": ("high", "can trace other processes"),
    "umount": ("medium", "can unmount filesystems"),
}


class AuditError(ValueError):
    """Raised when the input has no auditable profile content."""


@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    profile: str
    message: str


@dataclass(frozen=True)
class AuditResult:
    profiles: tuple[str, ...]
    findings: tuple[Finding, ...]


def _logical_lines(text: str) -> list[str]:
    joined: list[str] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        line = (pending + line).strip()
        pending = ""
        if line:
            joined.append(line)
    if pending.strip():
        joined.append(pending.strip())
    return joined


def _strip_prefixes(line: str) -> str | None:
    while True:
        changed = False
        for prefix in ("audit ", "allow ", "owner "):
            if line.startswith(prefix):
                line = line[len(prefix) :].strip()
                changed = True
        if line.startswith("deny "):
            return None
        if not changed:
            return line


def _profile_name_from_header(line: str) -> tuple[str, list[str]] | None:
    if " " not in line and not line.endswith("{"):
        return None
    match = HEADER_RE.match(line)
    if not match:
        return None
    name = match.group("name").strip('"')
    flags_raw = match.group("flags") or ""
    flags = [flag.strip() for flag in flags_raw.split(",") if flag.strip()]
    return name, flags


def _matches_sensitive(path: str, target: str) -> bool:
    return path == target or path.startswith(target + "/") or path.startswith(target + "*")


def _rule_finding(
    profile: str,
    line: str,
    seen: set[tuple[str, str, str]],
    findings: list[Finding],
) -> None:
    def add(severity: str, code: str, detail: str, message: str) -> None:
        key = (profile, code, detail)
        if key not in seen:
            seen.add(key)
            findings.append(
                Finding(
                    severity=severity,
                    code=code,
                    profile=profile,
                    message=f"profile {profile} {message}",
                )
            )

    capability = CAPABILITY_RE.match(line)
    if capability:
        raw_caps = capability.group("rules").strip().strip(",").strip()
        if not raw_caps:
            add(
                "high",
                "all-capabilities",
                "all",
                "has a bare capability rule that grants all capabilities",
            )
            return
        names = [part for part in re.split(r"[\s,]+", raw_caps) if part]
        for name in names:
            info = DANGEROUS_CAPABILITIES.get(name.lower())
            if info is not None:
                severity, reason = info
                add(
                    severity,
                    "dangerous-capability",
                    name,
                    f"allows capability {name}: {reason}",
                )
        return

    tokens = line.rstrip(",").split()
    if not tokens:
        return
    keyword = tokens[0].rstrip(",")
    if keyword == "network":
        rest = " ".join(tokens[1:]).strip(",").strip()
        if not rest:
            add(
                "medium",
                "broad-network",
                "network",
                "has a bare network rule that allows all network families and types",
            )
        return
    rule_info = DANGEROUS_RULES.get(keyword)
    if rule_info is not None:
        severity, reason = rule_info
        add(
            severity,
            "dangerous-rule",
            keyword,
            f"has a '{keyword}' rule: {reason}",
        )
        return

    path = tokens[0].strip('"')
    if len(tokens) < 2 or not (path.startswith("/") or path.startswith("@")):
        return
    perms = tokens[1].strip(",")
    if not perms or not all(char.isalpha() for char in perms):
        return
    write_access = "w" in perms or "a" in perms
    if path.startswith("/") and BROAD_ROOT_RE.match(path):
        severity = "high" if write_access else "medium"
        add(
            severity,
            "broad-file-access",
            path,
            f"grants '{perms}' on broad path {path} that can match across the filesystem",
        )
        return
    for target, (severity, reason) in DANGEROUS_PATHS.items():
        if _matches_sensitive(path, target):
            add(
                severity,
                "sensitive-path",
                path,
                f"grants '{perms}' on sensitive path {path}: {reason}",
            )
            return
    if path.endswith("/**"):
        severity = "high" if write_access else "medium"
        add(
            severity,
            "subtree-file-access",
            path,
            f"grants '{perms}' on a whole subtree at {path}",
        )
        return


def audit_profile_text(text: str) -> AuditResult:
    """Audit one or more AppArmor profiles from file text."""

    lines = _logical_lines(text)
    if not lines:
        raise AuditError("empty profile: no AppArmor content found")

    profiles: list[str] = []
    findings: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    current: str | None = None

    def set_profile(name: str) -> str:
        nonlocal current
        current = name
        if name not in profiles:
            profiles.append(name)
        return name

    for line in lines:
        if line.startswith("include ") or line.startswith("#include"):
            continue
        header = _profile_name_from_header(line)
        if header is not None:
            name, flags = header
            set_profile(name)
            if "complain" in flags:
                key = (name, "complain-mode", name)
                if key not in seen:
                    seen.add(key)
                    findings.append(
                        Finding(
                            severity="high",
                            code="complain-mode",
                            profile=name,
                            message=(
                                f"profile {name} uses complain mode; "
                                "it logs but does not enforce rules"
                            ),
                        )
                    )
            continue
        if line in {"{", "}"} or line.endswith("{"):
            continue
        if line.startswith("}"):
            continue

        profile = current if current is not None else set_profile("<unnamed>")
        cleaned = _strip_prefixes(line)
        if cleaned is None:
            continue
        _rule_finding(profile, cleaned, seen, findings)

    return AuditResult(profiles=tuple(profiles), findings=tuple(findings))


def result_to_dict(result: AuditResult) -> dict[str, Any]:
    counts = Counter(finding.severity for finding in result.findings)
    return {
        "profiles": list(result.profiles),
        "finding_count": len(result.findings),
        "counts": {
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
        },
        "findings": [
            {
                "severity": finding.severity,
                "code": finding.code,
                "profile": finding.profile,
                "message": finding.message,
            }
            for finding in result.findings
        ],
    }


def render_text(result: AuditResult) -> str:
    counts = Counter(finding.severity for finding in result.findings)
    profiles = ", ".join(result.profiles) if result.profiles else "none"
    lines = [
        f"profiles: {len(result.profiles)} ({profiles})",
        f"findings: {len(result.findings)} "
        f"(high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, "
        f"low={counts.get('low', 0)})",
    ]
    for finding in result.findings:
        lines.append(f"  [{finding.severity}] {finding.code}: {finding.message}")
    if result.findings:
        lines.append("result: review the findings above")
    else:
        lines.append("result: no AppArmor profile issues found by these static checks")
    return "\n".join(lines)

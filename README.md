# apparmor-audit

[![CI](https://github.com/noahv10fox-byte/apparmor-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/apparmor-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`apparmor-audit` reads AppArmor profile text offline and reports risky rules:
complain mode, broad file access, sensitive paths (including wildcard and
`@{VAR}` forms), dangerous capabilities, bare `network` rules and powerful rule
keywords such as `mount` or `ptrace`. It scans one file, many files or a whole
directory, does not need AppArmor loaded, and never changes system state.

## Installation

```sh
python -m pip install -e .
apparmor-audit --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Showcase

Input (`demo.profile`):

```text
#include <tunables/global>

profile demo-web flags=(attach_disconnected, complain) {
  #include <abstractions/base>
  /usr/bin/demo ixr,
  /etc/demo/** rw,
  "/etc/shadow" r,
  /proc/*core r,
  capability sys_admin net_bind_service,
  mount,
  network,
}

profile /usr/sbin/strict {
  /etc/strict/** r,
  /etc/ssh/ssh_host_rsa_key r,
  capability net_raw,
  network inet stream,
}
```

Run:

```console
$ apparmor-audit demo.profile
profiles: 2 (demo-web, /usr/sbin/strict)
findings: 10 (high=7, medium=3, low=0)
  [high] complain-mode: profile demo-web uses complain mode; it logs but does not enforce rules
  [high] subtree-file-access: profile demo-web grants 'rw' on a whole subtree at /etc/demo/**
  [high] sensitive-path: profile demo-web grants 'r' on sensitive path /etc/shadow: user password hashes
  [high] sensitive-path: profile demo-web grants 'r' on sensitive path /proc/*core: direct kernel memory
  [high] dangerous-capability: profile demo-web allows capability sys_admin: can perform broad system administration
  [high] dangerous-rule: profile demo-web has a 'mount' rule: can mount filesystems
  [medium] broad-network: profile demo-web has a bare network rule that allows all network families and types
  [medium] subtree-file-access: profile /usr/sbin/strict grants 'r' on a whole subtree at /etc/strict/**
  [high] sensitive-path: profile /usr/sbin/strict grants 'r' on sensitive path /etc/ssh/ssh_host_rsa_key: SSH host private key
  [medium] dangerous-capability: profile /usr/sbin/strict allows capability net_raw: can craft raw network packets
result: review the findings above
```

Directory scan, JSON and CI gate:

```sh
apparmor-audit /etc/apparmor.d/demo
apparmor-audit /etc/apparmor.d --json --strict
apparmor-audit - < demo.profile
```

- A directory is scanned recursively for regular files. Hidden files and
  directories, symlinks and dotfiles are skipped.
- `--strict` exits with code 1 when any finding exists. Read errors, empty
  files, invalid UTF-8 and missing paths also exit with code 1, while the
  remaining files are still audited.
- With one file (or stdin) the JSON object contains `profiles`,
  `finding_count`, `counts` (`high`, `medium`, `low`) and `findings` entries
  with `severity`, `code`, `profile` and `message`.
- With several inputs or a directory the JSON object contains `file_count`,
  `finding_count`, total `counts` and a `files` list where each entry has
  `path` plus the per-file fields above.

## Checks

- **Complain mode**: profile headers with `flags=(..., complain, ...)` are
  reported as `high` (`complain-mode`).
- **File rules**: `path perms,` rules are read. Paths can be quoted (including
  paths with spaces and `#` characters), can use `*`, `**`, `?` and `{a,b}`
  globs, and can start with `@{PROC}`, `@{sys}`, `@{HOME}` or `@{root}`.
  - Root-level broad paths such as `/**`, `/*` and `/{*,/**}` are reported as
    `broad-file-access` (`high` with `w` or `a`, else `medium`).
  - Subtrees ending in `/**` are reported as `subtree-file-access` (`high`
    with `w` or `a`, else `medium`).
  - Sensitive paths are reported as `sensitive-path` with a fixed severity
    when the rule pattern can match the target. Targets include
    `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`, `/etc/sudoers.d`,
    `/etc/ssh/ssh_host_{rsa,ecdsa,ed25519}_key`, `/root/.ssh`, `/dev/mem`,
    `/dev/kmem`, `/proc/kcore`, `/proc/kallsyms`, `/proc/kmsg`,
    `/proc/sysrq-trigger`, `/sys/kernel/debug`, `/sys/kernel/security`,
    `/var/run/docker.sock` and `/run/containerd/containerd.sock`.
- **Capabilities**: bare `capability` grants all capabilities (`high`); a fixed
  list of dangerous capabilities (`sys_admin`, `sys_module`, `sys_ptrace`,
  `sys_rawio`, `dac_override`, `mac_admin`, `net_raw`, `audit_control`,
  `kill`, `sys_nice` and others) is reported as `dangerous-capability`.
- **Rule keywords**: `mount`, `pivot_root`, `ptrace`, `change_profile` and
  `change_hat` are `high`; `umount` is `medium` (`dangerous-rule`). Bare
  `network` rules are `medium` (`broad-network`); specific rules such as
  `network inet stream,` are not flagged.
- **Prefixes and continuations**: `audit`, `allow` and `owner` prefixes are
  stripped; `deny` rules are skipped; lines ending in `\` are joined; `#`
  comments outside quotes are removed.
- **Profiles**: each profile header (including quoted names and hats such as
  `^hat {`) starts a new profile context; rules before any header use
  `<unnamed>`. Includes, `abi` lines and brace-only lines are skipped.

## CI integration (0.3.0)

The audit can run as a CI gate:

```sh
# SARIF 2.1.0 for code scanning dashboards
apparmor-audit demo.profile --format sarif > apparmor-audit.sarif

# Gate only on high findings, hide low findings from reports
apparmor-audit demo.profile --fail-on high --min-severity medium

# Accept current findings, then fail only on new ones
apparmor-audit demo.profile --write-baseline baseline.json
apparmor-audit demo.profile --baseline baseline.json --fail-on medium

# Suppress accepted findings with a code and an optional path glob
printf 'weak-setting sysctl.d/*\n' > .auditignore
apparmor-audit demo.profile --ignore .auditignore --fail-on high
```

`--fail-on` accepts `none`, `low`, `medium` or `high`; `--strict` still means
"fail on any finding". `--format` accepts `text`, `json` or `sarif`, and
`--json` remains an alias for JSON. Baseline files store stable fingerprints
built from the rule code and message, not line numbers. `.auditignore` lines
use `<code> [path-glob]` and `#` comments.

## Limits

- This is a text heuristic, not an AppArmor policy validator. Includes are not
  resolved, so rules pulled in from `abstractions/*` or `tunables/*` are not
  audited. Only four built-in variables are expanded; other `@{...}` variables
  are treated as a single path segment.
- Rules with whitespace inside `{a, b}` braces, nested braces, alias rules,
  hats inside profiles (other than as a header) and changeprofile expressions
  are not parsed.
- `deny` rules are skipped completely; they are not matched against broad or
  sensitive allow rules and are not reported as mitigations.
- Only the first permission token is inspected. Mount options, ptrace peers,
  signal and unix peer expressions, dbus rules and network family/type
  mismatches are not evaluated.
- Complain mode is detected only from `flags=(...)` in a profile header. A
  profile switched with `aa-complain` at runtime is not detected from a file.
- The capability, path and rule lists are fixed and short. Legitimate system
  profiles can trigger findings, so review each message in context.
- Directory scans read every regular file up to available memory. There is no
  size cap and no archive support.
- The tool only reads supplied text and never loads, compiles or tests an
  AppArmor profile.

- - Baseline fingerprints cover the rule code and message only; two identical
  findings in different profiles share one accepted fingerprint.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).

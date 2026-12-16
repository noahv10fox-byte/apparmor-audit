# apparmor-audit

[![CI](https://github.com/noahv10fox-byte/apparmor-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/apparmor-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`apparmor-audit` reads AppArmor profile text offline and reports risky rules:
complain mode, broad file access, sensitive kernel paths, dangerous
capabilities, bare `network` rules and powerful rule keywords such as `mount`
or `ptrace`. It does not need AppArmor loaded and does not change system state.

## Installation

```sh
python -m pip install -e .
apparmor-audit --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

For this profile:

```text
#include <tunables/global>

profile demo flags=(complain) {
  /usr/bin/demo ixr,
  /etc/demo/** rw,
  /proc/kcore r,
  capability sys_admin,
  capability net_bind_service,
  mount,
  deny /etc/shadow rw,
  network,
}
```

the command prints:

```text
$ apparmor-audit demo.profile
profiles: 1 (demo)
findings: 6 (high=5, medium=1, low=0)
  [high] complain-mode: profile demo uses complain mode; it logs but does not enforce rules
  [high] subtree-file-access: profile demo grants 'rw' on a whole subtree at /etc/demo/**
  [high] sensitive-path: profile demo grants 'r' on sensitive path /proc/kcore: direct kernel memory
  [high] dangerous-capability: profile demo allows capability sys_admin: can perform broad system administration
  [high] dangerous-rule: profile demo has a 'mount' rule: can mount filesystems
  [medium] broad-network: profile demo has a bare network rule that allows all network families and types
result: review the findings above
```

Use JSON, stdin and the CI gate:

```sh
apparmor-audit demo.profile --json
apparmor-audit - < demo.profile
apparmor-audit demo.profile --strict
```

`--strict` exits with code 1 when the profile has at least one finding. A parse
error, an empty file or an unreadable file exits with code 1. Without
`--strict`, a valid profile exits with code 0.

The JSON object contains `profiles`, `finding_count`, `counts` (`high`,
`medium`, `low`) and `findings` entries with `severity`, `code`, `profile` and
`message`.

## Checks

- **Complain mode**: profile headers with `flags=(..., complain, ...)` are
  reported as `high` (`complain-mode`).
- **File rules**: the tool reads `path perms,` rules and ignores `deny` rules.
  - Root-level broad paths such as `/**`, `/*` and `/**/*` are reported as
    `broad-file-access` (`high` with write or append, else `medium`).
  - Subtrees ending in `/**` are reported as `subtree-file-access` (`high`
    with write or append, else `medium`).
  - Sensitive paths (`/proc/kcore`, `/proc/sysrq-trigger`, `/dev/mem`,
    `/dev/kmem`, `/proc/kallsyms`, `/sys/kernel/debug`,
    `/sys/kernel/security`) are reported as `sensitive-path` with a fixed
    severity.
- **Capabilities**: bare `capability` grants all capabilities (`high`);
  listed dangerous capabilities (`sys_admin`, `sys_module`, `sys_ptrace`,
  `sys_rawio`, `dac_override`, `mac_admin`, and others) are reported as
  `dangerous-capability` with a fixed severity.
- **Rule keywords**: `mount`, `pivot_root`, `ptrace`, `change_profile` are
  `high`; `umount` is `medium` (`dangerous-rule`). Bare `network` rules are
  `medium` (`broad-network`); specific rules such as `network inet stream,`
  are not flagged.
- **Prefixes and continuations**: `audit`, `allow` and `owner` prefixes are
  stripped; `deny` rules are skipped; lines ending in `\` are joined.
- **Multiple profiles**: each profile header starts a new profile context;
  rules before any header use `<unnamed>`. Includes and brace-only lines are
  skipped.

## Limits

- This is a text heuristic, not an AppArmor policy validator. It does not
  resolve `#include` files, variables such as `@{HOME}`, hats, child profiles
  or alias rewriting.
- File rules with quoted paths that contain spaces are not parsed correctly,
  and only the first permission token is inspected. Complex rules such as
  mount options, ptrace peers and network family checks are not evaluated.
- `deny` rules are only counted as mitigations and are not matched against
  broad or sensitive allow rules.
- Wildcard matching is simplified. A path like `/etc/*` is not treated as a
  whole-subtree rule, and glob patterns other than root-level wildcards and a
  trailing `/**` may miss broad access.
- Complain mode is detected only from `flags=(...)` in a profile header. A
  profile loaded elsewhere with `aa-complain` is not detected from a file.
- The dangerous capability, path and rule lists are short and fixed. Legitimate
  profiles can trigger findings, so review each message in context.
- The tool only reads supplied text and never loads, compiles or tests an
  AppArmor profile.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).

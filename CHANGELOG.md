# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added checks for `/etc/kubernetes/admin.conf`, `/etc/shadow-`, `/etc/gshadow-`
  and `/run/podman/podman.sock`, plus the `audit_read`, `block_suspend` and
  `sys_chroot` capabilities.
- Added SARIF 2.1.0 output, severity thresholds (`--fail-on`, `--min-severity`),
  JSON baselines (`--write-baseline`, `--baseline`) and `.auditignore`
  suppression (`--ignore`).
- Tests for the new checks and for the CI gate: SARIF structure, baselines,
  ignore rules, severity thresholds and error handling.

## [0.2.0] - 2026-12-17

### Added

- Glob-aware sensitive path matching (`*`, `**`, `?`, `{a,b}`) and basic
  variable expansion for `@{PROC}`, `@{sys}`, `@{HOME}` and `@{root}`.
- New sensitive targets: `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`,
  `/etc/sudoers.d`, SSH host keys, `/root/.ssh`, container runtime sockets
  and `/proc/kmsg`.
- New capability checks (`net_raw`, `audit_control`, `ipc_lock`, `kill`,
  `sys_nice`, `sys_resource`) and `change_hat` as a dangerous rule.
- Directory and multi-file audits, hidden-path skipping and per-file errors
  that do not stop the remaining audit.
- JSON output for multi-file runs and clean errors for binary or non-UTF-8
  input.

### Changed

- Quoted paths with spaces and `#` characters are parsed, and comments inside
  quotes no longer truncate rules.
- `abi` lines and brace-only lines are skipped explicitly.

### Fixed

- Profile headers with quoted names now parse correctly.
- A comment or `#` inside a quoted path no longer breaks the rule.

### Tests

- Added tests for quoted paths, globs, variables, new checks, multi-file and
  directory scans, binary input, empty directories and a 300-case random text
  fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- Static audit of AppArmor profile text for complain mode, broad and subtree
  file rules, sensitive paths, dangerous capabilities, bare `network` rules
  and dangerous rule keywords.
- Multiple profile parsing, line continuations, `audit`/`allow`/`owner`
  prefixes and `deny` rule skipping.
- Human-readable report, `--json` output, stdin (`-`) and `--strict` exit code.
- Tests with mixed profiles and edge cases, CI, tag-driven release workflow
  and MIT license.

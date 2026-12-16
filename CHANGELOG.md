# Changelog

All notable changes to this project are documented in this file.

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

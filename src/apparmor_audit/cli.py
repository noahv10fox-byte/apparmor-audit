"""Command-line interface for apparmor-audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .audit import AuditError, audit_profile_text, render_text, result_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="apparmor-audit",
        description="Audit AppArmor profile text for risky rules and modes.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("path", help="AppArmor profile path, or - for stdin")
    parser.add_argument("--json", action="store_true", help="emit the audit as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with code 1 when the profile has findings",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        text = sys.stdin.read() if args.path == "-" else Path(args.path).read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {args.path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    try:
        result = audit_profile_text(text)
    except AuditError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result_to_dict(result), indent=2))
    else:
        print(render_text(result))
    if args.strict and result.findings:
        return 1
    return 0

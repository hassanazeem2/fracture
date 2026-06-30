from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .animations import scan_sequence
from .engine import (
    SensorProfile,
    resolve_profile,
    scan_profile,
    severity_counts,
)
from .tui import FractureTui


def _run_check(args: argparse.Namespace) -> int:
    if args.template and args.profile:
        print("use --template or --profile, not both", file=sys.stderr)
        return 2

    profile = resolve_profile(
        template=args.template,
        profile=args.profile,
    )
    if not args.quiet and sys.stdout.isatty():
        scan_sequence()

    result = scan_profile(profile)

    if args.json:
        payload = {
            "profile": profile.name,
            "coverage_percent": result.coverage_percent,
            "gaps": len(result.blind_spots),
            "severity": severity_counts(result),
            "blind_spots": [spot.__dict__ for spot in result.blind_spots],
        }
        print(json.dumps(payload, indent=2))
    elif not args.quiet:
        print(f"Profile: {profile.name}")
        print(f"Log coverage: {result.coverage_percent}%")
        print(f"Gaps: {len(result.blind_spots)} log sources")
        for spot in result.blind_spots[:5]:
            print(f"  [{spot.severity}] {spot.title}")
        if len(result.blind_spots) > 5:
            print(f"  ...and {len(result.blind_spots) - 5} more")

    if result.coverage_percent < args.min_coverage:
        return 1
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="fracture",
        description="Find the holes in your security logging before hackers do.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("tui", help="Launch the log-source gap auditor")

    check = sub.add_parser("check", help="Run a gap audit (CI-friendly)")
    check.add_argument("--profile", type=Path, help="Audit a json/yaml profile file")
    check.add_argument("--template", help="Audit a built-in or templates/*.yaml preset")
    check.add_argument("--min-coverage", type=int, default=0, help="Exit 1 if coverage is below this")
    check.add_argument("--json", action="store_true", help="Print machine-readable output")
    check.add_argument("--quiet", action="store_true", help="Skip animation and gap details")

    args = parser.parse_args()
    if args.command in {None, "tui"}:
        FractureTui().run()
        return

    if args.command == "check":
        raise SystemExit(_run_check(args))

    parser.print_help()


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .animations import scan_sequence
from .engine import (
    diff_profiles,
    export_profile_yaml,
    load_profile,
    load_profile_file,
    resolve_profile,
    save_profile,
    scan_profile,
    severity_counts,
)
from .exporter import export_html, export_json, export_markdown
from .importers import import_config, merge_profiles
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


def _run_import(args: argparse.Namespace) -> int:
    try:
        result = import_config(args.file)
    except (OSError, ValueError) as exc:
        print(f"import failed: {exc}", file=sys.stderr)
        return 1

    profile = result.profile
    if args.merge:
        base = load_profile_file(args.merge)
        profile = merge_profiles(base, profile)
        profile.name = f"merged-{args.file.stem}"

    print(f"source: {result.source}")
    for note in result.notes:
        print(f"  - {note}")
    print(f"profile: {profile.name}")

    out = args.out or Path("shared") / "fracture-profile.yaml"
    export_profile_yaml(profile, out)
    print(f"wrote: {out}")

    if args.apply:
        save_profile(profile, Path(".fracture") / "profile.json")
        print("applied: .fracture/profile.json")
    return 0


def _run_diff(args: argparse.Namespace) -> int:
    left = load_profile_file(args.left)
    right = load_profile_file(args.right)
    rows = diff_profiles(left, right)
    print(f"left:  {left.name}")
    print(f"right: {right.name}")
    if not rows:
        print("no source differences")
        return 0
    print("changes (left → right):")
    for label, lv, rv in rows:
        print(f"  {label}: {'on' if lv else 'off'} → {'on' if rv else 'off'}")
    return 0


def _run_export(args: argparse.Namespace) -> int:
    profile = resolve_profile(template=args.template, profile=args.profile)
    if args.profile is None and args.template is None:
        saved = load_profile(Path(".fracture") / "profile.json")
        profile = saved or profile

    scan = scan_profile(profile)
    out = args.out or Path("artifacts")
    out.mkdir(parents=True, exist_ok=True)

    export_markdown(profile, scan, out / "fracture-report.md")
    export_json(profile, scan, out / "fracture-report.json")
    export_html(profile, scan, out / "fracture-report.html")

    if args.json:
        print(
            json.dumps(
                {
                    "profile": profile.name,
                    "coverage_percent": scan.coverage_percent,
                    "output_dir": str(out),
                },
                indent=2,
            )
        )
    else:
        print(f"exported reports to {out}/")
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

    imp = sub.add_parser("import", help="Import Sysmon xml or ingest audit yaml into a profile")
    imp.add_argument("file", type=Path, help="Config file to import")
    imp.add_argument("--out", type=Path, help="Write yaml profile (default shared/fracture-profile.yaml)")
    imp.add_argument("--merge", type=Path, help="Merge onto an existing profile file")
    imp.add_argument("--apply", action="store_true", help="Also save to .fracture/profile.json")

    diff = sub.add_parser("diff", help="Diff two profile files")
    diff.add_argument("left", type=Path)
    diff.add_argument("right", type=Path)

    export = sub.add_parser("export", help="Write report artifacts without the TUI")
    export.add_argument("--profile", type=Path)
    export.add_argument("--template")
    export.add_argument("--out", type=Path, default=Path("artifacts"))
    export.add_argument("--json", action="store_true")

    args = parser.parse_args()
    if args.command in {None, "tui"}:
        FractureTui().run()
        return

    if args.command == "check":
        raise SystemExit(_run_check(args))
    if args.command == "import":
        raise SystemExit(_run_import(args))
    if args.command == "diff":
        raise SystemExit(_run_diff(args))
    if args.command == "export":
        raise SystemExit(_run_export(args))

    parser.print_help()


if __name__ == "__main__":
    main()

from __future__ import annotations

import textwrap
from pathlib import Path

from . import __version__
from .animations import (
    apply_fix_sequence,
    boot_sequence,
    export_sequence,
    profile_sync_sequence,
    scan_sequence,
    scenario_sequence,
    template_load_sequence,
    whatif_sequence,
)
from .art.glyphs import GLYPHS
from .engine import (
    SENSOR_KEYS,
    SENSOR_LABELS,
    ScenarioResult,
    SensorProfile,
    apply_template,
    diff_profiles,
    export_profile_yaml,
    load_profile,
    load_profile_file,
    replay_all_scenarios,
    save_profile,
    scan_profile,
    sensor_toggle_list,
    severity_counts,
)
from .exporter import export_html, export_json, export_markdown
from .importers import import_config, merge_profiles
from .style import (
    ASH,
    AMBER,
    BOLD,
    FOG,
    GOLD,
    ICE,
    MINT,
    ROSE,
    WHITE,
    c,
    clear,
    print_ascii,
    coverage_meter,
    draw_divider,
    draw_fracture_frame,
    draw_log_verdict,
    draw_option_rail,
    draw_severity_map,
    draw_status_strip,
    pause,
    SEVERITY_COLORS,
)


class FractureTui:
    def __init__(self) -> None:
        self.profile_path = Path(".fracture") / "profile.json"
        saved = load_profile(self.profile_path)
        self.profile = saved or SensorProfile()
        self.last_scan = scan_profile(self.profile)
        self.session = "fx-" + __import__("secrets").token_hex(3)

    def _active_sources(self) -> int:
        return sum(1 for key in SENSOR_KEYS if getattr(self.profile, key))

    def _banner(self, screen: str) -> None:
        clear()
        print_ascii(GLYPHS["main"], tone=AMBER)
        print(c(f"  {GLYPHS['compact']}  · v{__version__} · {self.session}", ASH))
        print(c(f"  {GLYPHS['crack']}", FOG))

    def _frame(self, screen: str, title: str, body: list[str], footer: str | None = None) -> str:
        return draw_fracture_frame(title, body, footer=footer, art=GLYPHS.get(screen))

    def _menu_shell(self, title: str, screen: str, options: list[tuple[str, str, str]], footer: str) -> str:
        self._banner(screen)
        body: list[str] = []
        body.extend(
            draw_status_strip(
                self.last_scan.coverage_percent,
                self._active_sources(),
                len(SENSOR_KEYS),
            )
        )
        body.extend(draw_option_rail(options))
        print(self._frame(screen, title, body, footer))
        return input(c("\n  fracture › ", BOLD + GOLD)).strip().lower()

    def run(self) -> None:
        boot_sequence()
        while True:
            choice = self._menu_shell(
                "home — logging gap auditor",
                "home",
                [
                    ("01", "log source inventory", "profile"),
                    ("02", "run gap audit", "scan"),
                    ("03", "view report", "report"),
                    ("04", "quick logging wins", "whatif"),
                    ("05", "stack presets", "templates"),
                    ("06", "export artifacts", "export"),
                    ("07", "about", "about"),
                    ("08", "detection coverage", "scenarios"),
                    ("09", "share profile", "share"),
                    ("00", "exit", "quit"),
                ],
                "Audit your ingest map before an incident forces the question.",
            )

            if choice in {"0", "00", "q", "quit", "exit"}:
                self._exit_screen()
                return
            if choice in {"1", "01"}:
                self.profile_screen()
            elif choice in {"2", "02"}:
                self.scan_screen()
            elif choice in {"3", "03"}:
                self.report_screen()
            elif choice in {"4", "04"}:
                self.whatif_screen()
            elif choice in {"5", "05"}:
                self.templates_screen()
            elif choice in {"6", "06"}:
                self.export_screen()
            elif choice in {"7", "07"}:
                self.about_screen()
            elif choice in {"8", "08"}:
                self.scenarios_screen()
            elif choice in {"9", "09"}:
                self.share_screen()
            else:
                print(c("  unknown route — pick a number from the rail", ROSE))
                pause()

    def profile_screen(self) -> None:
        toggles = sensor_toggle_list()

        while True:
            self._banner("profile")
            rows = [c("  endpoint sources", ICE)]
            for index, (key, label) in enumerate(toggles, 1):
                if key in ("cloudtrail",):
                    rows.append(c("  cloud sources", ICE))
                enabled = bool(getattr(self.profile, key))
                mark = c("ON ", MINT) if enabled else c("OFF", ROSE)
                rows.append(f"  {c(f'{index:02d}', GOLD)}  {mark}  {label}")

            print(
                self._frame(
                    "profile",
                    "profile — log source inventory",
                    rows + ["Toggle a source with its number. 00 saves to .fracture/"],
                    footer="Match this to what actually lands in your SIEM today.",
                )
            )
            choice = input(c("\n  fracture/profile › ", BOLD + GOLD)).strip().lower()
            if choice in {"0", "00", "b", "back"}:
                profile_sync_sequence()
                save_profile(self.profile, self.profile_path)
                self.last_scan = scan_profile(self.profile)
                return
            if choice.isdigit() and 1 <= int(choice) <= len(toggles):
                key = toggles[int(choice) - 1][0]
                setattr(self.profile, key, not getattr(self.profile, key))
            else:
                print(c("  pick a sensor number or 00 to save", ROSE))
                pause()

    def scan_screen(self) -> None:
        self._banner("scan")

        def _noop(_current: int, _total: int) -> None:
            return None

        scan_sequence(on_tick=_noop)
        self.last_scan = scan_profile(self.profile)

        counts = severity_counts(self.last_scan)
        lines = [
            f"Log coverage: {self.last_scan.coverage_percent}%",
            coverage_meter(self.last_scan.coverage_percent),
            "",
            c(
                f"Gaps found: {len(self.last_scan.blind_spots)} log sources",
                ROSE if self.last_scan.blind_spots else MINT,
            ),
        ]
        lines.extend(draw_severity_map(counts))

        for spot in self.last_scan.blind_spots[:5]:
            lines.extend(
                [
                    "",
                    c(f"GAP  {spot.title}", ROSE),
                    c(f"  issue: {spot.reason}", ASH),
                    c(f"  enable: {spot.fix}", MINT),
                ]
            )

        if len(self.last_scan.blind_spots) > 5:
            lines.append(c(f"  ...{len(self.last_scan.blind_spots) - 5} more in report (03)", ASH))

        print(
            self._frame(
                "scan",
                "audit — log source gaps",
                lines,
                footer="Read-only check against your profile. No live host queries.",
            )
        )
        pause()

    def report_screen(self) -> None:
        self._banner("report")
        counts = severity_counts(self.last_scan)
        results = replay_all_scenarios(self.profile)
        visible = sum(1 for item in results if item.visible)
        lines = [
            f"Stack: {self.profile.name}",
            f"Log coverage: {self.last_scan.coverage_percent}%",
            f"Gaps: {len(self.last_scan.blind_spots)} sources",
            f"Detections covered: {visible}/{len(results)}",
            "",
        ]
        lines.extend(draw_severity_map(counts))
        lines.extend(["", "Priority gaps:"])
        for spot in self.last_scan.blind_spots[:8]:
            lines.append(f"  - {spot.title} ({spot.severity})")

        print(
            self._frame(
                "report",
                "report — logging gap summary",
                lines,
                footer="Hand to your lead, client, or IR runbook owner.",
            )
        )
        pause()

    def whatif_screen(self) -> None:
        fixes = [
            ("Enable PowerShell logging", {"powershell_logs": True}),
            ("Add Sysmon + LSASS watch", {"sysmon": True, "lsass_monitoring": True}),
            ("Turn on DNS query logs", {"dns_queries": True}),
            ("Add registry + task auditing", {"registry_auditing": True, "scheduled_task_logs": True}),
        ]

        self._banner("whatif")
        whatif_sequence()

        while True:
            lines = [f"Current coverage: {self.last_scan.coverage_percent}%", ""]
            for index, (label, patch) in enumerate(fixes, 1):
                trial = SensorProfile(**self.profile.__dict__)
                for key, value in patch.items():
                    setattr(trial, key, value)
                trial_score = scan_profile(trial).coverage_percent
                delta = trial_score - self.last_scan.coverage_percent
                sign = "+" if delta >= 0 else ""
                lines.append(f"  {c(f'{index:02d}', GOLD)}  {label}  →  {trial_score}% ({sign}{delta})")

            print(
                self._frame(
                    "whatif",
                    "quick wins — enable logging",
                    lines + ["Pick a change to apply, or 00 to return."],
                    footer="Estimates from your profile — validate against production ingest.",
                )
            )
            choice = input(c("\n  fracture/wins › ", BOLD + GOLD)).strip().lower()
            if choice in {"0", "00", "b", "back"}:
                return
            if choice.isdigit() and 1 <= int(choice) <= len(fixes):
                label, patch = fixes[int(choice) - 1]
                apply_fix_sequence(label)
                for key, value in patch.items():
                    setattr(self.profile, key, value)
                save_profile(self.profile, self.profile_path)
                self.last_scan = scan_profile(self.profile)
                print(c(f"  saved — log coverage now {self.last_scan.coverage_percent}%", MINT))
                pause()
                return
            print(c("  pick a fix number or 00 to return", ROSE))
            pause()

    def templates_screen(self) -> None:
        templates = [
            ("01", "windows-default", "stock logging only"),
            ("02", "sysmon-basic", "common starter stack"),
            ("03", "soc-starter", "lean SOC bundle"),
            ("04", "hospital", "full coverage"),
            ("05", "minimal-budget", "cheap wins first"),
            ("06", "cloud-hybrid", "endpoint + aws/azure"),
        ]

        while True:
            self._banner("templates")
            body = draw_option_rail([(code, name, hint) for code, name, hint in templates])
            print(
                self._frame(
                    "templates",
                    "presets — real-world stacks",
                    body + ["Loads sensors from templates/*.yaml into your profile."],
                )
            )
            choice = input(c("\n  fracture/templates › ", BOLD + GOLD)).strip().lower()
            if choice in {"0", "00", "b", "back"}:
                return
            mapping = {code: name for code, name, _ in templates}
            if choice in mapping:
                name = mapping[choice]
                template_load_sequence(name)
                self.profile = apply_template(name)
                self.last_scan = scan_profile(self.profile)
                pause()
                return
            print(c("  unknown template", ROSE))
            pause()

    def scenarios_screen(self) -> None:
        self._banner("scenarios")
        scenario_sequence()

        while True:
            results = replay_all_scenarios(self.profile)
            visible = sum(1 for item in results if item.visible)

            lines = [
                f"Checks: {len(results)} detection patterns",
                f"Log sources ready: {visible}/{len(results)}",
                "",
                "Coverage matrix:",
            ]
            for item in results:
                lines.append(draw_log_verdict(item.visible, item.scenario.title))

            print(
                self._frame(
                    "scenarios",
                    "detection coverage — log source matrix",
                    lines + ["Pick a row for required logs, or 00 to return."],
                    footer="Maps common techniques to the log sources they need.",
                )
            )
            choice = input(c("\n  fracture/coverage › ", BOLD + GOLD)).strip().lower()
            if choice in {"0", "00", "b", "back"}:
                return
            if choice.isdigit() and 1 <= int(choice) <= len(results):
                self._scenario_detail(results[int(choice) - 1])
                self._banner("scenarios")
                continue
            print(c("  pick a drill number or 00 to return", ROSE))
            pause()

    def share_screen(self) -> None:
        shared = Path("shared") / "fracture-profile.yaml"

        while True:
            self._banner("share")
            body = [
                f"yaml path: {shared}",
                "",
                "  01  export current profile → yaml",
                "  02  import yaml → active profile",
                "  03  diff current vs yaml on disk",
                "  04  import config (sysmon xml / ingest audit)",
                "",
                "  00  back",
            ]
            print(
                self._frame(
                    "share",
                    "share — team profile yaml",
                    body,
                    footer="Use in CI with: fracture check --profile shared/fracture-profile.yaml",
                )
            )
            choice = input(c("\n  fracture/share › ", BOLD + GOLD)).strip().lower()
            if choice in {"0", "00", "b", "back"}:
                return
            if choice in {"1", "01"}:
                export_profile_yaml(self.profile, shared)
                print(c(f"  exported → {shared}", MINT))
                pause()
                continue
            if choice in {"2", "02"}:
                if not shared.is_file():
                    print(c(f"  missing file: {shared}", ROSE))
                    pause()
                    continue
                self.profile = load_profile_file(shared)
                save_profile(self.profile, self.profile_path)
                self.last_scan = scan_profile(self.profile)
                print(c(f"  imported ← {shared}", MINT))
                pause()
                continue
            if choice in {"3", "03"}:
                if not shared.is_file():
                    print(c(f"  missing file: {shared}", ROSE))
                    pause()
                    continue
                other = load_profile_file(shared)
                rows = diff_profiles(self.profile, other)
                lines = [f"current: {self.profile.name}", f"yaml:    {other.name}", ""]
                if not rows:
                    lines.append(c("  no source differences", MINT))
                else:
                    lines.append("  source changes (current → yaml):")
                    for label, left, right in rows:
                        left_mark = "on" if left else "off"
                        right_mark = "on" if right else "off"
                        lines.append(f"    {label}: {left_mark} → {right_mark}")
                print(self._frame("share", "profile diff", lines))
                pause()
                continue
            if choice in {"4", "04"}:
                path_str = input(c("  config path › ", BOLD + GOLD)).strip()
                if not path_str:
                    continue
                path = Path(path_str)
                if not path.is_file():
                    print(c(f"  missing file: {path}", ROSE))
                    pause()
                    continue
                try:
                    result = import_config(path)
                except (OSError, ValueError) as exc:
                    print(c(f"  import failed: {exc}", ROSE))
                    pause()
                    continue
                merge = input(c("  merge onto current profile? [Y/n] › ", BOLD + GOLD)).strip().lower()
                if merge in {"n", "no"}:
                    self.profile = result.profile
                else:
                    self.profile = merge_profiles(self.profile, result.profile)
                save_profile(self.profile, self.profile_path)
                self.last_scan = scan_profile(self.profile)
                print(c(f"  imported ← {path} ({result.source})", MINT))
                for note in result.notes:
                    print(c(f"    · {note}", ASH))
                pause()
                continue
            print(c("  pick 01–04 or 00", ROSE))
            pause()

    def _scenario_detail(self, result: ScenarioResult) -> None:
        self._banner("scenarios")
        scenario = result.scenario
        lines = [
            c(scenario.title.upper(), GOLD),
            "",
            scenario.story,
            "",
            c(f"required logs: {scenario.log_refs}", ICE),
            c(f"priority: {scenario.severity}", SEVERITY_COLORS.get(scenario.severity, ASH)),
            "",
        ]
        if result.visible:
            lines.append(c("  status: required sources are in your profile", MINT))
        else:
            lines.append(c("  status: missing log sources for this detection", ROSE))
            lines.append("")
            lines.append("  turn on:")
            for sensor in result.missing:
                lines.append(f"    - {SENSOR_LABELS.get(sensor, sensor)}")

        print(
            self._frame(
                "scenarios",
                "detection detail — required logs",
                lines,
                footer="Enable sources in profile (01), save, then re-check here.",
            )
        )
        pause()

    def export_screen(self) -> None:
        self._banner("export")
        base = Path("artifacts")
        base.mkdir(parents=True, exist_ok=True)
        md_path = base / "fracture-report.md"
        json_path = base / "fracture-report.json"
        html_path = base / "fracture-report.html"

        export_markdown(self.profile, self.last_scan, md_path)
        export_json(self.profile, self.last_scan, json_path)
        export_html(self.profile, self.last_scan, html_path)
        export_sequence(str(md_path))

        print(
            self._frame(
                "export",
                "export — write artifacts",
                [
                    "Wrote:",
                    str(md_path),
                    str(json_path),
                    str(html_path),
                ],
                footer="Open the HTML locally or drop the markdown into your ticket queue.",
            )
        )
        pause()

    def about_screen(self) -> None:
        self._banner("about")
        print(
            self._frame(
                "about",
                "about — fracture",
                [
                    "FRACTURE audits logging ingest against common detections.",
                    "No agents, no live scans — just an honest source checklist.",
                    "Hassan Azeem · hazeem.org · github.com/hassanazeem2",
                ],
                footer="Built for analysts auditing SIEM coverage on real budgets.",
            )
        )
        pause()

    def _exit_screen(self) -> None:
        clear()
        print_ascii(GLYPHS["exit"], tone=ICE)
        print(c(draw_divider(label="fracture"), FOG))
        print(c("  profile saved · close the gaps before IR needs them", ASH))
        print()

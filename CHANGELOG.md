# Changelog

All notable changes to FRACTURE are documented here.

## [1.0.0] - 2026-07-07

### Added

- GitHub Actions CI workflow (`.github/workflows/ci.yml`)
- Matrix test runs on Python 3.11, 3.12, and 3.13
- CLI smoke checks in CI — `check`, `import`, `diff`, and `export`

### Changed

- Version bump to **1.0.0** — first stable release milestone
- README badges now show live CI status and version
- Project layout docs include `.github/workflows/`

## [0.5.0] - 2026-06-29

### Added

- Config importers for Sysmon XML and ingest-audit YAML (`src/fracture/importers.py`)
- `fracture import` — convert configs into shareable yaml profiles (`--merge`, `--apply`)
- `fracture diff` — compare two profile files from the CLI
- `fracture export` — write md/json/html reports without launching the TUI
- Menu `09` option `04` — import Sysmon or ingest audit configs into the active profile
- Example configs under `examples/` (`sysmon-minimal.xml`, `ingest-audit.example.yaml`)

### Changed

- HTML report layout — coverage meter, severity bars, drill table, FRACTURE branding

## [0.4.0] - 2026-06-29

### Added

- Cloud log sources: CloudTrail, Entra sign-ins, VPC flow logs, GuardDuty findings
- Cloud detection patterns (AWS API abuse, Entra token theft, cloud network pivot)
- `cloud-hybrid` stack preset for endpoint + cloud logging
- Menu `09` — export/import/diff shareable yaml profiles under `shared/`
- CI-friendly `fracture check --profile`, `--template`, `--min-coverage`, `--json`, `--quiet`

## [0.3.1] - 2026-06-28

### Changed

- Redesigned ASCII art as log-pipeline diagrams (inventory, audit checklist, coverage matrix)
- Expanded color palette — rainbow coverage meters and per-line art coloring
- Replaced simulation language with operational tooling copy (log sources, event IDs, SIEM ingest)
- Boot/scan animations now read like CLI audit steps, not radar simulations
- Detection coverage shows required logs (4625, 4104, Sysmon E10) instead of incident replays

## [0.3.0] - 2026-06-28

### Added

- Attack drill screen with 8 incident replays (credential spray, LSASS dump, DNS exfil, and more)
- Severity fracture map on scan and report screens
- Interactive what-if fixes — apply visibility patches directly from the menu
- Profile persistence under `.fracture/profile.json`
- YAML template files for all starter stacks
- Polished HTML export with severity map, drill verdicts, and FRACTURE branding

### Changed

- Reports now include attack drill visibility scores
- Export JSON includes severity counts and drill results

## [0.2.0] - 2026-06-28

### Added

- Boot sequence animation on launch (radar sweep, fracture crack, knowledge-base sync)
- Loading animations for scan, export, template load, profile sync, and what-if flows
- Markdown, JSON, and HTML report exporters
- Expanded sensor profile with registry, scheduled task, VPN, and EDR checks
- `soc-starter` real-world template
- Engine unit tests

### Changed

- Scan flow now runs a staged animated progress sequence before results
- Export writes three artifacts under `artifacts/`

## [0.1.0] - 2026-06-28

### Added

- Initial release of the FRACTURE terminal experience
- Fractured ASCII art on every screen
- Blind-spot cartographer engine with plain-English fracture reports
- Sensor profile toggles and stack templates
- Markdown report export

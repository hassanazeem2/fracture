from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class SensorProfile:
    name: str = "custom"
    sysmon: bool = False
    powershell_logs: bool = False
    failed_logins: bool = False
    dns_queries: bool = False
    proxy_logs: bool = False
    process_cmdline: bool = False
    lsass_monitoring: bool = False
    registry_auditing: bool = False
    scheduled_task_logs: bool = False
    vpn_auth_logs: bool = False
    edr_alerts: bool = False


@dataclass
class BlindSpot:
    title: str
    reason: str
    fix: str
    severity: str


@dataclass
class ScanResult:
    coverage_percent: int
    blind_spots: list[BlindSpot] = field(default_factory=list)
    covered: list[str] = field(default_factory=list)


CHECKS = [
    ("failed_logins", "Stolen password used at 3am", "no failed login tracking", "Enable Windows Security event 4625", "critical"),
    ("powershell_logs", "Hidden PowerShell in the background", "PowerShell script logging is off", "Enable PowerShell 4104 script block logging", "critical"),
    ("dns_queries", "Data smuggled out through DNS", "no DNS query logs", "Enable full DNS audit logging", "high"),
    ("lsass_monitoring", "Credentials dumped from memory", "no LSASS access monitoring", "Add Sysmon Event 10 for lsass.exe", "critical"),
    ("process_cmdline", "Malware launched with a weird command", "process command lines are missing", "Enable command-line auditing on 4688", "high"),
    ("proxy_logs", "User downloaded malware from the web", "no web proxy trail", "Log URL, user, and action in your proxy", "medium"),
    ("sysmon", "Attacker moved laterally between machines", "no rich endpoint telemetry", "Deploy Sysmon with a solid config", "high"),
    ("registry_auditing", "Malware set itself to run at boot", "registry changes are not audited", "Enable Sysmon Event 13 or registry auditing", "high"),
    ("scheduled_task_logs", "Persistence via scheduled task", "task creation is not logged", "Monitor Event ID 4698 and Sysmon Event 1", "medium"),
    ("vpn_auth_logs", "Remote attacker logged in through VPN", "VPN auth logs are missing", "Centralize VPN authentication logs", "high"),
    ("edr_alerts", "Endpoint attack with no alert trail", "no EDR alert stream", "Route EDR alerts into your SIEM", "medium"),
]


def scan_profile(profile: SensorProfile) -> ScanResult:
    blind: list[BlindSpot] = []
    covered: list[str] = []

    for field_name, title, reason, fix, severity in CHECKS:
        if getattr(profile, field_name):
            covered.append(title)
        else:
            blind.append(BlindSpot(title=title, reason=reason, fix=fix, severity=severity))

    coverage = round((len(covered) / max(1, len(CHECKS))) * 100)
    return ScanResult(coverage_percent=coverage, blind_spots=blind, covered=covered)


TEMPLATES: dict[str, SensorProfile] = {
    "windows-default": SensorProfile(name="windows-default", failed_logins=True),
    "sysmon-basic": SensorProfile(
        name="sysmon-basic",
        sysmon=True,
        failed_logins=True,
        process_cmdline=True,
        registry_auditing=True,
    ),
    "hospital": SensorProfile(
        name="hospital",
        sysmon=True,
        powershell_logs=True,
        failed_logins=True,
        dns_queries=True,
        proxy_logs=True,
        process_cmdline=True,
        lsass_monitoring=True,
        registry_auditing=True,
        scheduled_task_logs=True,
        vpn_auth_logs=True,
        edr_alerts=True,
    ),
    "minimal-budget": SensorProfile(
        name="minimal-budget",
        failed_logins=True,
        powershell_logs=True,
        dns_queries=True,
        scheduled_task_logs=True,
    ),
    "soc-starter": SensorProfile(
        name="soc-starter",
        sysmon=True,
        powershell_logs=True,
        failed_logins=True,
        dns_queries=True,
        proxy_logs=True,
        process_cmdline=True,
        lsass_monitoring=True,
        edr_alerts=True,
    ),
}


def apply_template(name: str) -> SensorProfile:
    template = TEMPLATES.get(name) or load_template_yaml(name)
    if template is None:
        return SensorProfile(name=name)
    return SensorProfile(**template.__dict__)


SENSOR_LABELS: dict[str, str] = {
    "sysmon": "Sysmon endpoint telemetry",
    "powershell_logs": "PowerShell script logging",
    "failed_logins": "Failed login tracking",
    "dns_queries": "DNS query logging",
    "proxy_logs": "Web proxy logs",
    "process_cmdline": "Process command-line auditing",
    "lsass_monitoring": "LSASS access monitoring",
    "registry_auditing": "Registry change auditing",
    "scheduled_task_logs": "Scheduled task creation logs",
    "vpn_auth_logs": "VPN authentication logs",
    "edr_alerts": "EDR alert stream",
}


@dataclass
class AttackScenario:
    id: str
    title: str
    story: str
    sensors: list[str]
    severity: str
    log_refs: str


@dataclass
class ScenarioResult:
    scenario: AttackScenario
    visible: bool
    missing: list[str]


SCENARIOS: list[AttackScenario] = [
    AttackScenario(
        id="credential-spray",
        title="Credential spray (VPN/RDP)",
        story="Brute-force attempts against remote auth. Hunt on failed logins and VPN auth events.",
        sensors=["failed_logins", "vpn_auth_logs"],
        severity="critical",
        log_refs="WinSec 4625 · VPN auth logs in SIEM",
    ),
    AttackScenario(
        id="powershell-stager",
        title="PowerShell execution",
        story="Encoded one-liners and download cradles. Needs script block and process command-line logging.",
        sensors=["powershell_logs", "process_cmdline"],
        severity="critical",
        log_refs="PowerShell 4104 · WinSec 4688 command line",
    ),
    AttackScenario(
        id="lsass-dump",
        title="LSASS memory access",
        story="Credential dumping against lsass.exe. Catch with Sysmon EID 10 and EDR alerts.",
        sensors=["lsass_monitoring", "sysmon", "edr_alerts"],
        severity="critical",
        log_refs="Sysmon Event 10 · EDR process access alerts",
    ),
    AttackScenario(
        id="dns-exfil",
        title="DNS exfiltration",
        story="Long or encoded DNS queries leaving the network. Requires DNS audit and proxy visibility.",
        sensors=["dns_queries", "proxy_logs"],
        severity="high",
        log_refs="DNS audit log · proxy URL logs",
    ),
    AttackScenario(
        id="registry-persist",
        title="Registry Run key persistence",
        story="Run/RunOnce modifications for startup persistence. Audit registry changes on endpoints.",
        sensors=["registry_auditing", "sysmon"],
        severity="high",
        log_refs="Sysmon Event 13 · registry auditing policy",
    ),
    AttackScenario(
        id="scheduled-task-persist",
        title="Scheduled task persistence",
        story="New scheduled tasks for re-launching payloads. Monitor task creation events.",
        sensors=["scheduled_task_logs", "sysmon"],
        severity="medium",
        log_refs="WinSec 4698 · Sysmon Event 1",
    ),
    AttackScenario(
        id="malware-download",
        title="Malware download (web)",
        story="User fetches a payload through the corporate proxy. Needs URL logs, EDR, and process lineage.",
        sensors=["proxy_logs", "edr_alerts", "process_cmdline"],
        severity="high",
        log_refs="Proxy URL logs · EDR file alerts · 4688",
    ),
    AttackScenario(
        id="lateral-movement",
        title="Lateral movement",
        story="Pivoting across hosts with stolen creds. Endpoint telemetry plus auth failure patterns.",
        sensors=["sysmon", "failed_logins", "process_cmdline"],
        severity="high",
        log_refs="Sysmon ingest · 4625 · 4688",
    ),
]


def severity_counts(scan: ScanResult) -> dict[str, int]:
    counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0}
    for spot in scan.blind_spots:
        counts[spot.severity] = counts.get(spot.severity, 0) + 1
    return counts


def replay_scenario(profile: SensorProfile, scenario: AttackScenario) -> ScenarioResult:
    missing = [sensor for sensor in scenario.sensors if not getattr(profile, sensor)]
    return ScenarioResult(scenario=scenario, visible=not missing, missing=missing)


def replay_all_scenarios(profile: SensorProfile) -> list[ScenarioResult]:
    return [replay_scenario(profile, scenario) for scenario in SCENARIOS]


def _template_dirs() -> list[Path]:
    here = Path(__file__).resolve().parent
    return [
        here.parent.parent.parent / "templates",
        Path.cwd() / "templates",
    ]


def load_template_yaml(name: str) -> SensorProfile | None:
    stem = name.removesuffix(".yaml")
    for directory in _template_dirs():
        path = directory / f"{stem}.yaml"
        if not path.is_file():
            continue
        raw = path.read_text(encoding="utf-8")
        return _profile_from_yaml_text(raw)
    return None


def _profile_from_yaml_text(raw: str) -> SensorProfile:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return _profile_from_simple_yaml(raw)

    data = yaml.safe_load(raw) or {}
    sensors = data.get("sensors", {})
    profile = SensorProfile(name=data.get("name", "custom"))
    for key, value in sensors.items():
        if hasattr(profile, key):
            setattr(profile, key, bool(value))
    return profile


def _profile_from_simple_yaml(raw: str) -> SensorProfile:
    name = "custom"
    sensors: dict[str, bool] = {}
    section: str | None = None
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith(":") and ":" not in stripped[:-1]:
            section = stripped[:-1]
            continue
        if ":" not in stripped:
            continue
        key, value = stripped.split(":", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key == "name":
            name = value
            continue
        if section == "sensors":
            sensors[key] = value.lower() in {"true", "yes", "1", "on"}
    profile = SensorProfile(name=name)
    for key, value in sensors.items():
        if hasattr(profile, key):
            setattr(profile, key, value)
    return profile


def save_profile(profile: SensorProfile, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(profile.__dict__, indent=2), encoding="utf-8")
    return path


def load_profile(path: Path) -> SensorProfile | None:
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return SensorProfile(**data)

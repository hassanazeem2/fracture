from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

from .engine import SENSOR_KEYS, SensorProfile, _profile_from_yaml_text, load_profile_file


@dataclass
class ImportResult:
    profile: SensorProfile
    source: str
    notes: list[str] = field(default_factory=list)


def merge_profiles(base: SensorProfile, patch: SensorProfile) -> SensorProfile:
    merged = SensorProfile(**base.__dict__)
    for key in SENSOR_KEYS:
        if getattr(patch, key):
            setattr(merged, key, True)
    if patch.name and patch.name != "custom":
        merged.name = patch.name
    return merged


def import_config(path: Path) -> ImportResult:
    raw = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()

    if suffix == ".xml" or raw.lstrip().startswith("<"):
        return import_sysmon_xml(path)
    if suffix == ".json":
        profile = load_profile_file(path)
        return ImportResult(profile=profile, source="json profile", notes=["loaded json profile"])
    if suffix in {".yaml", ".yml"}:
        if any(
            marker in raw
            for marker in ("windows_audit:", "cloud_ingest:", "sensors:")
        ):
            return import_ingest_audit(path)
        profile = _profile_from_yaml_text(raw)
        return ImportResult(profile=profile, source="yaml profile", notes=["loaded yaml sensor map"])

    raise ValueError(f"unsupported import format: {path}")


def import_sysmon_xml(path: Path) -> ImportResult:
    tree = ET.parse(path)
    root = tree.getroot()
    event_ids: set[str] = set()

    for node in root.iter():
        tag = node.tag.split("}")[-1]
        if tag == "EventID":
            text = (node.text or "").strip()
            if text:
                event_ids.add(text)

    profile = SensorProfile(name=f"imported-sysmon:{path.name}")
    notes: list[str] = []

    if event_ids:
        profile.sysmon = True
        notes.append(f"sysmon rules found ({len(event_ids)} event ids)")
    if "1" in event_ids:
        profile.process_cmdline = True
        notes.append("EventID 1 → process command-line visibility")
    if "10" in event_ids:
        profile.lsass_monitoring = True
        notes.append("EventID 10 → LSASS access monitoring")
    if "13" in event_ids or "12" in event_ids:
        profile.registry_auditing = True
        notes.append("EventID 12/13 → registry auditing")
    if "7" in event_ids:
        notes.append("EventID 7 → image load telemetry")
    if "3" in event_ids:
        notes.append("EventID 3 → network connection telemetry")

    if not notes:
        notes.append("no recognizable Sysmon event ids — check the xml export")

    return ImportResult(profile=profile, source="sysmon xml", notes=notes)


def import_ingest_audit(path: Path) -> ImportResult:
    raw = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return _import_ingest_audit_simple(raw, path.name)

    data = yaml.safe_load(raw) or {}
    profile = SensorProfile(name=data.get("name", f"imported-audit:{path.name}"))
    notes: list[str] = []

    sensors = data.get("sensors", {})
    for key, value in sensors.items():
        if key in SENSOR_KEYS:
            setattr(profile, key, bool(value))

    windows = data.get("windows_audit", {})
    mapping = {
        "failed_logins": "failed_logins",
        "powershell_script": "powershell_logs",
        "powershell_logs": "powershell_logs",
        "process_creation": "process_cmdline",
        "command_line": "process_cmdline",
        "scheduled_tasks": "scheduled_task_logs",
    }
    for audit_key, sensor_key in mapping.items():
        if windows.get(audit_key):
            setattr(profile, sensor_key, True)
            notes.append(f"windows_audit.{audit_key} → {sensor_key}")

    cloud = data.get("cloud_ingest", {})
    cloud_map = {
        "cloudtrail": "cloudtrail",
        "entra_signins": "entra_signins",
        "vpc_flow_logs": "vpc_flow_logs",
        "guardduty": "guardduty_findings",
        "guardduty_findings": "guardduty_findings",
    }
    for cloud_key, sensor_key in cloud_map.items():
        if cloud.get(cloud_key):
            setattr(profile, sensor_key, True)
            notes.append(f"cloud_ingest.{cloud_key} → {sensor_key}")

    if not notes:
        notes.append("loaded sensor map from ingest audit yaml")

    return ImportResult(profile=profile, source="ingest audit yaml", notes=notes)


def _import_ingest_audit_simple(raw: str, filename: str) -> ImportResult:
    profile = SensorProfile(name=f"imported-audit:{filename}")
    notes: list[str] = []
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
        enabled = value.lower() in {"true", "yes", "1", "on"}
        if key == "name":
            profile.name = value
            continue
        if section == "sensors" and key in SENSOR_KEYS:
            setattr(profile, key, enabled)
        if section == "windows_audit" and enabled:
            if key in {"failed_logins", "powershell_logs", "powershell_script", "process_creation", "scheduled_tasks"}:
                target = {
                    "powershell_script": "powershell_logs",
                    "process_creation": "process_cmdline",
                    "scheduled_tasks": "scheduled_task_logs",
                }.get(key, key)
                if target in SENSOR_KEYS:
                    setattr(profile, target, True)
        if section == "cloud_ingest" and enabled and key in SENSOR_KEYS:
            setattr(profile, key, True)
    notes.append("parsed ingest audit yaml (simple mode)")
    return ImportResult(profile=profile, source="ingest audit yaml", notes=notes)


def import_report_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))

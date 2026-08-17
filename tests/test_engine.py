from __future__ import annotations

import unittest
from pathlib import Path
import tempfile

from fracture.engine import (
    SCENARIOS,
    SENSOR_KEYS,
    SensorProfile,
    apply_template,
    diff_profiles,
    export_profile_yaml,
    load_profile,
    load_profile_file,
    load_template_yaml,
    replay_all_scenarios,
    resolve_profile,
    save_profile,
    scan_profile,
    sensor_scenario_coverage_matrix,
    severity_counts,
)


class EngineTests(unittest.TestCase):
    def test_empty_profile_has_fractures(self) -> None:
        result = scan_profile(SensorProfile())
        self.assertGreater(len(result.blind_spots), 0)
        self.assertEqual(result.coverage_percent, 0)

    def test_hospital_template_is_strong(self) -> None:
        result = scan_profile(apply_template("hospital"))
        self.assertGreaterEqual(result.coverage_percent, 90)
        self.assertEqual(len(result.blind_spots), 0)

    def test_cloud_hybrid_has_cloud_sources(self) -> None:
        profile = apply_template("cloud-hybrid")
        self.assertTrue(profile.cloudtrail)
        self.assertTrue(profile.entra_signins)

    def test_template_names_apply(self) -> None:
        profile = apply_template("sysmon-basic")
        self.assertEqual(profile.name, "sysmon-basic")
        self.assertTrue(profile.sysmon)

    def test_yaml_template_loads(self) -> None:
        profile = load_template_yaml("soc-starter")
        self.assertIsNotNone(profile)
        assert profile is not None
        self.assertTrue(profile.sysmon)
        self.assertTrue(profile.edr_alerts)

    def test_scenario_replay_detects_gaps(self) -> None:
        results = replay_all_scenarios(SensorProfile())
        blind = [item for item in results if not item.visible]
        self.assertGreater(len(blind), 0)

    def test_sensor_scenario_matrix_has_stable_dimensions_and_order(self) -> None:
        matrix = sensor_scenario_coverage_matrix(SensorProfile())

        self.assertEqual([row.sensor_key for row in matrix.rows], SENSOR_KEYS)
        self.assertEqual([scenario.id for scenario in matrix.scenarios], [scenario.id for scenario in SCENARIOS])
        for row in matrix.rows:
            self.assertEqual([cell.scenario_id for cell in row.cells], [scenario.id for scenario in SCENARIOS])

    def test_sensor_scenario_matrix_marks_profile_coverage(self) -> None:
        matrix = sensor_scenario_coverage_matrix(SensorProfile(failed_logins=True))
        rows = {row.sensor_key: row for row in matrix.rows}
        failed_login_cells = {cell.scenario_id: cell for cell in rows["failed_logins"].cells}
        vpn_cells = {cell.scenario_id: cell for cell in rows["vpn_auth_logs"].cells}

        self.assertTrue(failed_login_cells["credential-spray"].required)
        self.assertTrue(failed_login_cells["credential-spray"].covered)
        self.assertFalse(failed_login_cells["dns-exfil"].required)
        self.assertFalse(failed_login_cells["dns-exfil"].covered)
        self.assertTrue(vpn_cells["credential-spray"].required)
        self.assertFalse(vpn_cells["credential-spray"].covered)

    def test_severity_counts(self) -> None:
        scan = scan_profile(SensorProfile())
        counts = severity_counts(scan)
        self.assertGreater(counts["critical"], 0)

    def test_profile_roundtrip(self) -> None:
        profile = apply_template("minimal-budget")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profile.json"
            save_profile(profile, path)
            loaded = load_profile(path)
            assert loaded is not None
            self.assertEqual(loaded.name, "minimal-budget")
            self.assertTrue(loaded.powershell_logs)

    def test_profile_yaml_roundtrip(self) -> None:
        profile = apply_template("cloud-hybrid")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profile.yaml"
            export_profile_yaml(profile, path)
            loaded = load_profile_file(path)
            self.assertEqual(loaded.name, "cloud-hybrid")
            self.assertTrue(loaded.guardduty_findings)

    def test_diff_profiles(self) -> None:
        left = apply_template("windows-default")
        right = apply_template("cloud-hybrid")
        rows = diff_profiles(left, right)
        self.assertGreater(len(rows), 0)

    def test_resolve_profile_template(self) -> None:
        profile = resolve_profile(template="soc-starter")
        self.assertEqual(profile.name, "soc-starter")


if __name__ == "__main__":
    unittest.main()

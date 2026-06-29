from __future__ import annotations

import unittest

from fracture.engine import (
    SensorProfile,
    apply_template,
    load_profile,
    load_template_yaml,
    replay_all_scenarios,
    save_profile,
    scan_profile,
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

    def test_severity_counts(self) -> None:
        scan = scan_profile(SensorProfile())
        counts = severity_counts(scan)
        self.assertGreater(counts["critical"], 0)

    def test_profile_roundtrip(self) -> None:
        from pathlib import Path
        import tempfile

        profile = apply_template("minimal-budget")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "profile.json"
            save_profile(profile, path)
            loaded = load_profile(path)
            assert loaded is not None
            self.assertEqual(loaded.name, "minimal-budget")
            self.assertTrue(loaded.powershell_logs)


if __name__ == "__main__":
    unittest.main()

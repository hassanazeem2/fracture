from __future__ import annotations

import unittest
from pathlib import Path

from fracture.engine import apply_template, diff_profiles, scan_profile
from fracture.importers import import_config, merge_profiles


class ImporterTests(unittest.TestCase):
    def test_sysmon_xml_import(self) -> None:
        path = Path("examples/sysmon-minimal.xml")
        result = import_config(path)
        self.assertTrue(result.profile.sysmon)
        self.assertTrue(result.profile.process_cmdline)
        self.assertTrue(result.profile.lsass_monitoring)
        self.assertTrue(result.profile.registry_auditing)

    def test_ingest_audit_import(self) -> None:
        path = Path("examples/ingest-audit.example.yaml")
        result = import_config(path)
        self.assertTrue(result.profile.cloudtrail)
        self.assertTrue(result.profile.powershell_logs)
        self.assertTrue(result.profile.failed_logins)

    def test_merge_profiles(self) -> None:
        base = apply_template("windows-default")
        patch = import_config(Path("examples/sysmon-minimal.xml")).profile
        merged = merge_profiles(base, patch)
        self.assertTrue(merged.failed_logins)
        self.assertTrue(merged.sysmon)

    def test_import_improves_coverage(self) -> None:
        before = scan_profile(apply_template("windows-default"))
        merged = merge_profiles(
            apply_template("windows-default"),
            import_config(Path("examples/sysmon-minimal.xml")).profile,
        )
        after = scan_profile(merged)
        self.assertGreater(after.coverage_percent, before.coverage_percent)

    def test_diff_imported_profiles(self) -> None:
        left = import_config(Path("examples/sysmon-minimal.xml")).profile
        right = import_config(Path("examples/ingest-audit.example.yaml")).profile
        rows = diff_profiles(left, right)
        self.assertGreater(len(rows), 0)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for openEuler DNF & RPM read-only triage tool."""

import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import triage_dnf_rpm as td  # noqa: E402


class TestOpenEulerDnfRpmTriage(unittest.TestCase):
    def test_repo_gpgcheck_duplicate_and_http_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rdir = Path(tmp)
            (rdir / "a.repo").write_text(
                "[OS]\nname=OS\nbaseurl=http://repo.example.org/OS\nenabled=1\ngpgcheck=0\n",
                encoding="utf-8",
            )
            (rdir / "b.repo").write_text(
                "[OS]\nname=Dup\nbaseurl=https://repo.openeuler.org/OS\nenabled=1\ngpgcheck=1\n"
                "[disabled_repo]\nname=Off\nenabled=0\ngpgcheck=0\n",
                encoding="utf-8",
            )
            findings = td.audit_repo_dir(rdir)
            codes = {f.code for f in findings}
            self.assertIn("REPO_GPGCHECK_DISABLED", codes)
            self.assertIn("REPO_PLAINTEXT_HTTP", codes)
            self.assertIn("REPO_DUPLICATE_ID", codes)
            # Disabled repo must not raise gpgcheck alert
            self.assertFalse(any("disabled_repo" in f.target for f in findings))

    def test_rpm_va_distinguishes_binary_tamper_from_config_edit(self) -> None:
        sample = [
            "S.5....T.  c /etc/ssh/sshd_config",
            "S.5....T.    /usr/bin/sudo",
            "missing      /usr/sbin/sshd",
            ".......T.    /usr/share/doc/pkg/README",
        ]
        findings = {f.target: f for f in td.analyze_rpm_va_lines(sample)}
        self.assertEqual(findings["/etc/ssh/sshd_config"].severity, "INFO")
        self.assertEqual(findings["/usr/bin/sudo"].severity, "HIGH")
        self.assertEqual(findings["/usr/bin/sudo"].code, "RPM_BINARY_OR_PERM_CHANGED")
        self.assertEqual(findings["/usr/sbin/sshd"].severity, "HIGH")
        self.assertEqual(findings["/usr/share/doc/pkg/README"].severity, "INFO")

    def test_dnf_log_triage_and_strict_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "dnf.log"
            log.write_text(
                "Error: Failed to download metadata for repo 'update': Cannot download repomd.xml\n"
                "Error: GPG check FAILED\n"
                "Problem: conflicting requests\n",
                encoding="utf-8",
            )
            findings = td.analyze_dnf_log_lines(log.read_text(encoding="utf-8").splitlines())
            codes = {f.code for f in findings}
            self.assertEqual(codes, {"DNF_METADATA_404", "DNF_GPG_FAILURE", "DNF_DEPENDENCY_CONFLICT"})
            self.assertEqual(td.main(["--dnf-log", str(log), "--strict"]), 2)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for openEuler security baseline read-only auditor."""

import json
import os
import tempfile
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_baseline as ab  # noqa: E402


def _write(base: Path, rel: str, content: str, mode: int | None = None) -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    if mode is not None:
        os.chmod(p, mode)
    return p


class TestOpenEulerSecurityBaselineAudit(unittest.TestCase):
    def test_compliant_snapshot_scores_100(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "etc/ssh/sshd_config", "PermitRootLogin no\nPermitEmptyPasswords no\nPasswordAuthentication no\nMaxAuthTries 3\n")
            _write(root, "etc/selinux/config", "SELINUX=enforcing\nSELINUXTYPE=targeted\n")
            _write(root, "etc/firewalld/firewalld.conf", "DefaultZone=public\n")
            _write(root, "etc/login.defs", "PASS_MAX_DAYS 90\nPASS_MIN_LEN 12\n")
            _write(root, "etc/sysctl.d/99-hardening.conf", "net.ipv4.tcp_syncookies = 1\nkernel.randomize_va_space = 2\n")
            _write(root, "etc/passwd", "root:x:0:0::/root:/bin/bash\n", mode=0o644)
            _write(root, "etc/shadow", "redacted\n", mode=0o600)
            _write(root, "etc/sudoers", "root ALL=(ALL) ALL\n", mode=0o440)
            _write(root, "etc/audit/auditd.conf", "max_log_file_action = ROTATE\n")

            report = ab.summarize(ab.audit_root(root))
            self.assertEqual(report["counts"]["FAIL"], 0)
            self.assertEqual(report["counts"]["WARN"], 0)
            self.assertEqual(report["counts"]["PASS"], 12)
            self.assertEqual(report["compliance_score_pct"], 100.0)
            self.assertEqual(ab.main(["--fixture-dir", str(root), "--format", "json", "--strict"]), 0)

    def test_weak_snapshot_flags_failures_and_strict_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "etc/ssh/sshd_config", "PermitRootLogin yes\nPermitEmptyPasswords yes\nMaxAuthTries 10\n")
            _write(root, "etc/selinux/config", "SELINUX=disabled\n")
            _write(root, "etc/firewalld/firewalld.conf", "DefaultZone=trusted\n")
            _write(root, "etc/login.defs", "PASS_MAX_DAYS 99999\nPASS_MIN_LEN 5\n")
            _write(root, "etc/sysctl.conf", "net.ipv4.tcp_syncookies = 0\nkernel.randomize_va_space = 0\n")
            _write(root, "etc/shadow", "redacted\n", mode=0o644)
            _write(root, "etc/audit/auditd.conf", "max_log_file_action = ignore\n")

            results = {r.control_id: r for r in ab.audit_root(root)}
            for cid in ["OE-SSH-01", "OE-SSH-02", "OE-SSH-04", "OE-MAC-01", "OE-FW-01", "OE-PWD-01", "OE-PWD-02", "OE-SYS-01", "OE-SYS-02", "OE-PERM-01", "OE-AUD-01"]:
                self.assertEqual(results[cid].status, "FAIL", f"{cid} should FAIL")
            self.assertEqual(ab.main(["--fixture-dir", str(root), "--strict"]), 2)

    def test_sshd_first_match_wins_and_match_block_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "etc/ssh/sshd_config", "PermitRootLogin no\nMatch User admin\n  PermitRootLogin yes\n")
            results = {r.control_id: r for r in ab.audit_root(root)}
            self.assertEqual(results["OE-SSH-01"].status, "PASS")


if __name__ == "__main__":
    unittest.main()

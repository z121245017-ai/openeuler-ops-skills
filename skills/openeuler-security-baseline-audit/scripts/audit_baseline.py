#!/usr/bin/env python3
"""Read-only security baseline auditor for openEuler hosts and offline snapshots.

Strictly read-only: never modifies files, never restarts services, and never reads
secret contents such as /etc/shadow hashes or SSH private keys.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple


@dataclass
class CheckResult:
    control_id: str
    domain: str
    severity: str
    status: str  # PASS | WARN | FAIL | SKIP
    target: str
    observed: str
    expected: str
    recommendation: str


def _safe_read_lines(path: Path) -> Optional[List[str]]:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        return path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _parse_sshd_config(root: Path) -> Tuple[Dict[str, str], List[str]]:
    """Parse sshd_config and drop-in files using OpenSSH first-match-wins semantics."""
    values: Dict[str, str] = {}
    sources: List[str] = []
    candidates: List[Path] = []
    main_cfg = root / "etc" / "ssh" / "sshd_config"
    if main_cfg.is_file():
        candidates.append(main_cfg)
    dropin_dir = root / "etc" / "ssh" / "sshd_config.d"
    if dropin_dir.is_dir():
        candidates.extend(sorted(p for p in dropin_dir.glob("*.conf") if p.is_file()))

    for cfg in candidates:
        lines = _safe_read_lines(cfg)
        if lines is None:
            continue
        sources.append(str(cfg))
        in_match = False
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            key = parts[0].lower()
            val = parts[1].strip()
            if key == "match":
                in_match = True
                continue
            if in_match:
                continue
            if key not in values:
                values[key] = val
    return values, sources


def _parse_kv_file(path: Path, sep: str = "=") -> Dict[str, str]:
    result: Dict[str, str] = {}
    lines = _safe_read_lines(path)
    if lines is None:
        return result
    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if sep == "=":
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            result[k.strip().lower()] = v.strip().strip("\"'")
        else:
            parts = line.split(None, 1)
            if len(parts) == 2:
                result[parts[0].strip().lower()] = parts[1].strip()
    return result


def _parse_sysctl(root: Path) -> Dict[str, str]:
    """Parse sysctl files using systemd-sysctl last-match-wins semantics."""
    values: Dict[str, str] = {}
    files: List[Path] = []
    sysctl_d = root / "etc" / "sysctl.d"
    if sysctl_d.is_dir():
        files.extend(sorted(p for p in sysctl_d.glob("*.conf") if p.is_file()))
    main_sysctl = root / "etc" / "sysctl.conf"
    if main_sysctl.is_file():
        files.append(main_sysctl)
    for f in files:
        values.update(_parse_kv_file(f, sep="="))
    return values


def _check_int(raw: Optional[str]) -> Optional[int]:
    if raw is None:
        return None
    try:
        return int(raw.strip())
    except ValueError:
        return None


def audit_root(root: Path, check_perms: bool = True) -> List[CheckResult]:
    results: List[CheckResult] = []
    sshd, sshd_sources = _parse_sshd_config(root)
    sshd_target = "/etc/ssh/sshd_config"

    if not sshd_sources:
        for cid, sev, exp in [
            ("OE-SSH-01", "high", "PermitRootLogin no"),
            ("OE-SSH-02", "high", "PermitEmptyPasswords no"),
            ("OE-SSH-03", "medium", "PasswordAuthentication no"),
            ("OE-SSH-04", "medium", "MaxAuthTries <= 4"),
        ]:
            results.append(CheckResult(cid, "SSH", sev, "SKIP", sshd_target, "file not found", exp, "确认目标主机是否安装 openssh-server 或提供完整快照"))
    else:
        prl = sshd.get("permitrootlogin", "prohibit-password").lower()
        if prl == "no":
            st = "PASS"
        elif prl in ("prohibit-password", "without-password", "forced-commands-only"):
            st = "WARN"
        else:
            st = "FAIL"
        results.append(CheckResult("OE-SSH-01", "SSH", "high", st, sshd_target, f"PermitRootLogin={prl}", "PermitRootLogin no", "在人工确认普通 sudo 运维账号可用后，设置 PermitRootLogin no 并用 sshd -t 校验"))

        pep = sshd.get("permitemptypasswords", "no").lower()
        results.append(CheckResult("OE-SSH-02", "SSH", "high", "PASS" if pep == "no" else "FAIL", sshd_target, f"PermitEmptyPasswords={pep}", "PermitEmptyPasswords no", "显式设置 PermitEmptyPasswords no 禁止空密码登录"))

        pa = sshd.get("passwordauthentication", "yes").lower()
        results.append(CheckResult("OE-SSH-03", "SSH", "medium", "PASS" if pa == "no" else "WARN", sshd_target, f"PasswordAuthentication={pa}", "PasswordAuthentication no", "优先切换为 SSH 密钥登录，确认密钥可用后再关闭 PasswordAuthentication"))

        mat = _check_int(sshd.get("maxauthtries"))
        if mat is None:
            results.append(CheckResult("OE-SSH-04", "SSH", "medium", "WARN", sshd_target, "MaxAuthTries=default(6)", "MaxAuthTries <= 4", "显式设置 MaxAuthTries 4 降低单连接暴力破解窗口"))
        elif 1 <= mat <= 4:
            results.append(CheckResult("OE-SSH-04", "SSH", "medium", "PASS", sshd_target, f"MaxAuthTries={mat}", "MaxAuthTries <= 4", "符合基线"))
        else:
            results.append(CheckResult("OE-SSH-04", "SSH", "medium", "FAIL", sshd_target, f"MaxAuthTries={mat}", "MaxAuthTries <= 4", "将 MaxAuthTries 调整至 3 或 4"))

    # SELinux
    selinux_path = root / "etc" / "selinux" / "config"
    selinux_kv = _parse_kv_file(selinux_path, sep="=")
    if not selinux_path.is_file():
        results.append(CheckResult("OE-MAC-01", "SELinux", "high", "SKIP", "/etc/selinux/config", "file not found", "SELINUX=enforcing", "检查系统是否包含 selinux-policy 配置"))
    else:
        mode = selinux_kv.get("selinux", "unset").lower()
        st = "PASS" if mode == "enforcing" else ("WARN" if mode == "permissive" else "FAIL")
        results.append(CheckResult("OE-MAC-01", "SELinux", "high", st, "/etc/selinux/config", f"SELINUX={mode}", "SELINUX=enforcing", "先在 permissive 模式下排查 AVC 拒绝日志，确认无误后切回 enforcing"))

    # firewalld
    fw_path = root / "etc" / "firewalld" / "firewalld.conf"
    fw_kv = _parse_kv_file(fw_path, sep="=")
    if not fw_path.is_file():
        results.append(CheckResult("OE-FW-01", "firewalld", "high", "SKIP", "/etc/firewalld/firewalld.conf", "file not found", "DefaultZone != trusted", "确认主机是否启用 firewalld 或由上游安全组统一托管"))
    else:
        zone = fw_kv.get("defaultzone", "unset").lower()
        st = "FAIL" if zone in ("trusted", "unset", "") else "PASS"
        results.append(CheckResult("OE-FW-01", "firewalld", "high", st, "/etc/firewalld/firewalld.conf", f"DefaultZone={zone}", "DefaultZone=public/drop/dmz (not trusted)", "将 DefaultZone 设为最小暴露区域（如 public）并按需仅放行必需端口"))

    # login.defs
    ld_path = root / "etc" / "login.defs"
    ld_kv = _parse_kv_file(ld_path, sep="ws")
    if not ld_path.is_file():
        results.append(CheckResult("OE-PWD-01", "Account", "medium", "SKIP", "/etc/login.defs", "file not found", "PASS_MAX_DAYS <= 90", "提供 /etc/login.defs"))
        results.append(CheckResult("OE-PWD-02", "Account", "medium", "SKIP", "/etc/login.defs", "file not found", "PASS_MIN_LEN >= 8", "提供 /etc/login.defs"))
    else:
        max_days = _check_int(ld_kv.get("pass_max_days"))
        if max_days is not None and 1 <= max_days <= 90:
            st = "PASS"
        else:
            st = "FAIL"
        results.append(CheckResult("OE-PWD-01", "Account", "medium", st, "/etc/login.defs", f"PASS_MAX_DAYS={ld_kv.get('pass_max_days', 'unset')}", "1 <= PASS_MAX_DAYS <= 90", "在 /etc/login.defs 中设置 PASS_MAX_DAYS 90"))

        min_len = _check_int(ld_kv.get("pass_min_len"))
        st_len = "PASS" if (min_len is not None and min_len >= 8) else "FAIL"
        results.append(CheckResult("OE-PWD-02", "Account", "medium", st_len, "/etc/login.defs", f"PASS_MIN_LEN={ld_kv.get('pass_min_len', 'unset')}", "PASS_MIN_LEN >= 8", "在 /etc/login.defs 中设置 PASS_MIN_LEN 8（建议 12）并配合 pam_pwquality"))

    # sysctl
    sysctls = _parse_sysctl(root)
    if not sysctls:
        results.append(CheckResult("OE-SYS-01", "Sysctl", "medium", "SKIP", "/etc/sysctl.conf", "no sysctl config found", "net.ipv4.tcp_syncookies = 1", "在 /etc/sysctl.d/99-hardening.conf 显式固化网络内核参数"))
        results.append(CheckResult("OE-SYS-02", "Sysctl", "high", "SKIP", "/etc/sysctl.conf", "no sysctl config found", "kernel.randomize_va_space = 2", "在 /etc/sysctl.d/99-hardening.conf 显式设置 kernel.randomize_va_space = 2"))
    else:
        syn = sysctls.get("net.ipv4.tcp_syncookies", "unset")
        results.append(CheckResult("OE-SYS-01", "Sysctl", "medium", "PASS" if syn == "1" else "FAIL", "/etc/sysctl.d/*.conf", f"net.ipv4.tcp_syncookies={syn}", "net.ipv4.tcp_syncookies = 1", "设置 net.ipv4.tcp_syncookies = 1 以缓解 SYN Flood"))
        aslr = sysctls.get("kernel.randomize_va_space", "unset")
        results.append(CheckResult("OE-SYS-02", "Sysctl", "high", "PASS" if aslr == "2" else "FAIL", "/etc/sysctl.d/*.conf", f"kernel.randomize_va_space={aslr}", "kernel.randomize_va_space = 2", "设置 kernel.randomize_va_space = 2 启用完整 ASLR"))

    # File metadata permissions (stat only — NEVER reads contents)
    if check_perms:
        perm_specs = [
            (root / "etc" / "passwd", 0o644, "passwd <= 0644"),
            (root / "etc" / "shadow", 0o600, "shadow <= 0600 (group/other 0)"),
            (root / "etc" / "sudoers", 0o440, "sudoers <= 0440"),
        ]
        issues: List[str] = []
        checked_any = False
        for p, max_bits, label in perm_specs:
            if not p.exists() or p.is_symlink():
                continue
            checked_any = True
            mode = stat.S_IMODE(os.lstat(p).st_mode)
            disallowed = mode & (~max_bits & 0o777)
            if disallowed:
                issues.append(f"{p.name}={oct(mode)} (expect {label})")
        if not checked_any:
            results.append(CheckResult("OE-PERM-01", "Permissions", "high", "SKIP", "/etc/{passwd,shadow,sudoers}", "files not present in snapshot", "passwd<=0644, shadow<=0600, sudoers<=0440", "在目标主机检查关键账户与 sudoers 权限位"))
        elif not issues:
            results.append(CheckResult("OE-PERM-01", "Permissions", "high", "PASS", "/etc/{passwd,shadow,sudoers}", "all present files within bounds", "passwd<=0644, shadow<=0600, sudoers<=0440", "符合基线"))
        else:
            results.append(CheckResult("OE-PERM-01", "Permissions", "high", "FAIL", "/etc/{passwd,shadow,sudoers}", "; ".join(issues), "passwd<=0644, shadow<=0600, sudoers<=0440", "人工核实后收紧过宽文件权限（例如 chmod 0600 /etc/shadow, chmod 0440 /etc/sudoers）"))

    # auditd
    audit_path = root / "etc" / "audit" / "auditd.conf"
    if not audit_path.is_file():
        results.append(CheckResult("OE-AUD-01", "Audit", "medium", "SKIP", "/etc/audit/auditd.conf", "file not found", "max_log_file_action != ignore", "确认 auditd 软件包是否已安装并配置日志轮转策略"))
    else:
        aud_kv = _parse_kv_file(audit_path, sep="=")
        action = aud_kv.get("max_log_file_action", "unset").lower()
        st = "PASS" if action in ("rotate", "keep_logs", "syslog", "suspend", "halt") else "FAIL"
        results.append(CheckResult("OE-AUD-01", "Audit", "medium", st, "/etc/audit/auditd.conf", f"max_log_file_action={action}", "rotate | keep_logs | syslog", "设置 max_log_file_action = ROTATE 防止审计日志静默丢弃"))

    return results


def summarize(results: List[CheckResult]) -> Dict[str, object]:
    counts = {"PASS": 0, "WARN": 0, "FAIL": 0, "SKIP": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    evaluated = counts["PASS"] + counts["WARN"] + counts["FAIL"]
    score = round((counts["PASS"] / evaluated) * 100, 1) if evaluated else 0.0
    return {
        "counts": counts,
        "evaluated": evaluated,
        "compliance_score_pct": score,
        "results": [asdict(r) for r in results],
    }


def render_markdown(report: Dict[str, object], target_root: str) -> str:
    c = report["counts"]
    lines = [
        f"# openEuler 安全基线只读审计报告 (`{target_root}`)",
        "",
        f"- **合规划分**：`{report['compliance_score_pct']}%`（PASS={c['PASS']} / WARN={c['WARN']} / FAIL={c['FAIL']} / SKIP={c['SKIP']}）",
        "- **执行模式**：严格只读（未修改任何系统文件，未读取密码哈希或私钥明文）",
        "",
        "| 控制点 | 领域 | 级别 | 状态 | 当前观测 | 基线期望 | 人工建议 |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in report["results"]:
        lines.append(
            f"| `{r['control_id']}` | {r['domain']} | {r['severity']} | **{r['status']}** | `{r['observed']}` | `{r['expected']}` | {r['recommendation']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only openEuler security baseline auditor.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--root", default="/", help="Target root path (default: /)")
    group.add_argument("--fixture-dir", help="Offline snapshot root directory")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--strict", action="store_true", help="Exit 2 if any FAIL control exists")
    args = parser.parse_args(argv)

    target = Path(args.fixture_dir if args.fixture_dir else args.root)
    if not target.is_dir():
        print(f"Error: target directory does not exist: {target}", file=sys.stderr)
        return 1

    results = audit_root(target)
    report = summarize(results)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report, str(target)))

    if args.strict and report["counts"]["FAIL"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

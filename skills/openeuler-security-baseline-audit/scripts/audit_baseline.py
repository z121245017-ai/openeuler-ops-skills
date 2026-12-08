#!/usr/bin/env python3
"""Read-only offline configuration snapshot baseline auditor for openEuler.

Strictly read-only and offline-only: requires an explicit exported snapshot
directory (--snapshot-dir), never inspects live host root paths, never modifies
files, never spawns subprocesses, and never reads credential files.
"""

from __future__ import annotations

import argparse
import json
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


def _parse_sshd_config(snapshot: Path) -> Tuple[Dict[str, str], List[str]]:
    """Parse exported sshd_config and drop-in files using OpenSSH first-match-wins semantics."""
    values: Dict[str, str] = {}
    sources: List[str] = []
    candidates: List[Path] = []
    main_cfg = snapshot / "etc" / "ssh" / "sshd_config"
    if main_cfg.is_file():
        candidates.append(main_cfg)
    dropin_dir = snapshot / "etc" / "ssh" / "sshd_config.d"
    if dropin_dir.is_dir():
        candidates.extend(sorted(p for p in dropin_dir.glob("*.conf") if p.is_file()))

    for cfg in candidates:
        lines = _safe_read_lines(cfg)
        if lines is None:
            continue
        sources.append(cfg.name)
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


def _parse_sysctl(snapshot: Path) -> Dict[str, str]:
    """Parse exported sysctl files using systemd-sysctl last-match-wins semantics."""
    values: Dict[str, str] = {}
    files: List[Path] = []
    sysctl_d = snapshot / "etc" / "sysctl.d"
    if sysctl_d.is_dir():
        files.extend(sorted(p for p in sysctl_d.glob("*.conf") if p.is_file()))
    main_sysctl = snapshot / "etc" / "sysctl.conf"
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


def audit_snapshot(snapshot: Path) -> List[CheckResult]:
    results: List[CheckResult] = []
    sshd, sshd_sources = _parse_sshd_config(snapshot)
    sshd_target = "etc/ssh/sshd_config"

    if not sshd_sources:
        for cid, sev, exp in [
            ("OE-SSH-01", "high", "PermitRootLogin no"),
            ("OE-SSH-02", "high", "PermitEmptyPasswords no"),
            ("OE-SSH-03", "medium", "PasswordAuthentication no"),
            ("OE-SSH-04", "medium", "MaxAuthTries <= 4"),
        ]:
            results.append(CheckResult(cid, "SSH", sev, "SKIP", sshd_target, "file not found", exp, "确认导出快照是否包含 SSH 服务配置文件"))
    else:
        prl = sshd.get("permitrootlogin", "prohibit-password").lower()
        if prl == "no":
            st = "PASS"
        elif prl in ("prohibit-password", "without-password", "forced-commands-only"):
            st = "WARN"
        else:
            st = "FAIL"
        results.append(CheckResult("OE-SSH-01", "SSH", "high", st, sshd_target, f"PermitRootLogin={prl}", "PermitRootLogin no", "在人工确认普通运维账号可用后，配置 PermitRootLogin no 并校验语法"))

        pep = sshd.get("permitemptypasswords", "no").lower()
        results.append(CheckResult("OE-SSH-02", "SSH", "high", "PASS" if pep == "no" else "FAIL", sshd_target, f"PermitEmptyPasswords={pep}", "PermitEmptyPasswords no", "显式配置 PermitEmptyPasswords no 禁止空口令登录"))

        pa = sshd.get("passwordauthentication", "yes").lower()
        results.append(CheckResult("OE-SSH-03", "SSH", "medium", "PASS" if pa == "no" else "WARN", sshd_target, f"PasswordAuthentication={pa}", "PasswordAuthentication no", "确认密钥登录通道可用后关闭 PasswordAuthentication"))

        mat = _check_int(sshd.get("maxauthtries"))
        if mat is None:
            results.append(CheckResult("OE-SSH-04", "SSH", "medium", "WARN", sshd_target, "MaxAuthTries=default(6)", "MaxAuthTries <= 4", "显式设置 MaxAuthTries 4 降低单连接认证尝试上限"))
        elif 1 <= mat <= 4:
            results.append(CheckResult("OE-SSH-04", "SSH", "medium", "PASS", sshd_target, f"MaxAuthTries={mat}", "MaxAuthTries <= 4", "符合基线"))
        else:
            results.append(CheckResult("OE-SSH-04", "SSH", "medium", "FAIL", sshd_target, f"MaxAuthTries={mat}", "MaxAuthTries <= 4", "将 MaxAuthTries 调整至 3 或 4"))

    # SELinux
    selinux_path = snapshot / "etc" / "selinux" / "config"
    selinux_kv = _parse_kv_file(selinux_path, sep="=")
    if not selinux_path.is_file():
        results.append(CheckResult("OE-MAC-01", "SELinux", "high", "SKIP", "etc/selinux/config", "file not found", "SELINUX=enforcing", "检查导出快照是否包含 SELinux 配置文件"))
    else:
        mode = selinux_kv.get("selinux", "unset").lower()
        st = "PASS" if mode == "enforcing" else ("WARN" if mode == "permissive" else "FAIL")
        results.append(CheckResult("OE-MAC-01", "SELinux", "high", st, "etc/selinux/config", f"SELINUX={mode}", "SELINUX=enforcing", "先在 permissive 模式下排查策略日志，确认无误后切回 enforcing"))

    # firewalld
    fw_path = snapshot / "etc" / "firewalld" / "firewalld.conf"
    fw_kv = _parse_kv_file(fw_path, sep="=")
    if not fw_path.is_file():
        results.append(CheckResult("OE-FW-01", "firewalld", "high", "SKIP", "etc/firewalld/firewalld.conf", "file not found", "DefaultZone != trusted", "确认环境是否启用 firewalld 或由上游安全组托管"))
    else:
        zone = fw_kv.get("defaultzone", "unset").lower()
        st = "FAIL" if zone in ("trusted", "unset", "") else "PASS"
        results.append(CheckResult("OE-FW-01", "firewalld", "high", st, "etc/firewalld/firewalld.conf", f"DefaultZone={zone}", "DefaultZone=public/drop/dmz (not trusted)", "将 DefaultZone 设为最小暴露区域（如 public）并按需放行必需端口"))

    # login.defs
    ld_path = snapshot / "etc" / "login.defs"
    ld_kv = _parse_kv_file(ld_path, sep="ws")
    if not ld_path.is_file():
        results.append(CheckResult("OE-PWD-01", "Account", "medium", "SKIP", "etc/login.defs", "file not found", "PASS_MAX_DAYS <= 90", "在快照中包含 login.defs 配置"))
        results.append(CheckResult("OE-PWD-02", "Account", "medium", "SKIP", "etc/login.defs", "file not found", "PASS_MIN_LEN >= 8", "在快照中包含 login.defs 配置"))
    else:
        max_days = _check_int(ld_kv.get("pass_max_days"))
        st = "PASS" if (max_days is not None and 1 <= max_days <= 90) else "FAIL"
        results.append(CheckResult("OE-PWD-01", "Account", "medium", st, "etc/login.defs", f"PASS_MAX_DAYS={ld_kv.get('pass_max_days', 'unset')}", "1 <= PASS_MAX_DAYS <= 90", "设置 PASS_MAX_DAYS 90"))

        min_len = _check_int(ld_kv.get("pass_min_len"))
        st_len = "PASS" if (min_len is not None and min_len >= 8) else "FAIL"
        results.append(CheckResult("OE-PWD-02", "Account", "medium", st_len, "etc/login.defs", f"PASS_MIN_LEN={ld_kv.get('pass_min_len', 'unset')}", "PASS_MIN_LEN >= 8", "设置 PASS_MIN_LEN 8（建议 12）并配合复杂度策略"))

    # sysctl
    sysctls = _parse_sysctl(snapshot)
    if not sysctls:
        results.append(CheckResult("OE-SYS-01", "Sysctl", "medium", "SKIP", "etc/sysctl.conf", "no sysctl config found", "net.ipv4.tcp_syncookies = 1", "在 sysctl.d/99-hardening.conf 显式固化网络内核参数"))
        results.append(CheckResult("OE-SYS-02", "Sysctl", "high", "SKIP", "etc/sysctl.conf", "no sysctl config found", "kernel.randomize_va_space = 2", "在 sysctl.d/99-hardening.conf 显式设置 kernel.randomize_va_space = 2"))
        results.append(CheckResult("OE-SYS-03", "Sysctl", "medium", "SKIP", "etc/sysctl.conf", "no sysctl config found", "net.ipv4.conf.all.accept_redirects = 0", "在 sysctl.d/99-hardening.conf 显式禁用 ICMP 重定向"))
    else:
        syn = sysctls.get("net.ipv4.tcp_syncookies", "unset")
        results.append(CheckResult("OE-SYS-01", "Sysctl", "medium", "PASS" if syn == "1" else "FAIL", "etc/sysctl.d/*.conf", f"net.ipv4.tcp_syncookies={syn}", "net.ipv4.tcp_syncookies = 1", "设置 net.ipv4.tcp_syncookies = 1 缓解 SYN Flood"))
        aslr = sysctls.get("kernel.randomize_va_space", "unset")
        results.append(CheckResult("OE-SYS-02", "Sysctl", "high", "PASS" if aslr == "2" else "FAIL", "etc/sysctl.d/*.conf", f"kernel.randomize_va_space={aslr}", "kernel.randomize_va_space = 2", "设置 kernel.randomize_va_space = 2 启用完整 ASLR"))
        redir = sysctls.get("net.ipv4.conf.all.accept_redirects", "unset")
        results.append(CheckResult("OE-SYS-03", "Sysctl", "medium", "PASS" if redir == "0" else "FAIL", "etc/sysctl.d/*.conf", f"net.ipv4.conf.all.accept_redirects={redir}", "net.ipv4.conf.all.accept_redirects = 0", "设置 net.ipv4.conf.all.accept_redirects = 0 禁用 ICMP 重定向"))

    # auditd
    audit_path = snapshot / "etc" / "audit" / "auditd.conf"
    if not audit_path.is_file():
        results.append(CheckResult("OE-AUD-01", "Audit", "medium", "SKIP", "etc/audit/auditd.conf", "file not found", "max_log_file_action != ignore", "确认环境是否安装 auditd 并配置日志轮转策略"))
    else:
        aud_kv = _parse_kv_file(audit_path, sep="=")
        action = aud_kv.get("max_log_file_action", "unset").lower()
        st = "PASS" if action in ("rotate", "keep_logs", "syslog", "suspend", "halt") else "FAIL"
        results.append(CheckResult("OE-AUD-01", "Audit", "medium", st, "etc/audit/auditd.conf", f"max_log_file_action={action}", "rotate | keep_logs | syslog", "设置 max_log_file_action = ROTATE 防止日志静默丢弃"))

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


def render_markdown(report: Dict[str, object], snapshot_label: str) -> str:
    c = report["counts"]
    lines = [
        f"# openEuler 离线配置快照安全基线只读审计报告 (`{snapshot_label}`)",
        "",
        f"- **合规划分**：`{report['compliance_score_pct']}%`（PASS={c['PASS']} / WARN={c['WARN']} / FAIL={c['FAIL']} / SKIP={c['SKIP']}）",
        "- **执行模式**：严格离线只读（仅分析导出配置快照，不触碰系统文件与敏感凭据）",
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
    parser = argparse.ArgumentParser(description="Read-only offline openEuler configuration snapshot baseline auditor.")
    parser.add_argument("--snapshot-dir", required=True, help="Exported offline configuration snapshot directory")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--strict", action="store_true", help="Exit 2 if any FAIL control exists")
    args = parser.parse_args(argv)

    target = Path(args.snapshot_dir).resolve()
    if not target.is_dir() or str(target) == "/":
        print(f"Error: please provide a valid non-root offline snapshot directory: {target}", file=sys.stderr)
        return 1

    results = audit_snapshot(target)
    report = summarize(results)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report, target.name))

    if args.strict and report["counts"]["FAIL"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

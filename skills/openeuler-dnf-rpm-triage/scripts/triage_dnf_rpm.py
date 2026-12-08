#!/usr/bin/env python3
"""Read-only openEuler DNF repository, log, and rpm -Va integrity triage tool."""

from __future__ import annotations

import argparse
import configparser
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional


@dataclass
class Finding:
    category: str   # repo | rpm_verify | dnf_log
    severity: str   # HIGH | MEDIUM | INFO
    code: str
    target: str
    detail: str
    suggestion: str


HIGH_RISK_RPM_FLAGS = set("SM5DLUGP")
RPM_VA_RE = re.compile(
    r"^(?P<flags>(?:missing|[.SM5DLUGTP?]{9}))\s+(?:(?P<ftype>[cdglr])\s+)?(?P<path>/\S.*)$"
)


def audit_repo_dir(repo_dir: Path) -> List[Finding]:
    findings: List[Finding] = []
    seen_sections: Dict[str, str] = {}
    for repo_file in sorted(repo_dir.glob("*.repo")):
        if not repo_file.is_file() or repo_file.is_symlink():
            continue
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            cp.read(repo_file, encoding="utf-8")
        except (OSError, configparser.Error) as exc:
            findings.append(
                Finding("repo", "MEDIUM", "REPO_PARSE_ERROR", str(repo_file), str(exc), "人工检查 .repo INI 语法并修复格式错误")
            )
            continue

        for section in cp.sections():
            if section in seen_sections:
                findings.append(
                    Finding(
                        "repo",
                        "MEDIUM",
                        "REPO_DUPLICATE_ID",
                        f"{repo_file.name}:[{section}]",
                        f"Duplicate repo id already defined in {seen_sections[section]}",
                        "保留单一权威仓库定义，禁用或移除重复段落",
                    )
                )
            else:
                seen_sections[section] = repo_file.name

            enabled = cp.get(section, "enabled", fallback="1").strip().lower() not in ("0", "false", "no")
            if not enabled:
                continue

            gpgcheck = cp.get(section, "gpgcheck", fallback="").strip().lower()
            if gpgcheck in ("0", "false", "no", ""):
                findings.append(
                    Finding(
                        "repo",
                        "HIGH",
                        "REPO_GPGCHECK_DISABLED",
                        f"{repo_file.name}:[{section}]",
                        f"Enabled repo has gpgcheck={gpgcheck or 'unset'}",
                        "启用 gpgcheck=1 并配置官方 gpgkey 路径以防包篡改",
                    )
                )

            baseurl = cp.get(section, "baseurl", fallback="").strip()
            metalink = cp.get(section, "metalink", fallback="").strip()
            mirrorlist = cp.get(section, "mirrorlist", fallback="").strip()
            if not any((baseurl, metalink, mirrorlist)):
                findings.append(
                    Finding(
                        "repo",
                        "MEDIUM",
                        "REPO_NO_ENDPOINT",
                        f"{repo_file.name}:[{section}]",
                        "Enabled repo defines neither baseurl, metalink, nor mirrorlist",
                        "补充有效的 openEuler 官方镜像 baseurl 或 metalink",
                    )
                )
            for label, val in (("baseurl", baseurl), ("metalink", metalink), ("mirrorlist", mirrorlist)):
                if val.lower().startswith("http://"):
                    findings.append(
                        Finding(
                            "repo",
                            "MEDIUM",
                            "REPO_PLAINTEXT_HTTP",
                            f"{repo_file.name}:[{section}]",
                            f"{label} uses plaintext HTTP ({val[:80]})",
                            "优先切换至 https:// 镜像源并确保 gpgcheck=1",
                        )
                    )
    return findings


def analyze_rpm_va_lines(lines: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        m = RPM_VA_RE.match(line)
        if not m:
            continue
        flags = m.group("flags")
        ftype = m.group("ftype") or ""
        fpath = m.group("path").strip()

        if flags == "missing":
            sev = "INFO" if ftype in ("c", "d", "g") else "HIGH"
            findings.append(
                Finding(
                    "rpm_verify",
                    sev,
                    "RPM_FILE_MISSING",
                    fpath,
                    f"Missing packaged file (type={ftype or 'regular'})",
                    "用 rpm -qf 核对归属软件包，确认是否为误删或异常缺失",
                )
            )
            continue

        changed = [ch for ch in flags if ch in HIGH_RISK_RPM_FLAGS]
        if changed:
            if ftype in ("c", "d", "g", "l", "r"):
                findings.append(
                    Finding(
                        "rpm_verify",
                        "INFO",
                        "RPM_CONFIG_OR_DOC_MODIFIED",
                        fpath,
                        f"Expected config/doc change flags={flags} type={ftype}",
                        "确认属于已登记的运维配置变更即可",
                    )
                )
            else:
                findings.append(
                    Finding(
                        "rpm_verify",
                        "HIGH",
                        "RPM_BINARY_OR_PERM_CHANGED",
                        fpath,
                        f"Non-config packaged file modified: flags={flags} ({','.join(changed)})",
                        "高优排查是否被非预期替换/篡改，使用 rpm -qf 溯源并在核验后重装受影响包",
                    )
                )
        elif "T" in flags:
            findings.append(
                Finding(
                    "rpm_verify",
                    "INFO",
                    "RPM_MTIME_ONLY",
                    fpath,
                    f"Timestamp-only difference: flags={flags}",
                    "仅修改时间变化，结合变更记录复核即可",
                )
            )
    return findings


DNF_PATTERNS = [
    (
        re.compile(r"Cannot download repomd\.xml|Status code:\s*404|Failed to download metadata", re.I),
        "MEDIUM",
        "DNF_METADATA_404",
        "检查 /etc/yum.repos.d/*.repo 中的版本号、架构变量与镜像站路径是否有效",
    ),
    (
        re.compile(r"GPG check FAILED|Public key for .* is not installed|NOKEY", re.I),
        "HIGH",
        "DNF_GPG_FAILURE",
        "校验 GPG 公钥来源与包完整性，严禁直接用 --nogpgcheck 绕过验签",
    ),
    (
        re.compile(r"conflicting requests|nothing provides|Problem:\s+cannot install", re.I),
        "MEDIUM",
        "DNF_DEPENDENCY_CONFLICT",
        "核对是否漏启 everything/update/EPOL 仓库，或存在跨大版本混装包",
    ),
    (
        re.compile(r"Could not resolve host|Operation too slow|Connection timed out", re.I),
        "MEDIUM",
        "DNF_NETWORK_ERROR",
        "检查主机 DNS 解析、代理配置与出口防火墙规则",
    ),
]


def analyze_dnf_log_lines(lines: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    seen_codes = set()
    for idx, raw in enumerate(lines, 1):
        for pat, sev, code, suggestion in DNF_PATTERNS:
            if code in seen_codes:
                continue
            if pat.search(raw):
                seen_codes.add(code)
                findings.append(
                    Finding("dnf_log", sev, code, f"log:L{idx}", raw.strip()[:180], suggestion)
                )
    return findings


def summarize(findings: List[Finding]) -> Dict[str, object]:
    counts = {"HIGH": 0, "MEDIUM": 0, "INFO": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {"counts": counts, "total": len(findings), "findings": [asdict(f) for f in findings]}


def render_markdown(report: Dict[str, object]) -> str:
    c = report["counts"]
    lines = [
        "# openEuler DNF / RPM 只读排障报告",
        "",
        f"- **统计**：HIGH={c['HIGH']} / MEDIUM={c['MEDIUM']} / INFO={c['INFO']}（共 {report['total']} 项）",
        "- **执行模式**：严格只读（未修改软件源或执行任何包安装/回滚操作）",
        "",
        "| 级别 | 分类 | 代码 | 目标 | 详情 | 人工建议 |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for f in report["findings"]:
        lines.append(
            f"| **{f['severity']}** | `{f['category']}` | `{f['code']}` | `{f['target']}` | {f['detail']} | {f['suggestion']} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only openEuler DNF repo, log, and rpm -Va triage.")
    parser.add_argument("--repo-dir", help="Directory containing *.repo files")
    parser.add_argument("--rpm-va-file", help="Path to saved `rpm -Va` output")
    parser.add_argument("--dnf-log", help="Path to saved dnf error log")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--strict", action="store_true", help="Exit 2 if any HIGH finding exists")
    args = parser.parse_args(argv)

    findings: List[Finding] = []
    if args.repo_dir:
        p = Path(args.repo_dir)
        if not p.is_dir():
            print(f"Error: repo-dir not found: {p}", file=sys.stderr)
            return 1
        findings.extend(audit_repo_dir(p))
    if args.rpm_va_file:
        p = Path(args.rpm_va_file)
        if not p.is_file():
            print(f"Error: rpm-va-file not found: {p}", file=sys.stderr)
            return 1
        findings.extend(analyze_rpm_va_lines(p.read_text(encoding="utf-8", errors="replace").splitlines()))
    if args.dnf_log:
        p = Path(args.dnf_log)
        if not p.is_file():
            print(f"Error: dnf-log not found: {p}", file=sys.stderr)
            return 1
        findings.extend(analyze_dnf_log_lines(p.read_text(encoding="utf-8", errors="replace").splitlines()))

    report = summarize(findings)
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report))

    if args.strict and report["counts"]["HIGH"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

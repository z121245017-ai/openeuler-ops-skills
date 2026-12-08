#!/usr/bin/env python3
"""Offline static QA linter for openEuler RPM .spec files (pure stdlib, read-only)."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set


@dataclass
class SpecIssue:
    severity: str  # ERROR | WARN
    code: str
    line: int
    message: str
    suggestion: str


REQUIRED_TAGS = ("Name", "Version", "Release", "Summary", "License")
DISALLOWED_LICENSES = ("SSPL", "BSL-1.1", "CC-BY-NC", "WTFPL", "JSON")
LEGACY_LICENSE_MAP = {
    "ASL 2.0": "Apache-2.0",
    "GPLv2+": "GPL-2.0-or-later",
    "GPLv2": "GPL-2.0-only",
    "GPLv3+": "GPL-3.0-or-later",
    "LGPLv2+": "LGPL-2.1-or-later",
    "LGPLv2.1+": "LGPL-2.1-or-later",
    "BSD": "BSD-3-Clause (verify exact SPDX clause in upstream COPYING)",
}

SECTION_RE = re.compile(r"^%([a-zA-Z0-9_]+)\b")
TAG_RE = re.compile(r"^(?P<tag>[A-Za-z][A-Za-z0-9_-]*)\s*:\s*(?P<val>.*)$")
PATCH_DECL_RE = re.compile(r"^Patch(?P<num>\d+)\s*:\s*(?P<val>\S+)", re.I)
PATCH_APPLY_RE = re.compile(r"%patch(?:(?P<old>\d+)|\s+-P\s*(?P<new>\d+)|\s+(?P<pos>\d+))")
NETWORK_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:curl|wget|git\s+clone|pip3?\s+install|npm\s+install|go\s+get|cargo\s+fetch)\b"
)
CHANGELOG_HEADER_RE = re.compile(
    r"^\*\s+(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{4}\s+.+<[^>]+>"
)
HARDCODED_PATH_RE = re.compile(r"(?:^|\s)(/usr/bin/|/usr/sbin/|/usr/lib64/|/usr/lib/|/etc/)")


def lint_spec_lines(lines: List[str]) -> List[SpecIssue]:
    issues: List[SpecIssue] = []
    section = "header"
    seen_tags: Dict[str, tuple[int, str]] = {}
    declared_patches: Dict[str, int] = {}
    applied_patches: Set[str] = set()
    uses_autosetup = False
    changelog_seen = False
    changelog_header_checked = False

    for lineno, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue

        sec_m = SECTION_RE.match(stripped)
        if sec_m and sec_m.group(1).lower() in (
            "description", "prep", "build", "install", "check", "files", "changelog",
            "package", "pre", "post", "preun", "postun", "generate_buildrequires",
        ):
            section = sec_m.group(1).lower()
            if section == "changelog":
                changelog_seen = True
            continue

        if section == "header":
            pm = PATCH_DECL_RE.match(stripped)
            if pm:
                declared_patches[pm.group("num")] = lineno
            tm = TAG_RE.match(stripped)
            if tm:
                tag_key = tm.group("tag")
                val = tm.group("val").strip()
                if tag_key in REQUIRED_TAGS and tag_key not in seen_tags and val:
                    seen_tags[tag_key] = (lineno, val)

        if section in ("prep", "build", "install", "check"):
            if "%autosetup" in stripped or "%autopatch" in stripped:
                uses_autosetup = True
            for am in PATCH_APPLY_RE.finditer(stripped):
                num = am.group("old") or am.group("new") or am.group("pos")
                if num:
                    applied_patches.add(num)
            if NETWORK_CMD_RE.search(stripped):
                issues.append(
                    SpecIssue(
                        "ERROR",
                        "SPEC_BUILD_NETWORK_CALL",
                        lineno,
                        f"Network download command inside %{section}: {stripped[:120]}",
                        "将外部源码/依赖打包为离线 SourceN，禁止在 RPM 构建阶段访问外网",
                    )
                )

        if section == "files":
            if stripped.startswith("%defattr"):
                issues.append(
                    SpecIssue(
                        "WARN",
                        "SPEC_DEPRECATED_DEFATTR",
                        lineno,
                        "Deprecated %defattr directive in %files",
                        "openEuler 现代 RPM 无需 %defattr，建议直接删除该行",
                    )
                )
            hm = HARDCODED_PATH_RE.search(stripped)
            if hm:
                issues.append(
                    SpecIssue(
                        "WARN",
                        "SPEC_HARDCODED_PATH",
                        lineno,
                        f"Hardcoded path '{hm.group(1)}' in %files",
                        "改用 %{_bindir}/%{_sbindir}/%{_libdir}/%{_sysconfdir} 等标准 RPM 宏",
                    )
                )

        if section == "changelog" and not changelog_header_checked:
            changelog_header_checked = True
            if not CHANGELOG_HEADER_RE.match(stripped):
                issues.append(
                    SpecIssue(
                        "WARN",
                        "SPEC_CHANGELOG_FORMAT",
                        lineno,
                        f"First %changelog entry does not match standard format: {stripped[:100]}",
                        "使用格式: * Mon Dec 09 2026 Name <email> - Version-Release",
                    )
                )

    for tag in REQUIRED_TAGS:
        if tag not in seen_tags:
            issues.append(
                SpecIssue("ERROR", "SPEC_MISSING_TAG", 1, f"Missing required RPM header tag: {tag}", f"在文件头部补充 {tag}: 字段")
            )

    if "License" in seen_tags:
        lic_line, lic_val = seen_tags["License"]
        upper_lic = lic_val.upper()
        for bad in DISALLOWED_LICENSES:
            if re.search(rf"\b{re.escape(bad)}\b", upper_lic):
                issues.append(
                    SpecIssue(
                        "ERROR",
                        "SPEC_DISALLOWED_LICENSE",
                        lic_line,
                        f"Disallowed or non-free license detected: {lic_val}",
                        "核实上游源码真实协议并确认符合 openEuler 社区开源许可证准入清单",
                    )
                )
        for legacy, modern in LEGACY_LICENSE_MAP.items():
            if re.search(rf"(?<![A-Za-z0-9-]){re.escape(legacy)}(?![A-Za-z0-9-])", lic_val):
                issues.append(
                    SpecIssue(
                        "WARN",
                        "SPEC_LEGACY_LICENSE",
                        lic_line,
                        f"Legacy RPM license identifier '{legacy}' in '{lic_val}'",
                        f"按上游源码 COPYING 核证后更新为标准 SPDX 标识: {modern}",
                    )
                )

    if not uses_autosetup:
        for num, pline in sorted(declared_patches.items(), key=lambda kv: int(kv[0])):
            if num not in applied_patches:
                issues.append(
                    SpecIssue(
                        "ERROR",
                        "SPEC_UNUSED_PATCH",
                        pline,
                        f"Patch{num} is declared but never applied in %prep",
                        "改用 %autosetup -p1 或在 %prep 中显式应用该补丁，或清理无用补丁声明",
                    )
                )

    if not changelog_seen:
        issues.append(
            SpecIssue("WARN", "SPEC_CHANGELOG_FORMAT", len(lines) or 1, "Missing %changelog section", "在文件末尾补充标准 %changelog 段落")
        )

    return issues


def summarize(issues: List[SpecIssue], path: str) -> Dict[str, object]:
    counts = {"ERROR": 0, "WARN": 0}
    for i in issues:
        counts[i.severity] = counts.get(i.severity, 0) + 1
    return {"file": path, "counts": counts, "total": len(issues), "issues": [asdict(i) for i in issues]}


def render_markdown(report: Dict[str, object]) -> str:
    c = report["counts"]
    lines = [
        f"# openEuler `.spec` 静态质量门禁报告 (`{report['file']}`)",
        "",
        f"- **统计**：ERROR={c['ERROR']} / WARN={c['WARN']}（共 {report['total']} 项）",
        "- **执行模式**：纯静态只读分析（未执行 rpmbuild 或任何构建脚本）",
        "",
        "| 级别 | 行号 | 代码 | 诊断 | 修复建议 |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for i in report["issues"]:
        lines.append(f"| **{i['severity']}** | L{i['line']} | `{i['code']}` | {i['message']} | {i['suggestion']} |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Static offline QA linter for openEuler .spec files.")
    parser.add_argument("spec_file", help="Path to the .spec file")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--strict", action="store_true", help="Exit 2 if any ERROR exists")
    args = parser.parse_args(argv)

    p = Path(args.spec_file)
    if not p.is_file():
        print(f"Error: spec file not found: {p}", file=sys.stderr)
        return 1

    issues = lint_spec_lines(p.read_text(encoding="utf-8", errors="replace").splitlines())
    report = summarize(issues, str(p))
    if args.format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(report))

    if args.strict and report["counts"]["ERROR"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

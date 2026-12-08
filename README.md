# openEuler Ops & QA Agent Skills

[![License](https://img.shields.io/badge/License-MulanPSL--2.0-blue.svg)](LICENSE)

面向 **openEuler** 生态的 3 套纯 Python 3 标准库、严格只读（零写盘、零网络、零外部进程调用）Agent Skills，遵循 `openeuler/openEuler-skills` 规范 (`skill-spec.md`) 与 MulanPSL-2.0 协议。

## 包含 Skills

| Skill | 分类 | 说明 |
| :--- | :--- | :--- |
| [`openeuler-security-baseline-audit`](skills/openeuler-security-baseline-audit/SKILL.md) | Security Hardening | 对 openEuler 22.03/24.03/26.09 主机配置快照执行只读安全基线合规审计（SSHD、SELinux、firewalld、PAM、sysctl、敏感文件权限、auditd），输出量化 PASS/WARN/FAIL 报告 |
| [`openeuler-dnf-rpm-triage`](skills/openeuler-dnf-rpm-triage/SKILL.md) | Monitoring and Operations | 对 `/etc/yum.repos.d/*.repo`、dnf 报错日志与 `rpm -Va` 9 位校验位执行只读故障定位与篡改分级诊断 |
| [`openeuler-spec-quality-gate`](skills/openeuler-spec-quality-gate/SKILL.md) | Quality and Validation | 对 `src-openeuler` 软件包 `.spec` 文件执行离线静态 QA 门禁预检（必填标签、SPDX 许可证合规、Patch 引用一致性、废弃 `%defattr`、`%changelog` 与构建期联网风险） |

## 本地测试

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s skills/openeuler-security-baseline-audit/scripts -p 'test_*.py' -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s skills/openeuler-dnf-rpm-triage/scripts -p 'test_*.py' -v
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s skills/openeuler-spec-quality-gate/scripts -p 'test_*.py' -v
```

## License

[MulanPSL-2.0](LICENSE)

---
name: openeuler-security-baseline-audit
description: 对从 openEuler 22.03/24.03/26.09 导出的离线配置快照目录执行严格只读的安全基线合规审计（覆盖 SSH 服务参数、SELinux 模式、firewalld 默认区域、口令生命周期策略、内核网络 sysctl 参数与 auditd 日志轮转配置），输出 PASS/WARN/FAIL 量化报告与人工加固建议；当运维或 QA 人员需要离线审查 openEuler 配置快照合规性时使用。
category: Security Hardening
license: MulanPSL-2.0
version: 1.1.0
allowed-tools:
  - Bash
  - Read
  - Grep
metadata:
  repository: https://github.com/z121245017-ai/openeuler-ops-skills
---

# openEuler 离线配置快照安全基线只读审计

## 1. 适用场景与严格安全边界

- **适用**：针对从 openEuler 22.03 LTS / 24.03 LTS / 26.09 环境导出的离线非敏感配置快照目录（`--snapshot-dir`），执行上线前体检、变更评审或 CI 合规核验。
- **严禁事项（只读红线）**：
  1. **仅接受显式指定的离线快照目录**（`--snapshot-dir`），不直接扫描宿主根目录、不修改任何文件、不执行服务重启或系统配置写入。
  2. **不读取任何凭据、密钥或账户口令类文件**，仅解析脱敏导出的常规服务与内核参数配置文本。
  3. 本技能用于工程级配置基线核对，**不替代**等保 2.0 或 CIS 官方认证签章。

## 2. 标准执行流程

### 步骤 1：对导出快照目录运行只读审计脚本

- 生成 Markdown 审阅报告：
  ```bash
  python3 scripts/audit_baseline.py --snapshot-dir /path/to/exported-config-snapshot --format markdown
  ```
- 生成结构化 JSON 供 CI/质检流水线消费（遇 `FAIL` 返回退出码 `2`）：
  ```bash
  python3 scripts/audit_baseline.py --snapshot-dir /path/to/exported-config-snapshot --format json --strict
  ```

### 步骤 2：逐项核对 12 条配置基线控制点

控制点清单与基线期望详见 `references/baseline-controls.md`，涵盖 6 个配置域、12 条原子控制点：
1. **SSH 服务配置**（`PermitRootLogin`、`PermitEmptyPasswords`、`PasswordAuthentication`、`MaxAuthTries`）
2. **强制访问控制（SELinux）**（`SELINUX=enforcing`）
3. **防火墙默认区域（firewalld）**（`DefaultZone` 不得为 `trusted`）
4. **口令生命周期策略（login.defs）**（`PASS_MAX_DAYS <= 90`、`PASS_MIN_LEN >= 8`）
5. **内核网络加固参数（sysctl）**（`net.ipv4.tcp_syncookies = 1`、`kernel.randomize_va_space = 2`、`net.ipv4.conf.all.accept_redirects = 0`）
6. **审计日志轮转策略（auditd）**（`max_log_file_action` 不得为 `ignore`）

### 步骤 3：输出面向人工评审的加固与回滚建议

- 对每条 `FAIL` / `WARN` 项，按 `高 -> 中 -> 低` 优先级列出：快照相对路径、当前观测值、期望基线与人工复核修改建议。
- 实施远程访问或防火墙配置变更前，务必提醒运维人员备份原配置并在独立验证通道确认连通性。

## 3. 离线自测验证

执行以下命令验证全部 12 条控制点判定逻辑（纯 Python 3 标准库，零外部依赖）：

```bash
python3 -m unittest scripts/test_audit_baseline.py -v
```

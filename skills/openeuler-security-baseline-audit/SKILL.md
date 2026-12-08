---
name: openeuler-security-baseline-audit
description: 对 openEuler 22.03/24.03/26.09 主机配置执行严格只读的安全基线合规审计（覆盖 SSHD、SELinux、firewalld、PAM/密码策略、内核 sysctl、敏感账户文件权限与 auditd 状态），输出 PASS/WARN/FAIL 量化报告与人工加固建议；当运维或安全人员需要检查 openEuler 主机基线合规或离线审查配置快照时使用。
category: Security Hardening
license: MulanPSL-2.0
version: 1.0.0
allowed-tools:
  - Bash
  - Read
  - Grep
metadata:
  repository: https://github.com/z121245017-ai/openeuler-ops-skills
---

# openEuler 主机安全基线只读审计

## 1. 适用场景与严格安全边界

- **适用**：openEuler 22.03 LTS / 24.03 LTS / 26.09 主机上线前体检、例行合规自查，或针对从生产主机导出的离线配置目录（`--fixture-dir`）进行只读审查。
- **严禁事项（只读红线）**：
  1. **禁止**修改任何系统文件、重启 `sshd`/`firewalld`/`auditd` 服务或执行 `sysctl -w`、`setenforce` 等变更命令。
  2. **禁止**读取私钥文件内容、`/etc/shadow` 密码哈希明文或任何业务凭据；对敏感文件仅通过 `stat()` 检查权限位与属主。
  3. 本技能用于工程级安全基线自查与加固辅助，**不替代**等保 2.0 或 CIS 官方认证签章。

## 2. 标准执行流程

### 步骤 1：选择采集模式并运行只读检查脚本

- 实机只读采集（默认检查根目录 `/`）：
  ```bash
  python3 scripts/audit_baseline.py --root / --format markdown
  ```
- 离线目录审计（推荐用于变更评审、CI 或跨主机快照核验）：
  ```bash
  python3 scripts/audit_baseline.py --fixture-dir /path/to/host-snapshot --format json
  ```
- 需要将其作为门禁检查（任一 `FAIL` 返回非零退出码）时，追加 `--strict`。

### 步骤 2：逐项核对结果并区分环境上下文

检查项清单与判定阈值详见 `references/baseline-controls.md`，涵盖 7 个核心领域、12 条原子控制点：
1. **SSH 访问控制**（`PermitRootLogin`、`PasswordAuthentication`、`PermitEmptyPasswords`、`MaxAuthTries`、`Protocol`/空闲超时）
2. **强制访问控制（SELinux）**（`/etc/selinux/config` 的 `SELINUX=enforcing`）
3. **防火墙策略（firewalld）**（`/etc/firewalld/firewalld.conf` 默认区域配置）
4. **口令生命周期（login.defs）**（`PASS_MAX_DAYS <= 90`、`PASS_MIN_LEN >= 8`、`PASS_WARN_AGE >= 7`）
5. **内核网络加固（sysctl）**（`net.ipv4.ip_forward`、`net.ipv4.tcp_syncookies`、`net.ipv4.conf.all.accept_redirects`、`kernel.randomize_va_space`）
6. **关键系统文件权限**（`/etc/passwd` <= `0644`、`/etc/shadow` <= `0000`/`0400`/`0600`、`/etc/sudoers` <= `0440`，仅读元数据不读内容）
7. **审计守护配置（auditd）**（`/etc/audit/auditd.conf` 存在且配置磁盘满动作）

### 步骤 3：输出面向人工评审的加固与回滚建议

- 对每条 `FAIL` / `WARN` 项，按 `高 -> 中 -> 低` 优先级列出：受影响文件路径、当前值、期望基线、**供管理员人工复核后执行的修改步骤**与**备份回滚命令**。
- 在生产环境实施 SSH 或防火墙加固前，务必提醒管理员保留现有已验证终端会话，并在新开终端复测连通性后再关闭旧会话。

## 3. 离线自测验证

执行以下命令验证脚本全部 12 条控制点判定逻辑（纯 Python 3 标准库，零外部依赖）：

```bash
python3 -m unittest scripts/test_audit_baseline.py -v
```

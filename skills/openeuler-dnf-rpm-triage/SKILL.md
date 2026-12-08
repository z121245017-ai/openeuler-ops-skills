---
name: openeuler-dnf-rpm-triage
description: 对 openEuler 主机的 dnf 仓库源配置（/etc/yum.repos.d/*.repo）、dnf 报错日志及 rpm -Va 9 位文件完整性校验输出执行只读故障定位与篡改分级诊断；当运维人员排查 openEuler 软件源报错、GPG 验签失败、依赖冲突或包完整性异常时使用。
category: Monitoring and Operations
license: MulanPSL-2.0
version: 1.0.0
allowed-tools:
  - Bash
  - Read
  - Grep
metadata:
  repository: https://github.com/z121245017-ai/openeuler-ops-skills
---

# openEuler DNF 软件源与 RPM 完整性只读排障

## 1. 适用场景与安全边界

- **适用**：openEuler 主机出现 `dnf makecache` / `dnf update` 报错、仓库配置冲突、GPG 签名验证失败，或需要解码 `rpm -Va` 输出以区分正常配置文件变更与高危二进制篡改时。
- **严格只读边界**：
  1. **禁止**自动执行 `dnf install/upgrade/remove/history undo`、`rpm --import` 或改写 `/etc/yum.repos.d/*.repo`。
  2. 仅读取指定的 `.repo` 文件、报错日志文本或 `rpm -Va` 输出，输出结构化根因归类与人工评审后可执行的修复命令。
  3. 源码包 RPM 编译与补丁移植不属于本技能范围，请路由至构建/MR 类技能。

## 2. 执行步骤

### 步骤 1：运行只读排障脚本

支持同时或单独传入仓库配置目录、`rpm -Va` 文本与 `dnf` 报错日志（支持离线快照）：

```bash
python3 scripts/triage_dnf_rpm.py \
  --repo-dir /etc/yum.repos.d \
  --rpm-va-file /path/to/rpm_va.txt \
  --dnf-log /path/to/dnf_error.log \
  --format markdown
```

需要 JSON 结构化输出或严格门禁模式（发现高危项返回码 `2`）时追加 `--format json --strict`。

### 步骤 2：按分级策略处置

解码细则见 `references/rpm-verify-flags.md`：
1. **高危（HIGH）**：
   - 启用状态的仓库存在 `gpgcheck=0` 或缺少 `gpgkey` 且关闭校验；
   - `rpm -Va` 中**非配置/非文档文件**（无 `c`/`d`/`g` 标记）出现 `S`（大小变化）、`5`（摘要变化）、`U`/`G`/`M`（属主或权限变化）或 `missing`。
2. **中危（MEDIUM）**：
   - 重复的 `[repo-id]`、同一仓库缺少 `baseurl`/`metalink`/`mirrorlist`、或使用明文 `http://` 软件源；
   - `dnf` 日志命中元数据过期（`repomd.xml` 404）、架构不匹配、GPG 公钥缺失或包依赖冲突。
3. **低危/信息（INFO）**：
   - 带有 `c`（配置文件）标记的 `rpm -Va` 变更属于常规运维修改，单独归类避免淹没高危告警。

### 步骤 3：人工复核后变更

对高危 `rpm -Va` 二进制变更，建议先用 `rpm -qf <path>` 确认归属包，再由管理员在离线比对或核查变更单后决定是否执行 `dnf reinstall`。

## 3. 自测验证

```bash
python3 -m unittest scripts/test_triage_dnf_rpm.py -v
```

---
name: openeuler-spec-quality-gate
description: 对 openEuler src-openeuler 软件包 .spec 文件执行离线静态 QA 门禁预检（校验必填标签、SPDX 许可证合规与禁用协议拦截、Patch 声明与引用一致性、硬编码路径与废弃 %defattr、%changelog 格式及构建期联网风险）；当打包者或维护者在提交 PR 或触发 OBS/EulerMaker 构建前需要本地质量预检时使用。
category: Quality and Validation
license: MulanPSL-2.0
version: 1.0.0
allowed-tools:
  - Bash
  - Read
  - Grep
metadata:
  repository: https://github.com/z121245017-ai/openeuler-ops-skills
---

# openEuler RPM `.spec` 离线静态质量门禁

## 1. 适用场景与安全边界

- **适用**：在向 `src-openeuler` 提 PR/MR 或触发 OBS / EulerMaker 编译前，对本地 `.spec` 文件执行确定性静态质量预检，提前暴露许可证不合规、补丁漏用、路径硬编码、changelog 格式错误等常见 CI 打回项。
- **严格静态只读边界**：
  1. **禁止**执行 `rpmbuild`、`%prep`/`%build`/`%install` 脚本或任何网络请求。
  2. **不自动修改**用户 `.spec` 文件；仅输出带行号的 `ERROR` / `WARN` 诊断及修复建议。
  3. 提交 MR 模板与多分支同步流程请协同使用仓内 `openeuler-mr` 技能。

## 2. 执行步骤

### 步骤 1：运行静态质量门禁检查

```bash
python3 scripts/lint_spec.py /path/to/package.spec --format markdown
```

- 作为本地/CI 预检门禁（任一 `ERROR` 返回退出码 `2`）：
  ```bash
  python3 scripts/lint_spec.py /path/to/package.spec --format json --strict
  ```

### 步骤 2：逐条消警

完整检查规则与错误码对照见 `references/openeuler-spec-checklist.md`，覆盖 7 类高频门禁项：
1. **必填头部标签**：`Name`、`Version`、`Release`、`Summary`、`License` 齐全且非空。
2. **SPDX 许可证合规**：拦截 `SSPL-1.0` / `BSL-1.1` / `WTFPL` 等常见禁用或非自由协议，提示将 `GPLv2+`/`LGPLv2+`/`ASL 2.0` 等旧写法更新为标准 SPDX（如 `GPL-2.0-or-later`、`Apache-2.0`）。
3. **补丁声明与引用一致性**：检查所有 `Patch<N>:` 是否被 `%autosetup` 或显式 `%patch`/`%patch<N>` 使用，避免幽灵补丁或漏打安全补丁。
4. **构建期离线合规**：检查 `%prep`/`%build`/`%install` 中是否出现构建期下载依赖指令（如外网拉取脚本、包管理器在线拉包），确保离线可复现构建。
5. **标准宏与过时语法**：提示 `%files` 中硬编码 `/usr/bin`、`/usr/lib64` 替换为 `%{_bindir}`、`%{_libdir}`，清理废弃的 `%defattr`。
6. **`%changelog` 规范**：验证存在 `%changelog` 且首条记录包含合规 `* Day Mon DD YYYY Name <email> - Version-Release` 头。

## 3. 自测验证

```bash
python3 -m unittest scripts/test_lint_spec.py -v
```

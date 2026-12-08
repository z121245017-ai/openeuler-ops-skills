# openEuler `.spec` 静态质量门禁规则对照表

| 错误码 | 级别 | 检查内容 | 建议改法 |
| :--- | :--- | :--- | :--- |
| `SPEC_MISSING_TAG` | ERROR | 缺少 `Name`/`Version`/`Release`/`Summary`/`License` 必填字段 | 补齐标准 RPM 头部标签 |
| `SPEC_DISALLOWED_LICENSE` | ERROR | 使用非自由/社区禁用协议（如 `SSPL-1.0`、`BSL-1.1`、`CC-BY-NC`） | 核实上游源码 LICENSE 并按社区准入策略处置 |
| `SPEC_LEGACY_LICENSE` | WARN | 使用旧 RPM 简写（如 `GPLv2+`、`ASL 2.0`、`LGPLv2+`） | 按源码版权声明更新为标准 SPDX（`GPL-2.0-or-later`、`Apache-2.0` 等） |
| `SPEC_UNUSED_PATCH` | ERROR | 声明了 `Patch<N>:` 但既未使用 `%autosetup` 也未显式 `%patch` 应用 | 启用 `%autosetup -p1` 或显式应用对应补丁，或移除废弃补丁声明 |
| `SPEC_BUILD_NETWORK_CALL` | ERROR | `%prep`/`%build`/`%install` 中包含构建期外网下载指令 | 将源码与依赖统一纳入 `SourceN` 离线构建 |
| `SPEC_DEPRECATED_DEFATTR` | WARN | `%files` 中包含已废弃的 `%defattr` | 直接删除废弃 `%defattr` 行 |
| `SPEC_HARDCODED_PATH` | WARN | `%files` 中硬编码 `/usr/bin/`、`/usr/lib/`、`/usr/lib64/`、`/etc/` | 替换为 `%{_bindir}`、`%{_libdir}`、`%{_sysconfdir}` 标准宏 |
| `SPEC_CHANGELOG_FORMAT` | WARN | 缺失 `%changelog` 或首条记录不符合标准日期/作者/版本格式 | 按 `* Mon Dec 09 2026 Name <email> - 1.0.0-1` 补全 |

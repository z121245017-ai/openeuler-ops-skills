# openEuler 安全基线控制点与回滚参考

| 编号 | 领域 | 配置文件 | 基线期望 | 级别 | 人工变更前备份与回滚提示 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `OE-SSH-01` | SSH | `/etc/ssh/sshd_config` | `PermitRootLogin no`（或 `prohibit-password` 为 WARN） | High | 修改前备份并执行 `sshd -t` 校验语法 |
| `OE-SSH-02` | SSH | `/etc/ssh/sshd_config` | `PermitEmptyPasswords no` | High | 禁止空密码远程登录 |
| `OE-SSH-03` | SSH | `/etc/ssh/sshd_config` | `PasswordAuthentication no`（密钥登录优先；若业务依赖口令须配 MFA） | Medium | 变更前确认当前用户已配置有效 `authorized_keys` |
| `OE-SSH-04` | SSH | `/etc/ssh/sshd_config` | `MaxAuthTries <= 4` | Medium | 避免过高尝试次数扩大爆破面 |
| `OE-MAC-01` | SELinux | `/etc/selinux/config` | `SELINUX=enforcing` | High | 切换前先在 `permissive` 下观察 `ausearch -m avc` |
| `OE-FW-01` | firewalld | `/etc/firewalld/firewalld.conf` | `DefaultZone` 不得为 `trusted` | High | 确认 SSH 管理端口已在目标 zone 放行后再切换 |
| `OE-PWD-01` | 账户口令 | `/etc/login.defs` | `PASS_MAX_DAYS <= 90`（且 > 0） | Medium | 仅影响新建账户，存量账户需另行用 `chage` 评估 |
| `OE-PWD-02` | 账户口令 | `/etc/login.defs` | `PASS_MIN_LEN >= 8` | Medium | 配合 `pam_pwquality` 强化复杂度 |
| `OE-SYS-01` | 内核网络 | `/etc/sysctl.conf` 及 `/etc/sysctl.d/*.conf` | `net.ipv4.tcp_syncookies = 1` | Medium | 防御 SYN Flood，变更后需 `sysctl --system` 复核 |
| `OE-SYS-02` | 内核网络 | `/etc/sysctl.conf` 及 `/etc/sysctl.d/*.conf` | `kernel.randomize_va_space = 2` | High | 启用完整 ASLR |
| `OE-PERM-01` | 文件权限 | `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` | `passwd <= 0644`, `shadow` 组/其他无权限, `sudoers <= 0440` | High | 仅检查 `stat()` 权限位，不读取文件内容 |
| `OE-AUD-01` | 审计日志 | `/etc/audit/auditd.conf` | 存在且配置 `max_log_file_action`（非 `ignore`） | Medium | 避免审计日志写满后静默丢弃事件 |

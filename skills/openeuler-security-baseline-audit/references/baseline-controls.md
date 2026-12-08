# openEuler 离线配置快照安全基线控制点参考

| 编号 | 配置域 | 快照内相对路径 | 基线期望 | 级别 | 人工复核与变更提示 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `OE-SSH-01` | SSH | `etc/ssh/sshd_config` | `PermitRootLogin no`（`prohibit-password` 记为 WARN） | High | 变更前备份配置并执行语法校验 |
| `OE-SSH-02` | SSH | `etc/ssh/sshd_config` | `PermitEmptyPasswords no` | High | 显式禁止空口令远程登录 |
| `OE-SSH-03` | SSH | `etc/ssh/sshd_config` | `PasswordAuthentication no` | Medium | 确认运维账号密钥通道已就绪后再关闭口令认证 |
| `OE-SSH-04` | SSH | `etc/ssh/sshd_config` | `MaxAuthTries <= 4` | Medium | 降低单连接认证尝试上限 |
| `OE-MAC-01` | SELinux | `etc/selinux/config` | `SELINUX=enforcing` | High | 切换前先在 `permissive` 下核查策略日志 |
| `OE-FW-01` | firewalld | `etc/firewalld/firewalld.conf` | `DefaultZone` 不得为 `trusted` | High | 确认管理端口已在目标 zone 放行后再切换 |
| `OE-PWD-01` | 口令策略 | `etc/login.defs` | `1 <= PASS_MAX_DAYS <= 90` | Medium | 仅作用于后续新建策略，存量账号需单独核查 |
| `OE-PWD-02` | 口令策略 | `etc/login.defs` | `PASS_MIN_LEN >= 8` | Medium | 建议配合复杂度策略统一收口 |
| `OE-SYS-01` | 内核网络 | `etc/sysctl.conf` 及 `etc/sysctl.d/*.conf` | `net.ipv4.tcp_syncookies = 1` | Medium | 缓解 SYN Flood 风险 |
| `OE-SYS-02` | 内核网络 | `etc/sysctl.conf` 及 `etc/sysctl.d/*.conf` | `kernel.randomize_va_space = 2` | High | 启用完整地址空间随机化（ASLR） |
| `OE-SYS-03` | 内核网络 | `etc/sysctl.conf` 及 `etc/sysctl.d/*.conf` | `net.ipv4.conf.all.accept_redirects = 0` | Medium | 禁用 ICMP 重定向以防路由欺骗 |
| `OE-AUD-01` | 审计日志 | `etc/audit/auditd.conf` | `max_log_file_action` 非 `ignore` | Medium | 避免日志满时静默丢弃审计记录 |

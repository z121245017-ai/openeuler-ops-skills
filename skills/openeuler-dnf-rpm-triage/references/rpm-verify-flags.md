# RPM `-Va` 校验位与 DNF 故障速查参考

## 1. `rpm -Va` 9 位属性标志（`SM5DLUGTP`）

| 位置 | 标志 | 含义 | 安全/运维分级建议 |
| :--- | :--- | :--- | :--- |
| 1 | `S` | 文件大小（Size）变化 | 非配置文件变化记为 **HIGH** |
| 2 | `M` | 文件模式/权限或类型（Mode）变化 | 非配置文件变化记为 **HIGH** |
| 3 | `5` | 摘要（SHA-256 / MD5 Digest）变化 | 非配置文件变化记为 **HIGH** |
| 4 | `D` | 设备主/次设备号变化 | 记为 **HIGH** |
| 5 | `L` | 符号链接指向变化 | 非配置文件变化记为 **HIGH** |
| 6 | `U` | 属主（User）变化 | 非配置文件变化记为 **HIGH** |
| 7 | `G` | 属组（Group）变化 | 非配置文件变化记为 **HIGH** |
| 8 | `T` | 修改时间（mTime）变化 | 单独 `T` 变化记为 **INFO/WARN** |
| 9 | `P` | Linux Capabilities 变化 | 记为 **HIGH** |

## 2. 文件属性标记

- `c`：配置文件（Configuration file）— 常规人工改配置常见，不误报为高危二进制篡改。
- `d`：文档文件（Documentation）
- `g`：幽灵文件（Ghost file，打包时未包含实体）
- `l`：许可证文件（License）
- `r`：说明文件（Readme）

## 3. 常见 DNF 错误归因

| 日志特征 | 归因分类 | 人工排查动作 |
| :--- | :--- | :--- |
| `Cannot download repomd.xml` / `Status code: 404` | 元数据或镜像源路径失效 | 核对 `$releasever` / `$basearch` 与 openEuler 官方镜像路径 |
| `GPG check FAILED` / `Public key for *.rpm is not installed` | GPG 签名或公钥缺失 | 核验对应 repo 的 `gpgkey` 指向官方签名钥，勿盲目关闭 `gpgcheck` |
| `conflicting requests` / `nothing provides` | 依赖冲突或缺少关联仓库 | 检查 `everything` / `update` / `EPOL` 仓库是否按版本配套启用 |
| `Could not resolve host` / `Operation too slow` | DNS 或网络超时 | 排查主机 DNS、代理与防火墙出站策略 |

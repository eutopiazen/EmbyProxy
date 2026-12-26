# EmbyProxy

EmbyProxy 是一个用于管理和转发 Emby 节点请求的代理程序，提供 Web 管理界面、节点配置、转发规则和运行状态管理。

![EmbyProxy 管理界面](https://img.072899.xyz/2026/05/29e593c5516b76d3e8532bb5c1da7bd0.png)

> **重要提醒**
>
> 首次运行前请务必配置 `ADMIN_TOKEN`。它用于登录管理界面和访问管理 API，请不要使用默认值或过短的字符串。

## 程序特点与优势

- **多服务器反代管理**：可以在一个管理界面中维护多个 Emby 服务器节点，为每个节点配置独立名称、上游地址、访问密钥、标签和备注。
- **统一代理入口**：客户端只需要连接当前程序提供的代理地址，即可按节点路径访问不同 Emby 服务器，减少多服务器切换和配置成本。
- **客户端身份伪装**：支持为节点指定客户端身份模板，以预设客户端形态访问上游服务器，也可按节点统一所有客户端的 DeviceId。
- **按节点独立策略**：每个 Emby 节点都可以单独设置是否伪装客户端、是否启用直连访问、保号提醒周期等策略，便于针对不同服务器做差异化配置。
- **Telegram 保号通知**：可为节点配置保号周期、提前提醒时间和通知频率，通过 Telegram 推送保号提醒，减少忘记维护账号的风险。
- **Web 可视化运维**：节点维护、批量迁移、收藏排序、在线检测和播放统计都集中在管理面板中，多服务器维护更直观。
- **轻量本地部署**：Go 单程序运行，使用 SQLite 保存配置和统计数据，支持 Windows、Linux 多架构二进制包和 Docker Compose 部署。
- **访问安全控制**：管理界面和管理 API 使用 `ADMIN_TOKEN` 保护，并可通过二维码绑定 TOTP 双重验证；节点也可配置独立密钥。

## 程序下载和使用

打开 Release 页面下载对应系统的压缩包：

[https://github.com/hkfires/EmbyProxy/releases/latest](https://github.com/hkfires/EmbyProxy/releases/latest)

可用文件：

| 系统 | 架构 | 文件 |
| --- | --- | --- |
| Windows | x64 | `embyproxy-windows-x64.zip` |
| Windows | x86 | `embyproxy-windows-x86.zip` |
| Windows | ARM64 | `embyproxy-windows-arm64.zip` |
| Linux | x64 | `embyproxy-linux-x64.tar.gz` |
| Linux | x86 | `embyproxy-linux-x86.tar.gz` |
| Linux | ARM64 | `embyproxy-linux-arm64.tar.gz` |
| Linux | ARMv7 | `embyproxy-linux-armv7.tar.gz` |

压缩包内包含程序文件和 `.env.example` 配置模板。解压后先复制一份配置文件：

```text
.env.example -> .env
```

然后打开 `.env`，把 `ADMIN_TOKEN` 改成自己的管理密钥：

```env
ADMIN_TOKEN=请改成足够长的随机字符串
```

`ADMIN_TOKEN` 用于登录管理界面和访问管理 API，请不要继续使用默认值。程序默认监听 `8787` 端口，只有需要改端口时才设置 `PORT`。

查看当前程序版本：

```text
embyproxy --version
```

## Docker Compose

Docker Compose 部署只需要下载 `compose.yml` 和 `.env.example`，并将两个文件放在同一个目录下：

- [`compose.yml`](https://raw.githubusercontent.com/hkfires/EmbyProxy/main/compose.yml)
- [`.env.example`](https://raw.githubusercontent.com/hkfires/EmbyProxy/main/.env.example)

`compose.yml` 默认使用远程镜像：

```yaml
image: ghcr.io/hkfires/embyproxy:latest
```

使用前先将 `.env.example` 复制为 `.env`，然后用文本编辑器打开 `.env`。

打开 `.env` 后，请先把 `ADMIN_TOKEN` 改成自己的管理密钥：

```env
ADMIN_TOKEN=请改成足够长的随机字符串
```

启动：

```bash
docker compose up -d
```

更新：

```bash
docker compose pull
docker compose up -d
```

## 配置

`.env` 至少需要设置：

```env
ADMIN_TOKEN=用于访问面板的管理密钥
```

常用配置：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `ADMIN_TOKEN` | 无 | 管理界面和管理 API Token，建议改为足够长的随机字符串；启用 2FA 后更改时需重新设置 2FA |
| `ADMIN_2FA_DISABLED` | `false` | 验证器丢失或轮换 `ADMIN_TOKEN` 时临时停用管理员 2FA；修改后需重启，恢复完成后应立即改回 `false` |
| `PORT` | `8787` | HTTP 服务监听端口，程序默认绑定 `0.0.0.0` |
| `DB_PATH` | `./data/proxy.db` | SQLite 数据库路径 |
| `SERVER_NAME` | 空 | 抓包日志文件名中的部署服务器名称；不设置时文件名不加后缀 |
| `TLS_CERT_FILE` | 空 | 主服务 HTTPS 证书链文件路径；与 `TLS_KEY_FILE` 同时填写或同时留空，留空时按 HTTP 监听 |
| `TLS_KEY_FILE` | 空 | 主服务 HTTPS 私钥文件路径 |

Docker 运行时建议把 `/app/data` 挂载到宿主机目录，避免容器删除后丢失数据库。

## 管理员双重验证

开启方法：

1. 登录管理界面，打开“配置 → 安全设置 → 管理员双重验证”。
2. 输入 `ADMIN_TOKEN`，使用验证器应用扫描二维码。
3. 输入应用生成的 6 位动态验证码，确认绑定。

开启后，登录管理界面时需要同时输入 `ADMIN_TOKEN` 和动态验证码。也可以在同一位置重新绑定或关闭 2FA。

启用 2FA 后如果更改 `ADMIN_TOKEN`，需要重新设置 2FA。

## UHDNow 网页专用反代（自用扩展）

本分支额外内置了一个可选的 UHDNow 网页反代，用于让 `www.uhdnow.com` 的网页版播放链路整体走本机：脚本、接口、WASM 播放器以及播放线路域名（如 `rfc.uhdnow.com`）的 Range 媒体请求都会经过本程序所在服务器。默认关闭，不使用时不产生任何监听和请求。

工作方式：

- 默认复用主服务监听端口，按 Host 分流：请求 Host 命中 `UHD_PROXY_HOSTS` 时交给 UHD 网页代理，其余请求仍走 EmbyProxy 的管理界面与 Emby 节点，不需要额外占用 443 等端口。
- 也可以设置 `UHD_PROXY_ADDR`（如 `:8443`）让 UHD 反代单独监听一个 HTTP(S) 端口，此时按该独立的 `UHD_PROXY_TLS_CERT`/`UHD_PROXY_TLS_KEY` 决定是否启用 TLS。
- 普通请求转发到 `UHD_PROXY_UPSTREAM`（默认 `https://www.uhdnow.com`）。
- 改写 `/api/v1/stream/playback/domains`、`/api/v1/subscriptions/domains` 返回项里的 `domain`，以及 `.../domains/{id}/resolve` 返回里的 `data.domain`，统一指向本代理的 `/__line/<base64url(上游源站)>/` 前缀。
- `/__line/...` 请求转发到对应播放源站，仅允许 `https://` 且主机名命中 `UHD_PROXY_ALLOWED_LINE_SUFFIXES` 的域名，避免成为开放代理。
- 透传 Range/206、字幕、WASM 与 WebSocket 升级；转发前统一向源站要求未压缩响应，并改写 Origin/Referer/Location 及去掉上游 Cookie 的 Domain 属性。
- 访问保护（二选一）：
  - `UHD_PROXY_AUTH_USER` + `UHD_PROXY_AUTH_PASS`（推荐）：浏览器打开任意页面时自动跳转到内置的账密登录页（`/__uhdproxy/login`，不依赖浏览器原生弹窗，嵌入式浏览器同样可用）；提交正确后写入 90 天有效期的 HttpOnly Cookie（`uhd_gate`）并回到原页面。之后页面、接口、WASM 与媒体请求都凭 Cookie 放行；脚本也可用 HTTP Basic 头（`curl -u 用户名:密码`）直接通过。因后续请求不依赖 `Authorization` 头，不会被 UHD 网页自己写入的登录令牌覆盖；登录后可自由返回首页/切页面，不受 URL 影响。
  - `UHD_PROXY_ACCESS_TOKEN`（旧方式）：入口为 `https://<域名>:<端口>/<令牌>/stream`，首访写 Cookie 后去掉令牌；地址栏直接输入根路径返回 403。两种方式不能同时启用。

配置示例（共享主服务的 9090 端口，不占用 443）：

```env
UHD_PROXY_ENABLED=true
UHD_PROXY_HOSTS=uhd.example.com
UHD_PROXY_AUTH_USER=uhd
UHD_PROXY_AUTH_PASS=请填写足够长的随机密码
```

独立端口示例（可选）：

```env
UHD_PROXY_ENABLED=true
UHD_PROXY_ADDR=:8443
UHD_PROXY_HOSTS=uhd.example.com
UHD_PROXY_AUTH_USER=uhd
UHD_PROXY_AUTH_PASS=请填写足够长的随机密码
UHD_PROXY_TLS_CERT=/path/to/fullchain.pem
UHD_PROXY_TLS_KEY=/path/to/privkey.pem
```

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `UHD_PROXY_ENABLED` | `false` | 是否启用 UHDNow 网页反代 |
| `UHD_PROXY_ADDR` | 空 | 留空表示复用主服务端口按 Host 分流（使用主服务的 TLS 配置）；填如 `:8443` 则 UHD 反代独立监听该地址 |
| `UHD_PROXY_HOSTS` | 无 | 允许访问的代理主机名，英文逗号分隔；启用时必填 |
| `UHD_PROXY_UPSTREAM` | `https://www.uhdnow.com` | 网页与接口源站 |
| `UHD_PROXY_ALLOWED_LINE_SUFFIXES` | `.uhdnow.com` | 允许的播放线路域名后缀，英文逗号分隔，同时匹配后缀本身及其子域 |
| `UHD_PROXY_AUTH_USER` | 空 | 访问验证用户名；与 `UHD_PROXY_AUTH_PASS` 同时填写启用账密登录页并写入 90 天 Cookie |
| `UHD_PROXY_AUTH_PASS` | 空 | 访问验证密码；与用户名同时填写或同时留空 |
| `UHD_PROXY_ACCESS_TOKEN` | 空 | 旧方式访问令牌（16~128 位 `A-Za-z0-9_-`）；不能与上面的账密方式同时启用；三种都留空则不启用访问校验 |
| `UHD_PROXY_TLS_CERT` | 空 | 仅独立监听模式使用：TLS 证书链文件绝对路径；与下项必须同时填写或同时留空 |
| `UHD_PROXY_TLS_KEY` | 空 | 仅独立监听模式使用：TLS 私钥文件绝对路径 |

说明：

- 共享模式不要求 SPA 支持子路径（网页资源固定在根路径 `/assets`、`/wasm`），而是靠独立域名（`UHD_PROXY_HOSTS`）区分；访问时域名端口要用主服务端口（例如 `https://uhd.example.com:9090`）。
- 健康检查：`GET /__uhdproxy/health` 返回 `{"ok":true}`，启用访问令牌后同样需要 Cookie 或 `X-UHD-Token`。
- 该代理不保存登录态，用户需在代理域名端口下重新登录 UHDNow；Passkey 登录因 RP ID 绑定原域名不可用，账号密码 + TOTP 正常。
- 证书续期（如 Let's Encrypt / acme.sh）后需重启本程序，新的证书才会生效。

## 多实例同步

在管理界面节点页点击“同步”，可将当前实例的节点推送到其他 EmbyProxy 实例。

使用方法：

1. 添加目标实例：填写名称、地址（如 `https://proxy.example.com`）和目标实例的 `ADMIN_TOKEN`。
2. 勾选目标实例，按需勾选“删除目标上本机没有的节点”。
3. 点击“预览”核对新增、更新和删除的节点，确认后点击“开始同步”。

说明：目标实例暂不支持启用 2FA；更换本机 `ADMIN_TOKEN` 后需重新填写目标实例的 Token。

## 节点出口代理

节点默认从本机直连上游。可在管理界面「配置 → 外部连接白名单 → 节点出口代理」填写出口 HTTP(S) 代理地址（支持 Basic 认证，如 `http://user:pass@host:8080`），再在单个节点的「高级访问」中勾选「通过出口代理访问」；开启后节点列表会显示「出口代理」标签。

- 仅对勾选的节点生效：该节点的 API、媒体流、图片、WebSocket 与面板延迟检测都经出口代理转发，其他节点仍走直连。
- 支持 `http` / `https` 代理地址（不支持 SOCKS）；代理认证使用 URL 中的用户名密码，WebSocket 通过 HTTP CONNECT 隧道。
- 地址属于全局配置，保存后立即生效无需重启；未填写或格式非法时该节点按直连处理。删除该节点上的勾选即可关闭。

## 访问

程序默认监听 `0.0.0.0:8787`。如果在本机访问，打开：

```text
http://127.0.0.1:8787/admin
```

如果部署在服务器上，将 `127.0.0.1` 替换为服务器 IP 或域名，并确认防火墙或反向代理已按预期放行。

代理路径由管理界面中的节点名称决定，通常形如：

```text
http://服务器地址:8787/节点名/
```

如果节点配置了密钥，路径中还需要包含密钥。

## 致谢

本项目根据 [chenhr454/emby---worker](https://github.com/chenhr454/emby---worker) 进行重构，感谢原项目作者的开源贡献与实现思路。

## 许可证

本项目采用 MIT License 开源。

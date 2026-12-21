# 两种连接方式：SSH 隧道 + 公网 IP / 域名

管理台可以**同时**通过两种方式访问，两者共用同一套账号、登录会话与导入任务，认证彼此独立：

| 入口 | 监听 | 认证 | 适用场景 |
| --- | --- | --- | --- |
| SSH 隧道入口 | `127.0.0.1:${QR_CONSOLE_PORT:-8765}`（仅回环） | 一次性 SSH 票据 / 管理密钥（12h 空闲 / 7d 绝对过期） | 已配置 SSH 的电脑，零额外公网端口 |
| 公网登录入口 | `${QR_PUBLIC_BIND:-0.0.0.0}:${QR_PUBLIC_PORT}` | 管理员账号 + scrypt 密码 + 离线 TOTP（默认强制，可选 Turnstile） | 手机、临时设备、没有 SSH 密钥的场景 |

公网入口的安全边界：

- **默认强制 TOTP（`QR_PUBLIC_REQUIRE_TOTP=1`）**：未绑定 TOTP 的管理员账号在公网入口会被拒绝登录（不计入密码错误限流），需先经 SSH 入口进入「安全」页完成两阶段扫码验证绑定，或通过命令行 `admin totp <用户名>` 启用；仅在显式配置 `QR_PUBLIC_REQUIRE_TOTP=0` 时放宽。
- 不接受 `X-Console-Key`，服务器主密钥只能经 SSH 使用；公网首次初始化 `/auth/bootstrap` 只接受由 `quota-refresh admin bootstrap-token` 签发的一次性短时效令牌（默认 600 秒，单次防重放），不再接受长期 `console.key`。
- CLI 与网页共用首次创建锁。已有管理员时网页初始化关闭，仍可用 `admin create` 新增管理员。公网首次提交只创建账号并展示待确认的 TOTP 二维码，浏览器尚未登录。请保存密钥，在 15 分钟内输入验证器的 6 位动态口令。验证通过才签发完整会话。即使放宽日常登录策略，公网初始化仍须完成首次验证。页面过期可用密码和动态口令正常登录，丢失密钥时经 SSH 重设。
- 经 SSH 执行 `sudo -u qrefresh -H /usr/local/bin/quota-refresh console-key --rotate`。共享同一管理台的进程须使用同一 STATE；独立的 `--worker-only`（`QR_CONSOLE_PORT=0`）运行器保留各自本地 STATE 即可，无需复制 `console.key` 用于 `status` 等普通调度命令。文件锁覆盖数据库提交、核实、提升、清理和补偿，轮换成功后旧 SSH 会话失效。每次操作独立保存 `.console.key.pending.<操作 ID>.<指纹>`。保留所有候选文件，先恢复数据库连通性。管理台启动、`admin` 命令与轮换操作会按登记指纹核对当前文件和候选文件，兼容旧版 `.console.key.pending`。若无匹配密钥，保持停机并从同一时间点的备份恢复。若报告目录 `fsync` 失败，先检查文件系统和持久性。
- `Host` / `Origin` 固定为配置的域名（`QR_PUBLIC_ORIGINS`）或裸 IP，拒绝 DNS 重绑定与跨站请求。
- 登录失败会写入 `auth_audit_log`：单个来源 IP 在 15 分钟内失败 10 次、单个账号失败 20 次后临时锁定，控制台子进程重启后限制依然有效。
- 未配置 TLS 证书、也未声明位于 HTTPS 反向代理之后时，公网入口**拒绝启动**，避免明文暴露密码（仅调试可设 `QR_PUBLIC_ALLOW_HTTP=1`）。
- 完整登录会话保存在 PostgreSQL `admin_sessions`，可在「安全」页踢下线。角色分为 `admin` / `operator` / `viewer`。

完整安全边界、凭据保管与私密报告流程见 [SECURITY.md](../SECURITY.md)。`admin_sessions` 记录认证入口、MFA 验证结果与身份版本。启用强制 TOTP 后，未满足条件的旧公网会话需要重新登录。

## 环境变量（`/etc/quota-refresh/env`）

| 变量 | 说明 |
| --- | --- |
| `QR_CONSOLE_PORT` / `QR_CONSOLE_ORIGIN` | 默认端口 8765。设为 0 表示仅运行 worker。显式 origin 必须是带端口的 HTTP 回环地址 |
| `QR_GOOGLE_CLIENT_ID` | Antigravity 网页授权使用的 OAuth 客户端 ID，需自行配置 |
| `QR_GOOGLE_CLIENT_SECRET_FILE` / `QR_GOOGLE_CLIENT_SECRET` | 优先使用 qrefresh 可读的 0600 文件。已有刷新令牌需匹配签发客户端，未配置时可在运行器使用官方 agy 登录 |
| `QR_ALERT_ALLOW_HTTP` | 设为 1 时允许明文告警。默认使用 HTTPS，拒绝重定向 |
| `QR_ALERT_ALLOW_PRIVATE` | 设为 1 时允许自托管私网目标，按需开启 |
| `QR_ALERT_ALLOWED_HOSTS` | 逗号分隔的主机、域名后缀或 CIDR。URL 主机匹配时还允许明文 HTTP，即使 `QR_ALERT_ALLOW_HTTP=0`。明文会暴露凭据，请缩小例外范围 |
| `QR_ALERT_USE_PROXY` | 设为 1 时使用环境代理，由代理承担目标 DNS 与出站访问控制 |
| `QR_DISABLE_CLIENT_HINT` | 设为 1 时停止保存和显示客户端路径。两端也可单次使用 `-NoClientHint` / `--no-client-hint`，执行 `quota-refresh clear-client-hint` 可删除服务器原有提示 |
| `QR_PUBLIC_PORT` | 公网入口端口，留空或 `0` 表示关闭（默认关闭） |
| `QR_PUBLIC_BIND` | 公网入口监听地址，默认 `0.0.0.0`；位于反向代理/隧道之后时用 `127.0.0.1`；IPv6 用 `::` |
| `QR_TLS_CERT` / `QR_TLS_KEY` | 内置 TLS 的证书与私钥（自签 IP 证书或域名证书） |
| `QR_TRUST_PROXY=1` | 由本机反向代理或隧道终止 HTTPS，信任其 `X-Forwarded-Proto/For` |
| `QR_TRUSTED_PROXIES` | 可选，额外信任的代理网段（CIDR，逗号分隔）；默认只信任回环 |
| `QR_PUBLIC_ORIGINS` | 允许的访问源，如 `https://quota.example.com`；设置后默认关闭裸 IP 访问 |
| `QR_ALLOW_BARE_IP` | 是否允许通过裸 IP 访问（未配置域名时默认允许） |
| `QR_PUBLIC_REQUIRE_TOTP` | 公网入口是否强制要求绑定 TOTP（默认 `1` 开启；仅显式设为 `0` / `false` / `off` 时放宽） |
| `QR_TURNSTILE_SITE_KEY` / `QR_TURNSTILE_SECRET_KEY` | 可选的免费 Cloudflare Turnstile 人机验证 |
| `QR_PUBLIC_IP` | 可选，仅用于在「设置 → 访问与连接」中展示访问地址 |

`sudo -u qrefresh -H /usr/local/bin/quota-refresh access`（或本机 `& "$env:LOCALAPPDATA\QuotaRefresh\quota-refresh.ps1" access` / `"$HOME/.local/bin/quota-refresh.sh" access`）会输出两个入口的生效配置、证书信息与配置问题。

## 方案一：公网 IP + 内置自签 TLS（零成本、无需域名）

```sh
sudo -u qrefresh -H /usr/local/bin/quota-refresh gen-tls --ip <公网IP>
sudo -u qrefresh -H /usr/local/bin/quota-refresh admin create admin --totp   # 或经 SSH 进入「安全」页创建
sudo tee -a /etc/quota-refresh/env >/dev/null <<'EOF'
QR_PUBLIC_PORT=9443
QR_PUBLIC_BIND=0.0.0.0
QR_TLS_CERT=/var/lib/quota-refresh/tls/console.crt
QR_TLS_KEY=/var/lib/quota-refresh/tls/console.key
EOF
# 查看适用于当前 QR_PUBLIC_PORT 的 ufw / firewalld / iptables / nftables 放行命令（同时在云安全组放行 TCP 9443）：
sudo -u qrefresh -H /usr/local/bin/quota-refresh access --firewall-hint
sudo systemctl restart quota-refresh-worker
```

浏览器首次访问会提示证书不受信任，核对「设置 → 访问与连接」或 `/usr/local/bin/quota-refresh access` 显示的 SHA-256 指纹一致后继续。

## 方案二：域名 + HTTPS

**A. Caddy 自动证书（推荐）**：Caddy 监听 80/443 并反代到本机公网入口。

```
quota.example.com {
    reverse_proxy 127.0.0.1:9443
}
```

```sh
QR_PUBLIC_PORT=9443
QR_PUBLIC_BIND=127.0.0.1
QR_TRUST_PROXY=1
QR_PUBLIC_ORIGINS=https://quota.example.com
```

**B. 自备域名证书**：把 `fullchain.pem` / `privkey.pem` 复制到 `/var/lib/quota-refresh/tls/` 并 `chown qrefresh`（服务运行在 `ProtectSystem=strict` 沙箱中，无法读取 `/etc/letsencrypt` 的 root-only 文件），然后设置 `QR_TLS_CERT` / `QR_TLS_KEY` 与 `QR_PUBLIC_ORIGINS=https://quota.example.com:9443`。certbot 续期后用 `--deploy-hook` 复制新证书；控制台子进程按需启动，会自动加载新证书。

## 方案三：Cloudflare Tunnel（零入站端口）

```sh
cloudflared tunnel create quota
cloudflared tunnel route dns quota quota.example.com
# ~/.cloudflared/config.yml: ingress -> service: http://127.0.0.1:9443
QR_PUBLIC_PORT=9443
QR_PUBLIC_BIND=127.0.0.1
QR_TRUST_PROXY=1
QR_PUBLIC_ORIGINS=https://quota.example.com
```

## 出入站规则

| 方向 | 端口 | 用途 | 是否需要 |
| --- | --- | --- | --- |
| 入站 | TCP 22 | SSH 运维与隧道 | 必需（建议限制来源） |
| 入站 | TCP 9443（可自定义） | 公网 IP + 内置 TLS | 仅方案一 / 方案二 B |
| 入站 | TCP 80/443 | Caddy 证书与 HTTPS | 仅方案二 A |
| 入站 | 8765 / 1455 / 5432 | SSH 入口、OAuth 回调、数据库 | **禁止**对公网开放 |
| 出站 | TCP 443 | OpenAI / Google / Anthropic 接口、价表、Turnstile、Cloudflare Tunnel | 必需 |
| 出站 | UDP/TCP 53 | DNS | 必需 |

服务以非 root 用户运行，不能监听 1024 以下端口；需要 443 时使用方案二。请同时放行云服务商安全组 / 网络防火墙与服务器本机防火墙（`ufw`、`firewalld` 或 `iptables`；若系统默认 `INPUT` 链末尾含 `REJECT`，放行规则需插在其之前）。

## Google OAuth 注册与回调

用自己的 Google 客户端注册实际使用的回调 URI，精确匹配协议、主机、端口和路径。

| 入口 | 注册的 URI | 操作 |
| --- | --- | --- |
| SSH 隧道 | `http://127.0.0.1:8765/auth/callback` | 使用浏览器实际访问的本地转发端口。即使用 `localhost` 打开页面，回调仍使用 `127.0.0.1`。改端口后同步更新注册值 |
| 公网或没有 SSH 回环回调的完整登录 | `https://antigravity.google/oauth-callback` | 将授权码或完整回调地址粘贴回管理台，保护其中的 `code` 和 `state` |

请求使用 PKCE、`access_type=offline` 和 `prompt=consent`。实际 Scope 为 `openid` 和以下六个 URI。

- `https://www.googleapis.com/auth/cloud-platform`
- `https://www.googleapis.com/auth/userinfo.email`
- `https://www.googleapis.com/auth/userinfo.profile`
- `https://www.googleapis.com/auth/cclog`
- `https://www.googleapis.com/auth/experimentsandconfigs`
- `https://www.googleapis.com/auth/aicode`

客户端须能注册所选回调并获准申请上述权限。无法满足时使用运行器原生登录。已有刷新令牌需要匹配签发客户端。

## 公网访问时的 OAuth 登录

Codex 网页授权的回调地址固定为 `http://127.0.0.1:1455/auth/callback`。通过公网入口操作时，浏览器授权后会跳转到该地址并显示无法连接，这是预期行为：复制地址栏完整链接粘贴回管理台即可，服务端通过出站 443 完成 PKCE 换取令牌。Antigravity 公网授权可粘贴一次性授权码或完整回调地址；Claude 授权页会显示 `授权码#state`，整段粘贴即可（SSH 与公网入口操作相同，无需转发端口）。

## 自检、告警与回滚

吊销 SSH 会话或执行归档恢复会更换会话标记，此前签发的 SSH 单次链接和初始化令牌也会作废。

`doctor` 在向本机管理台发凭据之前校验 `/health` 的 `X-QR-Instance`，禁止自动重定向。公网自检只读取健康页和登录页。内置 TLS 通过本机监听端口连接，使用 `QR_PUBLIC_ORIGINS` 中第一个 HTTPS 源的域名发送 SNI、校验证书主机名，并以该源的地址和端口发送 HTTP Host。完整证书链校验始终开启。没有 HTTPS 源时按本机地址校验，默认自签证书需包含回环 IP。反代模式对本机回环地址发起带合法 Host 和 `X-Forwarded-Proto: https` 的探测，外部请求仍需 HTTPS。没有活跃管理员、强制策略下没有可登录的管理员或 TOTP 无法解密，都会使公网就绪检查失败。

告警默认关闭。切换渠道时重新填写 URL、凭据和目标标识。更换 URL 会清空旧凭据和旧目标标识，更换 Chat ID、Bark 设备密钥或 ntfy Topic 也需重填认证凭据。环境策略使已保存地址失效时会停止投递，包含测试消息。数据库认领失败时自动投递停止并记录错误。

活跃 worker 约 60 秒检查一次。启用离线或临期告警时，空闲 Sentinel 约 300 秒唤醒一次，关闭相关告警时没有额外唤醒。离线阈值也是 300 秒，实际发现可能超过五分钟。所有运行器同时停机时无法自报故障。请在独立主机监测运行器心跳、服务状态和管理台 `/health`。Compose 的 worker 每日自检跳过独立 console，请同时监测其容器健康状态。

远端备份建议通过 `--passphrase-file` 指定服务器上的私有口令文件。先停止所有写入方。多运行器共享库时，含数据库与 `console.key` / TOTP 核验的完整备份恢复须在持有 `console.key` 的管理台主节点执行，独立 worker-only 节点单独同步各自 `STATE`。归档必须匹配 `QR_RUNNER`，覆盖恢复会核对本机活跃账号的 `generation`、`.login-id` 和对应厂商的凭据结构。失败时尝试回退数据库和 STATE。

`sudo sh deploy/install.sh --rollback` 仅切换通过兼容性检查的应用、启动器、systemd 单元和内置任务。数据库、STATE、外部 CLI 与环境配置保持原状。重启或自检失败会尝试切回。跨版本恢复、救援副本与 Compose 步骤见 [中文运维说明](../README.zh-CN.md#备份与归档恢复)（[English README](../README.md#backup-and-archive-restore)）。

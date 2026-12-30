<div align="center">

# Quota Refresh

### 自动刷新 AI 账号的 5 小时与周限额，还能定时测智或测指纹（[dubias](https://github.com/Ikaleio/dubias)）

面向 Codex、Antigravity 与 Claude 的自托管订阅额度调度器与统一 Web 管理台

[![Version](https://img.shields.io/badge/version-1.1.0-0ea5e9.svg)](https://github.com/cloudfortree/quota-refresh/releases/tag/v1.1.0)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-2563eb.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](#支持环境)
[![PostgreSQL 18](https://img.shields.io/badge/postgresql-18-336791.svg)](#支持环境)
[![CI](https://github.com/cloudfortree/quota-refresh/actions/workflows/ci.yml/badge.svg)](https://github.com/cloudfortree/quota-refresh/actions/workflows/ci.yml)

[English](README.md) · **简体中文**

[项目简介](#项目简介) · [核心功能](#核心功能) · [Web 管理台](#web-管理台) · [快速开始](#快速开始) · [登录与导入](#登录与凭据导入) · [备份与恢复](#备份与归档恢复) · [安全说明](SECURITY.md)

</div>

---

## 项目简介

**Codex**、**Antigravity** 与 **Claude** 等 AI 编程订阅通常按滚动 5 小时与周限窗口刷新额度，部分套餐还会发放有时效的重置卡或限额重置权益。如果只靠人工盯时间，或是新窗口开放后忘记发第一条消息，往往会白白浪费数小时的已付费周期。

**Quota Refresh** 是一款轻量、自托管的后台调度器与 Web 管理台，可把多厂商、多账号集中到同一面板中管理。Linux 运行器在隔离的本地私有 `STATE` 目录中分别保存各账号的官方原生客户端凭据，PostgreSQL 保存额度快照、调度策略与审计记录；当窗口就绪时，调度器自动发送一条极简只读唤醒消息（默认 `Output OK only`），让下一轮周期准时开始计时。

### 厂商能力一览

| 厂商 | 监控窗口 | 唤醒方式 | 重置卡 / 限额重置 | 登录与接入方式 |
| --- | --- | --- | --- | --- |
| **Codex** | 5 小时 · 周额度 | 官方 `codex` CLI（`low` 推理、禁工具） | 方案 A 临期兜底 + 可选智能提前兑换 | 网页 OAuth（PKCE）、批量导入、SSH 同步、终端 / 设备码 |
| **Antigravity** | 分池 5 小时 · 周额度 | 官方 `agy` CLI（`--mode plan`、严格禁工具） | — | 自配 Google OAuth、批量导入、SSH 同步、终端（`agy`） |
| **Claude** | 5 小时 · 周额度 · Opus / Sonnet | 官方 `claude -p`（Haiku、无工具 / 无 MCP） | 限额重置自动使用（阻塞 / 临期 / 智能） | 网页 OAuth（`code#state`）、批量导入、SSH 同步、终端（`claude`） |

### 架构总览

```mermaid
flowchart LR
    U["运维浏览器 / 本机脚本"] -->|"SSH 隧道 127.0.0.1:8765（默认）"| S["哨兵进程与 Web 管理台（闲时约 8 MiB RSS）"]
    U -.->|"可选公网 HTTPS + 强制 TOTP"| S
    S --> DB[("PostgreSQL 18（快照 · 策略 · 审计）")]
    S --> ST["隔离本地 STATE（0700 分账号凭据）"]
    S --> CLI["官方原生 CLI（codex · agy · claude）"]
    S -.->|"可选脱敏告警（默认关闭）"| AL["Webhook · Telegram · Bark · ntfy · 企业微信 · 飞书"]
```

> [!NOTE]
> 本项目采用 [GPL-3.0-only](LICENSE) 许可证。部署前请先阅读 [安全说明](SECURITY.md) 与 [第三方声明](THIRD_PARTY_NOTICES)。

---

## 核心功能

### ⚡ 智能额度调度与极简唤醒
- **多厂商窗口自动刷新**：按厂商实际返回的 5 小时与周窗口自动安排复查（支持仅有周限的订阅）。同一额度组多个窗口同时就绪时仅发送一条极简只读唤醒消息（默认 `Output OK only`，可选 `Reply OK only` / `Reply 1`），并分别核对各窗口计时是否推进。
- **浮空未计时与防抽风回退加固**：基于独立额度观测时间戳（`observed_at`）统一识别 Antigravity 与 Codex 的浮空 `now + duration` 占位，通过逐窗锚点、双向 `±6 秒` 抖动观察与 30 分钟滚动自动唤醒总上限应对抽风回退和分裂脑，并在管理台全部视图统一展示逐窗等待状态。
- **每个额度池独立控制**：账号详情页可单独开关任意额度池，对同时含 5 小时与周限的池选择「5h + 周限」或「仅周限」，也支持在设置中批量应用调度策略。
- **官方目录、价表与生命周期选型**：自动拉取 OpenAI、Google Gemini、Anthropic Claude、Google Cloud Model Garden 与 Antigravity 官方公开价表及退役公告，自动排除已退役或即将下线的模型，按组内可比文本价格与最低推理等级（`low`）选出低成本模型。

### 🎯 重置卡、提前重置探测与模型测智
- **Codex 重置卡兑换（方案 A）**：默认到期前 300 秒兜底；开启智能兑换后，当耗尽的 5 小时或周额度池自然重置晚于卡到期时，可提前兑换最早到期的一张卡，并通过持久化请求 UUID 幂等回放。
- **Claude 限额重置自动化**：通过官方只读 `/api/oauth/usage` 读取额度与重置发放，仅在服务端返回 `usable_now` 且为 `next_grant_id` 时触发 `reset_rate_limits`，支持阻塞立即用、临期兜底与可选智能提前用。
- **跨账号提前重置探测**：常规基准默认 `600 秒`、加速下限 `60 秒`、比例退避档位 `[0.25, 0.5]`（全部可自定义）。支持全员满额计时账号参与确认与旧波次原位跨工作区升级，依据官方窗口重置时间、重置卡 `grantedAt` 守恒、套餐标识与实时 `loadCodeAssist` 复核区分同工作区与全球重置，并在最外层事务提交后统一派发告警。
- **内置模型指纹与测智模板**：可选开启定时推理测智、极短接梗预设 `dingdongji`（含严格关键字判分）以及基于 [dubias](https://github.com/Ikaleio/dubias) 的模型指纹检测（默认关闭），支持留存历史结果并在前端快速对比。

### 🔐 安全优先的自托管设计
- **SSH 隧道 + 可选公网双入口**：默认仅监听服务器回环 `127.0.0.1:8765`（签名一次性票据，12 小时空闲 / 7 天绝对过期）。按需开启的公网入口强制要求 `scrypt` 密码 + 离线 RFC 6238 TOTP（`QR_PUBLIC_REQUIRE_TOTP=1`，首次初始化两阶段扫码校验）+ RBAC 角色（`admin` / `operator` / `viewer`）+ 持久化限流，支持内置 TLS、Caddy 反代与 Cloudflare Tunnel。
- **严格前端与凭据脱敏**：管理台基于纯 HTML + CSS 构建，启用 `default-src 'none'` 严格 CSP；日志、数据库错误、测智摘要与告警统一脱敏；`console.key` 轮换全程受跨进程文件锁保护并核对数据库指纹。
- **目标校验外发告警（默认关闭）**：支持 Webhook、Telegram、Bark、ntfy、企业微信与飞书，默认强制 HTTPS、禁止重定向、解析后锁定公网 IP、严格绑定目标与凭据，并提供表单乐观版本校验。

### 🛠️ 面向生产的运维体验
- **极低闲时开销**：原生 Linux 部署下仅哨兵进程常驻、单个 libpq 连接等待通知时约 `8 MiB` RSS。
- **确定性身份去重**：基于不可变身份要素（`provider + user_id + workspace_id`）计算 `SHA-256` 主键，重复授权自动归并，按「邮箱 · 套餐徽章（工作区）」清晰展示（如 `user@example.com · PLUS`）。
- **多形态部署与可验证恢复**：支持原生 Linux `systemd`、多运行器 `--worker-only`（`QR_CONSOLE_PORT=0`）、Docker Compose、`QRBK2` / `age` 加密备份与离线凭据核验恢复，以及带清单校验的 `--rollback` 回滚。
- **个人配置与通用代码隔离**：仓库不含任何个人服务器地址、私钥路径或账号信息，Windows PowerShell 与 Linux/macOS 本地脚本均从用户配置目录读取参数。

---

## Web 管理台

| 页面 | 主要能力 |
| --- | --- |
| **总览** | 就绪账号、额度窗口、重置卡与运行器 KPI；未来 72 小时额度刷新 / 临期卡 / 计划任务时间线；按厂商与额度组统计的平均剩余与最近动态 |
| **账号与配额** | 按厂商、套餐徽章、额度组与状态筛选搜索；支持卡片 / 表格 / 额度矩阵三种视图与批量操作；详情页提供趋势图、采集记录、重置卡明细与分池开关 |
| **登录与导入** | 单个或批量网页 OAuth、多文件凭据批量导入（单次最多 50 个账号）、本机 SSH 同步指令、终端登录指令及待授权槽位进度 |
| **动态与日志** | 查看进行中的唤醒 / 兑换任务、即将执行的额度检查、登录与导入会话、全球重置探测状态，以及合并筛选的运行与审计日志 |
| **设置** | 界面偏好（主题、密度、时区、默认视图、阈值、自动刷新）、批量调度策略、全球重置探测、访问指南、外发告警（仅管理员）、扩展任务与运行器 |
| **安全** | 管理员账号与角色管理（`admin` / `operator` / `viewer`）、TOTP 绑定/重置、活跃会话踢下线、吊销全部 SSH 会话与安全审计日志 |

---

## 快速开始

> [!IMPORTANT]
> 仅接入你自己拥有或获得明确授权管理的订阅。**授权后自动调度可能发送真实唤醒请求并消耗实际额度，Codex 和 Claude 的自动兑换也会消耗不可撤销的权益。** 若只想只读查看额度，请在授权前先进入对应槽位的调度策略，关闭自动唤醒与自动兑换并保存。

### 方式一：原生 Linux 服务器部署（推荐）

1. **在 Linux 服务器源码根目录安装**，等待首个运行器心跳与管理台就绪后执行只读自检：

~~~sh
sudo sh deploy/install.sh
sudo -u qrefresh -H /usr/local/bin/quota-refresh wait-ready
sudo -u qrefresh -H /usr/local/bin/quota-refresh doctor
~~~

2. **在本机建立 SSH 隧道**（把 `my-server` 替换为已核对过主机指纹的 SSH 别名，服务器管理台仅监听回环地址）：

~~~sh
ssh -o ExitOnForwardFailure=yes -N -L 127.0.0.1:8765:127.0.0.1:8765 my-server
~~~

3. **在服务器另一个终端签发一次性链接**，复制到建立隧道的本机浏览器打开（默认 300 秒有效、仅限单次使用，请勿转发）：

~~~sh
sudo -u qrefresh -H /usr/local/bin/quota-refresh console-url --origin http://127.0.0.1:8765
~~~

4. **完成首个账号授权**：首页默认保留三家厂商的预建槽位，点击「首次使用引导清单」中的入口完成一个槽位的授权（未配置 Google OAuth 时，可在运行器使用 `agy` 终端登录）。首个账号激活后，引导清单自动隐藏。
5. **查看运行状态**：在总览查看实时额度与心跳，或在服务器运行以下命令（后续操作请使用输出中的完整账号 ID）：

~~~sh
sudo -u qrefresh -H /usr/local/bin/quota-refresh status
~~~

### 方式二：Docker Compose 部署

先在 `0700` 受保护目录中创建数据库口令文件（已有数据库请沿用原口令）。口令文件权限设为 `0444` 以便数据库与应用容器内的不同 UID 读取：

~~~sh
install -d -m 0700 .secrets
test -e .secrets/db-password || (umask 077 && openssl rand -hex 32 > .secrets/db-password)
chmod 0444 .secrets/db-password
export QR_DB_SECRET_FILE="$(pwd)/.secrets/db-password"
export QR_TZ=UTC
docker compose up --build -d
docker compose exec console quota-refresh wait-ready
docker compose exec console quota-refresh doctor
docker compose exec console quota-refresh console-url --origin http://127.0.0.1:8765
~~~

控制台仅发布至宿主机 `127.0.0.1:8765`（跨机访问请通过 SSH 隧道）。`init` 初始化表结构并预建槽位，`worker` 与 `console` 共用 `profiles` 卷，`worker` 以 `QR_CONSOLE_PORT=0` 模式运行。内置 `prune-history` 与 `daily-doctor` 每日执行。**worker 每日 Doctor 跳过独立 console 容器的存活检查**；`console` 容器每 30 秒向回环端口发起只读 `GET /health`，连续三次失败即标为 `unhealthy`，请通过 `docker compose ps` 与外部监控检查。自定义 Google OAuth 或告警策略时，将环境变量写入 `x-app.environment` 并按需挂载只读密钥文件。

---

## 详细说明

### 支持环境

| 组件 | 目标环境 | 前置条件 |
| --- | --- | --- |
| 原生服务器 | Debian 12 / 13、Ubuntu 24.04 LTS（`x86_64` 或 `ARM64`） | `systemd`、`/usr/bin/python3` 3.10+、`sudo` 或 `root`。软件源需提供 `python3-psycopg` 与 `python3-psycopg-c`（可用 `apt-cache policy` 检查） |
| 其他 Debian / Ubuntu | Python 3.10 为语法下限 | 仍需核对系统包、`systemd` 与原生 CLI 架构；缺包时建议使用 Docker Compose |
| Docker Compose | Linux 主机、Docker Engine + Compose v2、PostgreSQL 18 | 具备容器与卷权限，并提供独立数据库口令文件 |
| Windows 客户端 | PowerShell 7（`pwsh`）、OpenSSH、`tar` | 部署使用本地源码；Git 工作树需安装 `git` |
| macOS / Linux 客户端 | POSIX `sh`、Python 3.10+、OpenSSH | 使用下方本地安装脚本；部署需 `scp`，Git 工作树需安装 `git` |

安装阶段需访问发行版软件源、固定版本的原生客户端发布包及 npm registry；运行时需访问厂商 HTTPS 接口、价表与模型目录，并按需开放告警与登录服务出站访问。详见 [接入与环境变量](deploy/ACCESS.md)。

> [!TIP]
> **闲时内存测量口径**：约 `8 MiB` RSS 是 Linux 原生部署下仅哨兵进程常驻、单个 libpq 连接等待通知、子进程已退出且无管理台请求时的参考值。复测命令：`ps -o pid,rss,cmd -p "$(systemctl show quota-refresh-worker -p MainPID --value)"`（不包含 PostgreSQL、活跃工作进程、厂商 CLI 与容器开销）。

---

### 登录与凭据导入

| 登录 / 凭据方式 | 适用厂商 | 操作说明 |
| --- | --- | --- |
| **1. 网页 OAuth（PKCE）** | Codex | 在已有槽位发起授权；SSH 管理台支持回环自动回调，公网浏览器可将完整回调地址粘贴回面板 |
| **2. 网页内联 Google OAuth** | Antigravity | 需自配 `QR_GOOGLE_CLIENT_ID` 与 `QR_GOOGLE_CLIENT_SECRET_FILE`（推荐）或 `QR_GOOGLE_CLIENT_SECRET`。SSH 注册 `http://127.0.0.1:8765/auth/callback`，公网注册 `https://antigravity.google/oauth-callback`，详见 [实际请求的七项 Scope 与回调](deploy/ACCESS.md#google-oauth-注册与回调)。未配置时可用 `antigravity-login` 或兼容导入 |
| **3. Claude 网页 OAuth（推荐）** | Claude | 官方订阅授权流程（Pro / Max / Team / Enterprise，支持单个与批量）。粘贴完整 `code#state`，经只读 `/api/oauth/usage` 核验后原子激活 |
| **4. 凭据批量导入** | 全部 | 支持粘贴或多文件上传（单次最多 50 个账号），兼容每行一个 `refresh_token`、`auth.json`、`~/.claude/.credentials.json`、`antigravity-oauth-token`、Antigravity Tools 文件与 Cockpit 导出 JSON，逐条核验并自动回滚失败项 |
| **5. 本机盘点与 SSH 同步** | 全部 | 通过本地运维脚本执行 `list-local` 脱敏盘点与 `sync-local -Provider codex`（或 `--provider codex` / `antigravity` / `claude`）一键同步 |
| **6. 终端授权与设备码** | 全部 | 使用 `codex-login` / `antigravity-login` / `claude-login` 加完整槽位 ID；Codex 设备码可作为备选 |

- **非订阅凭据拦截**：API Key（含 Anthropic API Key、第三方网关）与仅具推理权限的 `claude setup-token`（`sk-ant-oat`）无订阅额度窗口，导入时会自动识别并拒绝。
- **身份核对与权限边界**：重新授权会校验用户与已绑定工作区，确需更换账号时请先执行「重置身份绑定」。`operator` 可授权已有空闲槽位，新建槽位与导入凭据需 `admin`。

---

### 可选本地运维脚本

两端脚本均启用 `StrictHostKeyChecking=yes`。首次使用前先用原生 `ssh my-server` 核对主机指纹并写入 `known_hosts`。脚本需要可用于批处理的 SSH 认证与非交互式 `sudo -n` 权限（可用 `sudo -n -u qrefresh -H /usr/local/bin/quota-refresh console-id` 验证）；远程安装与验收还需 `root` 执行上传的安装脚本，仅授予受信任的运维账号。

#### Windows（PowerShell 7）

在源码根目录运行（`-AddToPath` 可选，将脚本目录加入用户 `PATH`）：

~~~powershell
pwsh -NoProfile -File deploy\quota-refresh.ps1 install-local -AddToPath
pwsh -NoProfile -File "$env:LOCALAPPDATA\QuotaRefresh\quota-refresh.ps1" ssh-check -Server my-server
~~~

在 Windows CMD 中：

~~~bat
pwsh -NoProfile -File "%LOCALAPPDATA%\QuotaRefresh\quota-refresh.ps1" ssh-check -Server my-server
~~~

#### Linux / macOS（POSIX `sh`）

~~~sh
sh deploy/quota-refresh.sh install-local
export PATH="$HOME/.local/bin:$PATH"
"$HOME/.local/bin/quota-refresh.sh" ssh-check --server my-server
~~~

可将 `export PATH="$HOME/.local/bin:$PATH"` 写入 shell 启动文件。macOS 上的 Claude Code 可能将凭据存于 Keychain，而 `list-local` / `sync-local` 仅读文件；若缺少 `~/.claude/.credentials.json`，请改用 `claude-login`、网页授权或导入导出的凭据。

#### 连接配置与客户端路径隐私

将 [remote.example.json](deploy/remote.example.json) 复制至 `%LOCALAPPDATA%\QuotaRefresh\remote.json`（Windows）或 `${XDG_CONFIG_HOME:-$HOME/.config}/quota-refresh/remote.json`（POSIX），建议权限 `0600`：

~~~json
{"server": "my-server", "localPort": 8765, "remotePort": 8765}
~~~

可选配置 `identityFile`、`sshPort`，也可用 `-ConfigPath` / `--config`、`-Server` / `--server`、`QR_REMOTE_CONFIG` 或 `QR_REMOTE_SERVER` 覆盖。配置完成后两端均可使用 `ssh-check`、`doctor`、`console`、`status`（`connected` 表示 SSH 连通，`cli_missing` 表示服务端未安装，`sudo_denied` 表示 sudo 权限不足）。默认仅转发管理台端口，仅在需要转发 `1455` 时加 `-OAuthForward` 或 `--oauth-forward`。

`console` 与 `login-url` 默认会把本机脚本绝对路径写入服务器 `STATE` 中的 `ssh_client_hint.json`，仅用于在 SSH 登录页生成便捷命令。可通过环境变量 `QR_DISABLE_CLIENT_HINT=1`（客户端或服务端）或单次参数 `-NoClientHint` / `--no-client-hint` 关闭，并可用 `quota-refresh clear-client-hint` 清除已有记录。公网入口默认关闭，启用前请先阅读 [deploy/ACCESS.md](deploy/ACCESS.md)。

---

### 各厂商支持细节

#### Codex（OpenAI）
- **凭据机制**：按账号在本地私有 `STATE` 中隔离存放 ChatGPT 订阅 OAuth 凭据（`auth.json`），支持网页 PKCE 授权、批量导入、SSH 同步与终端 / 设备码登录。
- **额度采集**：通过官方 `codex app-server` JSON-RPC 接口调用 `account/read` 与 `account/rateLimits/read` 读取 5 小时 / 周窗口与重置卡详情，并在本地缓存模型目录。
- **唤醒方式**：通过 `thread/start` 与 `turn/start` 创建临时只读会话（`sandbox="read-only"`、`approvalPolicy="never"`、禁用工具、极简模式下 `summary="none"`、默认最低推理等级 `low`）。
- **重置卡兑换**：调用 `account/rateLimitResetCredit/consume` 并附带持久化幂等 UUID；默认方案 A 到期前 300 秒兜底，开启智能兑换后当耗尽窗口的自然重置晚于卡到期时提前兑换最早到期的一张卡。
- **客户端与出站域名**：`deploy/install-clients.sh` 按 SHA-256 固定安装 `codex` `rust-v0.172.0`（`aarch64` / `x86_64`），需出站访问 `auth.openai.com`、`api.openai.com`、`chatgpt.com`、`developers.openai.com` 与安装期 `github.com`。

#### Antigravity（Google）
- **凭据机制**：按账号在本地私有 `STATE` 中隔离存放 Google OAuth 凭据（`antigravity-oauth-token`），支持自配 Google OAuth、批量导入、SSH 同步与运行器原生 `agy` 终端登录。
- **额度采集**：通过 `agy -p /usage --settings '{"useG1Credits":false}' --output-format json` 读取各额度池的 5 小时与周窗口，并结合 Google `userinfo` 与 `cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` 核验身份与套餐类型。
- **唤醒方式**：以 `--mode plan`、`--disable-slash-commands`、极简 Agent 配置（`qr-minimal`，不兼容时自动回退）、`toolPermission: "strict"` 与 `useG1Credits: false`（不自动消耗 G1 Credits）调用 `agy`，可在各额度池卡片自定义模型。
- **重置权益**：无独立重置卡兑换流程，依赖分池自动刷新与跨账号提前重置探测（`loadCodeAssist` 实时复核）。
- **客户端与出站域名**：`deploy/install-clients.sh` 按 SHA-256 固定安装 `agy` `1.5.20`（`arm64` / `x64`），需出站访问 `accounts.google.com`、`oauth2.googleapis.com`、`www.googleapis.com`、`cloudcode-pa.googleapis.com`、`aistudio.google.com`、`cloud.google.com`、`antigravity.google` 与安装期 `github.com`。

#### Claude（Anthropic）
- **凭据机制**：使用 Claude Code 订阅 OAuth 授权（`claudeAiOauth`），由调度器以官方 client id 统一刷新，确保轮换的 refresh token 仅由单一持有者保管，官方 CLI 仅获得短期 `CLAUDE_CODE_OAUTH_TOKEN`。
- **额度采集**：单次只读 `GET /api/oauth/usage?cedar_ember=1&skip_spend=1` 同时读取 5 小时 / 周窗口、Opus / Sonnet 周上限及限额重置计划；遇到 429 时严格按 `Retry-After` 退避。
- **唤醒方式**：通过 `claude -p` 打印模式发送 Haiku 极简消息（无工具、无会话持久化、无 MCP），可在额度池卡片自定义模型。
- **限额重置**：仅在服务端返回 `usable_now` 且匹配 `next_grant_id` 时调用 `POST /api/organizations/{org}/reset_rate_limits`，按优先级执行：① 覆盖限额已耗尽且自然重置晚于到期时立即使用；② 到期前临期提前量兜底；③ 开启智能后，限额耗尽且剩余等待超过窗口一半且大于 30 分钟时提前使用。`not_limited` / `cooldown` 换新请求 ID 稍后重试，传输中断用原请求 ID 幂等回放。
- **客户端与出站域名**：`deploy/install-clients.sh` 按 SHA-512 固定安装 Claude Code `2.1.337`（`arm64` / `x64`），需出站访问 `api.anthropic.com`、`platform.claude.com`、`claude.com` 与安装期 `registry.npmjs.org`。

---

### 部署、多运行器与存活监控

- **原生配置与多运行器（`--worker-only`）**：原生部署从 `/etc/quota-refresh/env`（`root:qrefresh`，权限 `0640`）读取配置。扩展第二台运行器时设置唯一 `QR_RUNNER`、共享数据库与 `QR_CONSOLE_PORT=0`，执行 `sudo sh deploy/install.sh --worker-only`。独立的 worker-only 运行器保持各自本地 `STATE`，无需复制主管理台的 `console.key`：普通调度与查询命令（`status`、`prune`、`worker` 及 worker-only `doctor`）不依赖管理台主密钥；而管理台监听进程、`admin` 命令与 `console-key --rotate` 始终强制核对数据库密钥指纹。
- **受控白名单打包**：从本地源码运行 `quota-refresh install --verify`（POSIX）或 `quota-refresh install -Verify`（PowerShell）严格按 [deploy/package.files](deploy/package.files) 打包（Git 工作树同时核对索引），解包前校验归档与成员列表 SHA-256，完成安装并执行远端隔离验收。
- **公网首次初始化**：通过 `admin bootstrap-token` 签发一次性令牌，提交后仅展示 TOTP 二维码且不签发会话，15 分钟内完成首次 6 位动态口令验证后才建立已验证 MFA 的管理员会话；CLI 创建管理员后网页初始化入口即刻关闭。
- **主密钥轮换**：`console-key --rotate` 使用跨进程文件锁覆盖全生命周期，按操作保存私有 `.console.key.pending.<op>.<fingerprint>` 候选文件。恢复完成前请保留全部候选文件；异常处理见 [deploy/ACCESS.md](deploy/ACCESS.md)。
- **告警与外部存活监控**：切换渠道或目标时需重填凭据；`QR_ALERT_ALLOWED_HOSTS` 对匹配主机同时放行明文 HTTP；目标失效、配置读取失败或数据库认领异常时暂停自动投递。活跃 worker 约每 60 秒检查告警，空闲 Sentinel 在启用离线/临期告警时约每 300 秒唤醒一次（离线阈值同为 300 秒，发现延迟可能超过 5 分钟；所有运行器停机时无法自报故障）。请在独立故障域部署外部监控检查运行器心跳与 `/health`。
- **安全漏洞报告**：请遵循 [SECURITY.md](SECURITY.md#reporting-a-vulnerability)，切勿在公开 Issue 中披露复现细节或凭据。

---

### 高影响操作

执行前请务必核对完整账号 ID 与影响范围（表中 `ID`、`CARD`、`FILE` 均为占位符）：

| 操作 | POSIX 客户端 | PowerShell 客户端 | 影响 |
| --- | --- | --- | --- |
| 实测唤醒 | `quota-refresh wake-test --account ID` | `quota-refresh wake-test -Account ID` | 发送真实厂商请求，消耗实际额度 |
| 兑换重置权益 | `quota-refresh redeem-card --account ID --card CARD` | `quota-refresh redeem-card -Account ID -CardId CARD` | 使用指定权益，成功后不可撤销 |
| 轮换管理密钥 | `quota-refresh console-key --rotate` | `quota-refresh console-key -Rotate` | 重加密 TOTP 并吊销全部旧 SSH 会话，请同步更新离线备份 |
| 回收站恢复 | `quota-refresh restore --account ID` | `quota-refresh restore -Account ID` | 移回活跃账号列表；加 `--enable` / `-EnableOnRestore` 恢复调度 |

---

### 备份与归档恢复

> [!CAUTION]
> **归档含数据库、明文 OAuth 刷新令牌和 `console.key`，等同全部账号凭据。** 务必加密存储并保持 `0600` 权限，且仅从可信来源恢复（SQL 会由 `psql` 执行）。

原生安装器自动创建 `/var/backups/quota-refresh/`（`qrefresh:qrefresh`，`0700`）。请在 `STATE` 与仓库之外准备 `qrefresh` 持有、`0600` 权限的非空口令文件，并在密码管理器中留存副本。两个客户端的归档路径与 `--passphrase-file` / `-PassphraseFile` 均指向**服务器路径**（也可在服务端受保护环境中提供 `QR_BACKUP_PASSPHRASE`）；切勿把口令写在命令行参数或 `remote.json` 中。

| 用途 | POSIX 客户端 | PowerShell 客户端 |
| --- | --- | --- |
| 加密备份 | `quota-refresh backup --out FILE --encrypt --passphrase-file KEYFILE` | `quota-refresh backup -BackupOut FILE -Encrypt -PassphraseFile KEYFILE` |
| 校验归档 | `quota-refresh restore --in FILE --dry-run --passphrase-file KEYFILE` | `quota-refresh restore -BackupIn FILE -DryRun -PassphraseFile KEYFILE` |
| 停机后覆盖 | `quota-refresh restore --in FILE --force --passphrase-file KEYFILE` | `quota-refresh restore -BackupIn FILE -Force -PassphraseFile KEYFILE` |

执行备份或恢复前请先停止所有共享该数据库或 `STATE` 的写入者。多运行器共享数据库时，含数据库与 `console.key` 的完整备份/恢复须在持有 `console.key` 的主管理台节点执行，其余独立 worker-only 节点在同一停写时间点分别同步各自本地 `STATE`。本机 systemd 检查无法感知容器、远端主机或手动启动的进程，请单独停写。数据库工具命令行仅传递白名单非敏感参数，密码、`sslpassword` 与 `oauth_client_secret` 均经临时 `0600` libpq 服务文件传递。

~~~sh
archive=/var/backups/quota-refresh/qr-$(date +%Y%m%d-%H%M%S).enc
keyfile=/etc/quota-refresh/backup.passphrase
sudo systemctl stop quota-refresh-worker
sudo -u qrefresh -H /usr/local/bin/quota-refresh backup --out "$archive" --encrypt --passphrase-file "$keyfile"
sudo -u qrefresh -H /usr/local/bin/quota-refresh restore --in "$archive" --dry-run --passphrase-file "$keyfile"
sudo systemctl start quota-refresh-worker
~~~

口令加密采用认证格式 `QRBK2`（PBKDF2 派生独立加密/MAC 密钥、OpenSSL AES-256-CBC + HMAC-SHA256，先验 MAC 再解密）。旧版未认证 OpenSSL 归档须在可信隔离环境中用对应旧版离线迁移。另可安装 `age` 并在服务端设置 `QR_BACKUP_AGE_RECIPIENT` / `QR_BACKUP_AGE_IDENTITY`（勿与口令混用）。

- `--dry-run` 会在 `STATE` 所在文件系统创建并清理私有暂存目录，核验归档运行器与 `QR_RUNNER` 一致并检查路径、数量、大小和 SHA-256。请为展开 SQL 与 `STATE`（加密归档另含临时密文与解密文件）预留足够磁盘空间。此步骤不执行 SQL、不替换现有凭据，也不能证明 TOTP 一定可解密。仅显式空清单且文件数为 0 的空 `STATE` 有效。
- `--force` 与 `--dry-run` 互斥。恢复前请停止所有服务并在归档目录旁预留当前库导出与完整 `STATE` 空间。恢复会保留 `.qr-rescue-*` 救援目录、单事务加载 SQL、移走归档外旧凭据、清零历史会话、更换 SSH 会话标记并核验密钥指纹与 TOTP，成功前还会离线逐一核对本机活跃账号的 `generation`、`.login-id` 及各厂商凭据文件（兼容旧目录）；任何缺失或不匹配都会触发救援回退。离线检查无法证明令牌仍被厂商接受。未授权的新实例允许空 `STATE`，**恢复空 `STATE` 会移走所有现有凭据**。救援副本未加密，请及时转移至安全介质。
- 执行失败时程序尝试自动回退。若遇断电、强制终止或提示回退未完成，请保持停机，用救援目录中的 `database.sql` 与 `state/` 成对核对后手动恢复；仅在确认恢复完成后再启动服务、运行 `wait-ready` 与 `doctor`，并核查账号身份与策略。

#### Compose 备份与恢复

在宿主机准备可供容器 UID/GID `10001:10001` 读写的目录与口令文件；保持 `db` 容器运行并在同一个 shell 中执行（`--no-deps` 避免重跑 `init`）：

~~~sh
sudo install -d -o 10001 -g 10001 -m 0700 /var/backups/quota-refresh
sudo install -o 10001 -g 10001 -m 0600 /etc/quota-refresh/backup.passphrase /etc/quota-refresh/compose.passphrase
qr_archive() {
    docker compose run --rm --no-deps -T \
        -v /var/backups/quota-refresh:/backups \
        -v /etc/quota-refresh/compose.passphrase:/run/qr-pass:ro \
        console "$@" --passphrase-file /run/qr-pass
}
docker compose stop worker console
qr_archive backup --out /backups/compose.enc --encrypt
qr_archive restore --in /backups/compose.enc --dry-run
docker compose start console worker
~~~

确需覆盖恢复时，先执行 `docker compose stop worker console` 并在同一 shell 中执行 `qr_archive restore --in /backups/compose.enc --force`；确认恢复成功后，再执行 `docker compose start console worker`、`docker compose exec console quota-refresh wait-ready` 与 `docker compose exec console quota-refresh doctor`。

---

### 原生应用与部署资源回滚

`sudo sh deploy/install.sh --rollback` 默认回滚至 `/opt/quota-refresh/.previous-release`（也可用 `--rollback RELEASE_ID` 指定版本）。每个发布目录随附应用代码、`systemd` 单元、内置任务、启动器与 `release-manifest.json`。安装器核对 schema 摘要、数据库关键列、内置任务与 CLI 能力，拒绝无清单或不兼容版本，并在重启、`wait-ready` 或 `doctor` 失败时自动切回。数据库内容、`STATE`、`/etc/quota-refresh/env` 与外部 CLI 不随应用回滚，跨 schema 版本请使用匹配的离线备份。

---

### 本地预检与隔离验收

~~~sh
sh deploy/check.sh
~~~

本地预检覆盖 Python 3.10 语法 AST 与当前解释器编译、逐文件 `sh -n`、PowerShell AST（可用时）、`Dockerfile` COPY 与 `.dockerignore` 一致性、LF 换行与 `unittest` 全量套件。Windows 可在 Git Bash 中运行（缺少 IANA 时区数据时安装 `tzdata`）。未启用 PostgreSQL 时跳过 `tests/test_windows.py` 中的 `BoundaryKeyTests`，其余用例使用合成数据与本机回环服务离线运行。

`deploy/verify.sh` 会核验生效版本、部署文件、`systemd` 状态、心跳、`/health` 与 `doctor`，随后在本机创建并清理临时 `qr_verify_*` 数据库（或使用运维者显式提供的 `qr_verify_*` 前缀可丢弃空库 `QR_VERIFY_DSN` / `QR_VERIFY_DB_PASSWORD_FILE`）执行真库零跳过全量回归。GitHub Actions CI 在 Python 3.10、3.11、3.12 上执行预检，并单独运行 PostgreSQL 18 集成测试与 `QRBK2` 加密恢复演练。

---

## 许可证

本项目基于 [GNU General Public License v3.0 only（`GPL-3.0-only`）](LICENSE) 发布。第三方版权与内置题库/模板声明见 [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)。

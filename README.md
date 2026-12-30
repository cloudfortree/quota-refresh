<div align="center">

# Quota Refresh

### Auto-refresh 5-hour & weekly quotas for AI accounts — plus scheduled reasoning probes and model fingerprinting ([dubias](https://github.com/Ikaleio/dubias))

Self-hosted subscription quota scheduler & unified web console for Codex, Antigravity, and Claude

[![Version](https://img.shields.io/badge/version-1.1.0-0ea5e9.svg)](https://github.com/cloudfortree/quota-refresh/releases/tag/v1.1.0)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0--only-2563eb.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](#supported-environments)
[![PostgreSQL 18](https://img.shields.io/badge/postgresql-18-336791.svg)](#supported-environments)
[![CI](https://github.com/cloudfortree/quota-refresh/actions/workflows/ci.yml/badge.svg)](https://github.com/cloudfortree/quota-refresh/actions/workflows/ci.yml)

**English** · [简体中文](README.zh-CN.md)

[Overview](#overview) · [Features](#key-features) · [Web Console](#web-console) · [Quick Start](#quick-start) · [Sign-In Methods](#sign-in-and-credential-import) · [Operations & Backup](#backup-and-archive-restore) · [Security](SECURITY.md)

</div>

---

## Overview

AI coding subscriptions (**Codex**, **Antigravity**, and **Claude**) reset on rolling 5-hour and weekly quota windows, and some plans issue time-limited reset cards or limit resets. Watching timers manually—or forgetting to trigger the start of a newly refreshed window—leaves paid quota unused.

**Quota Refresh** is a lightweight, self-hosted daemon and web console that tracks all of your authorized accounts in one place. Each Linux runner isolates native official client credentials in a private local `STATE` directory, while PostgreSQL stores quota snapshots, schedules, actions, and audit logs. When a window resets, the scheduler sends a minimal read-only wake-up prompt (default `Output OK only`) so the next rolling cycle starts on time.

### Provider Support at a Glance

| Provider | Tracked Windows | Wake-Up Strategy | Reset Cards / Grants | Sign-In Options |
| --- | --- | --- | --- | --- |
| **Codex** | 5-hour · Weekly | Official `codex` CLI (`low` effort, tools disabled) | Auto-redeem Plan A + optional smart early use | Web OAuth (PKCE), Batch Import, SSH Sync, Terminal / Device Code |
| **Antigravity** | Per-pool 5-hour · Weekly | Official `agy` CLI (`--mode plan`, strict tools) | — | Deployer Google OAuth, Batch Import, SSH Sync, Terminal (`agy`) |
| **Claude** | 5-hour · Weekly · Opus / Sonnet | Official `claude -p` (Haiku, no tools / no MCP) | Limit-reset automation (blocked / expiry / smart) | Web OAuth (`code#state`), Batch Import, SSH Sync, Terminal (`claude`) |

### Architecture

```mermaid
flowchart LR
    U["Operator Browser / CLI"] -->|"SSH Tunnel 127.0.0.1:8765 (Default)"| S["Sentinel & Web Console (~8 MiB Idle RSS)"]
    U -.->|"Optional HTTPS + Mandatory TOTP"| S
    S --> DB[("PostgreSQL 18 (Snapshots · Schedules · Audit)")]
    S --> ST["Isolated Local STATE (0700 per-account credentials)"]
    S --> CLI["Official Native CLIs (codex · agy · claude)"]
    S -.->|"Optional Redacted Alerts (Off by Default)"| AL["Webhook · Telegram · Bark · ntfy · WeCom · Feishu"]
```

> [!NOTE]
> Quota Refresh is licensed under [GPL-3.0-only](LICENSE). Please review [Security Policy](SECURITY.md) and [Third-Party Notices](THIRD_PARTY_NOTICES) before deployment.

---

## Key Features

### ⚡ Smart Quota Scheduling & Minimal Wake-Up
- **Multi-window auto-refresh**: Reads each provider's actual 5-hour and weekly windows (including weekly-only subscriptions). When multiple windows in the same pool are ready, sends one minimal read-only prompt (`Output OK only` by default; `Reply OK only` / `Reply 1` optional) and verifies timer progression per window.
- **Floating unstarted & anti-flap hardening**: Detects unstarted floating `now + duration` placeholders on both Antigravity and Codex using independent quota observation timestamps (`observed_at`), handles bidirectional `±6 s` clock jitter and split-brain replica rollbacks with per-window anchors, enforces a rolling 30-minute automatic floating wake cap, and surfaces consistent per-window wait states across all console views.
- **Per-pool granular controls**: Toggle auto-refresh independently for each quota pool, choose `5h + Weekly` or `Weekly only` on dual-window pools, or apply scheduling presets in bulk from Settings.
- **Catalog, pricing & lifecycle selection**: Syncs available models, official pricing tables, and deprecation notices across OpenAI, Google Gemini, Anthropic Claude, Google Cloud Model Garden, and Antigravity—skipping deprecated/retiring models and picking the lowest-cost comparable text model at minimal reasoning effort.

### 🎯 Reset Cards, Early Resets & Model Probes
- **Codex reset cards (Plan A)**: Defaults to a 300 s pre-expiry fallback. With smart early redemption enabled, an exhausted 5-hour or weekly pool whose natural reset is later than card expiry can redeem the earliest-expiring card early, with idempotent replay via persisted request UUIDs.
- **Claude limit resets**: Queries official `/api/oauth/usage` and invokes `reset_rate_limits` only when `usable_now` and `next_grant_id` match (supporting blocked-past-expiry, pre-expiry fallback, and optional smart early use with idempotent request IDs).
- **Cross-account early reset detection**: Configurable polling baseline (default `600 s`), floor (`60 s`), and proportional acceleration ratios (`[0.25, 0.5]`). Attributes workspace vs. global reset rollouts—including full-quota active timers and in-place `catching_up` cross-workspace upgrades—using official window timestamps, card `grantedAt` conservation, plan tags, and live `loadCodeAssist` checks with post-commit alert delivery.
- **Built-in model probes & fingerprinting**: Optional scheduled reasoning checks, an ultra-short `dingdongji` wake/probe preset with strict keyword gating, and model fingerprinting powered by [dubias](https://github.com/Ikaleio/dubias) (disabled by default), with history retention and side-by-side result inspection.

### 🔐 Security-First Self-Hosting
- **Dual access model**: Loopback-only SSH tunnel console by default (`127.0.0.1:8765`, signed one-time tickets, 12 h idle / 7 d max cookie). Optional public HTTPS listener enforces `scrypt` passwords, mandatory offline RFC 6238 TOTP (`QR_PUBLIC_REQUIRE_TOTP=1`, two-step bootstrap confirmation), RBAC (`admin` / `operator` / `viewer`), and persistent rate limiting—compatible with built-in TLS, Caddy, and Cloudflare Tunnel.
- **Strict frontend & secret hygiene**: Plain HTML + CSS console under `default-src 'none'` CSP; unified secret redaction across logs, database errors, probes, and alerts; cross-process locked `console.key` rotation with database fingerprint verification.
- **Validated outbound alerts (off by default)**: Supports Webhook, Telegram, Bark, ntfy, WeCom, and Feishu with HTTPS-by-default delivery, DNS-pinned public IP checks, no redirects, strict target-credential binding, and optimistic form version guards.

### 🛠️ Production-Ready Operations
- **Ultra-low idle footprint**: ~8 MiB RSS on native Linux when only the resident sentinel waits on a single libpq connection with no active child worker or console traffic.
- **Deterministic identity deduplication**: Computes a `SHA-256` primary key from immutable identity fields (`provider + user_id + workspace_id`) so re-authorizations merge cleanly and display as `email · PLAN (workspace)` (e.g., `user@example.com · PLUS`).
- **Flexible deployment & safe recovery**: Native Linux `systemd` (`deploy/install.sh`), multi-runner `--worker-only` scaling (`QR_CONSOLE_PORT=0`), Docker Compose, `QRBK2`/`age` encrypted backup & offline-verified restore, and manifest-gated `--rollback`.
- **Clean repo separation**: Zero personal servers, private keys, or account data in the repository; local Windows PowerShell and Linux/macOS scripts read connection config from user directories.

---

## Web Console

| Page | What You Can Do |
| --- | --- |
| **Dashboard** | View ready accounts, quota windows, reset cards, runner KPIs, 72-hour upcoming timeline, average remaining quotas by provider/pool, and recent activity |
| **Accounts & Quotas** | Filter/search by provider, plan badge, pool, and status; switch between Cards, Table, and Quota Matrix views; bulk check/pause/resume; inspect trend charts, snapshots, reset cards, and per-pool toggles |
| **Connect & Import** | Single or batch web OAuth, multi-file credential import (up to 50 accounts/batch), local SSH sync guides, terminal sign-in commands, and pending slot progress |
| **Activity & Logs** | Monitor active wake/redeem actions, upcoming checks, login/import jobs, global reset detection phases, and combined operational/audit logs |
| **Settings** | Customize UI preferences (theme, density, timezone, default view, warning thresholds, auto-refresh), bulk scheduling policies, global reset detection, access guides, outbound alerts (admin-only), jobs, and runners |
| **Security** | Manage admin accounts & roles (`admin` / `operator` / `viewer`), bind/reset TOTP, revoke individual or all sessions, invalidate SSH sessions, and inspect security audit logs |

---

## Quick Start

> [!IMPORTANT]
> Only connect subscriptions you own or are explicitly authorized to manage. **Once authorized, automatic scheduling may send real wake-up requests that consume real quota, and Codex/Claude auto-redemption spends entitlements irreversibly.** If you only want read-only quota monitoring, open the slot's scheduling policy *before* signing in, disable automatic wake-up and automatic redemption, and save first.

### Option A: Native Linux Server (Recommended)

1. **Install on your Linux server** from the repository root, wait for the first runner heartbeat and console readiness, and run the read-only health check:

~~~sh
sudo sh deploy/install.sh
sudo -u qrefresh -H /usr/local/bin/quota-refresh wait-ready
sudo -u qrefresh -H /usr/local/bin/quota-refresh doctor
~~~

2. **Open an SSH tunnel** from your workstation (replace `my-server` with an SSH alias whose host key fingerprint you have verified out of band; keep the console bound to loopback on the server):

~~~sh
ssh -o ExitOnForwardFailure=yes -N -L 127.0.0.1:8765:127.0.0.1:8765 my-server
~~~

3. **Issue a one-time console URL** in another terminal on the server and open it on the workstation running the tunnel (valid for 300 s, single-use—do not share):

~~~sh
sudo -u qrefresh -H /usr/local/bin/quota-refresh console-url --origin http://127.0.0.1:8765
~~~

4. **Authorize your first account**: The dashboard starts with pre-seeded slots for Codex, Antigravity, and Claude. Pick one slot from the onboarding checklist to sign in (if Google OAuth client credentials are not configured, use `agy` terminal sign-in on the runner). The checklist hides automatically after the first account activates.
5. **Inspect status** in the dashboard or from the server CLI (use the full account ID from `status` for follow-up commands):

~~~sh
sudo -u qrefresh -H /usr/local/bin/quota-refresh status
~~~

### Option B: Docker Compose

Create a database password file inside a `0700` directory (reuse the existing password if upgrading an existing database). The file itself uses `0444` inside the protected directory so both PostgreSQL and app container UIDs can read it:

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

The console publishes only to host `127.0.0.1:8765` (use an SSH tunnel for remote access). `init` initializes the schema and seeds default slots; `worker` and `console` share the `profiles` volume, with `worker` running under `QR_CONSOLE_PORT=0`. Built-in jobs `prune-history` and `daily-doctor` run daily on the worker. **Worker `daily-doctor` skips the separate `console` container's listener check**; the `console` service runs a read-only `GET /health` check every 30 s and marks the container `unhealthy` after 3 consecutive failures—monitor container health via `docker compose ps` and external alerts. Add custom Google OAuth or alert variables under `x-app.environment` and mount read-only secret files as needed.

---

## Detailed Guides

### Supported Environments

| Component | Target Environment | Prerequisites |
| --- | --- | --- |
| Native server | Debian 12 / 13, Ubuntu 24.04 LTS (`x86_64` or `ARM64`) | `systemd`, `/usr/bin/python3` 3.10+, `sudo` or `root`. Repos must provide `python3-psycopg` and `python3-psycopg-c` (check with `apt-cache policy`) |
| Other Debian / Ubuntu | Python 3.10 is the syntax floor | Verify system packages, `systemd`, and native CLI architecture; use Docker Compose if packages are unavailable |
| Docker Compose | Linux host, Docker Engine + Compose v2, PostgreSQL 18 | Permissions to create containers/volumes plus a dedicated database password file |
| Windows client | PowerShell 7 (`pwsh`), OpenSSH, `tar` | Deployment packages local source; Git worktrees require `git` |
| macOS / Linux client | POSIX `sh`, Python 3.10+, OpenSSH | Uses the local install script below; deployment requires `scp`, and Git worktrees require `git` |

Installation fetches distribution packages, pinned native client binaries, and npm registry packages. Runtime requires outbound HTTPS to provider APIs, pricing/model catalogs, and any configured alert or sign-in endpoints. See [Access & Environment Variables](deploy/ACCESS.md) for details.

> [!TIP]
> **Idle RSS measurement**: The ~8 MiB idle RSS reference applies to native Linux when only the resident sentinel waits on one libpq connection with no active child worker or console requests. Measure with `ps -o pid,rss,cmd -p "$(systemctl show quota-refresh-worker -p MainPID --value)"` (excludes PostgreSQL, active child workers, vendor CLIs, and container overhead).

---

### Sign-In and Credential Import

| Method | Providers | How It Works |
| --- | --- | --- |
| **1. Web OAuth (PKCE)** | Codex | Sign in to an existing slot; SSH console supports loopback auto-callback, while public browsers paste the full callback URL back into the console |
| **2. Inline Google OAuth** | Antigravity | Requires deployer-configured `QR_GOOGLE_CLIENT_ID` and `QR_GOOGLE_CLIENT_SECRET_FILE` (preferred) or `QR_GOOGLE_CLIENT_SECRET`. Register `http://127.0.0.1:8765/auth/callback` (SSH) and `https://antigravity.google/oauth-callback` (public); see [Google OAuth scopes & callbacks](deploy/ACCESS.md#google-oauth-注册与回调). Without config, use `antigravity-login` or compatible import |
| **3. Claude Web OAuth (Recommended)** | Claude | Official subscription OAuth flow (Pro / Max / Team / Enterprise, single or batch). Paste the full `code#state`; verified via read-only `/api/oauth/usage` before atomic activation |
| **4. Batch Credential Import** | All | Paste or upload up to 50 accounts per batch (`refresh_token` lines, `auth.json`, `~/.claude/.credentials.json`, `antigravity-oauth-token`, Antigravity Tools files, Cockpit export JSON). Verified per item; failures roll back cleanly |
| **5. Local Inventory & SSH Sync** | All | Run `list-local` (redacted summary) and `sync-local -Provider codex` / `--provider codex` (`antigravity`, `claude`) from the local ops scripts |
| **6. Terminal Sign-In / Device Code** | All | Run `codex-login` / `antigravity-login` / `claude-login` with a full slot ID; Codex device code remains available as fallback |

- **Rejected non-subscription credentials**: API keys (including Anthropic API keys and third-party gateways) and inference-only `claude setup-token` (`sk-ant-oat`) tokens have no subscription quota windows and are rejected on import.
- **Identity safety & RBAC**: Re-authorization verifies user and bound workspace identity (use **Reset Identity Binding** when intentionally changing accounts). `operator` can authorize idle slots; creating slots or importing credentials requires `admin`.

---

### Optional Local Operations Scripts

Both client scripts enforce `StrictHostKeyChecking=yes`. Connect once with native `ssh my-server` to verify the host key fingerprint and populate `known_hosts`. Batch SSH authentication and non-interactive `sudo -n` permissions are required for service commands (verify with `sudo -n -u qrefresh -H /usr/local/bin/quota-refresh console-id`). Remote `install` and verification also require `root` execution for the uploaded installer—grant this only to trusted operator accounts.

#### Windows (PowerShell 7)

Run from the repository root (`-AddToPath` optionally adds the install directory to your user `PATH`):

~~~powershell
pwsh -NoProfile -File deploy\quota-refresh.ps1 install-local -AddToPath
pwsh -NoProfile -File "$env:LOCALAPPDATA\QuotaRefresh\quota-refresh.ps1" ssh-check -Server my-server
~~~

In Windows CMD:

~~~bat
pwsh -NoProfile -File "%LOCALAPPDATA%\QuotaRefresh\quota-refresh.ps1" ssh-check -Server my-server
~~~

#### Linux / macOS (POSIX `sh`)

~~~sh
sh deploy/quota-refresh.sh install-local
export PATH="$HOME/.local/bin:$PATH"
"$HOME/.local/bin/quota-refresh.sh" ssh-check --server my-server
~~~

Add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile for persistent access. On macOS, Claude Code may store credentials in Keychain while `list-local` and `sync-local` read files only; when `~/.claude/.credentials.json` is absent, use `claude-login`, web OAuth, or import exported credentials.

#### Connection Config and Client-Hint Privacy

Copy [remote.example.json](deploy/remote.example.json) to `%LOCALAPPDATA%\QuotaRefresh\remote.json` (Windows) or `${XDG_CONFIG_HOME:-$HOME/.config}/quota-refresh/remote.json` (POSIX) with mode `0600`:

~~~json
{"server": "my-server", "localPort": 8765, "remotePort": 8765}
~~~

Optional keys: `identityFile`, `sshPort`. Override defaults via `-ConfigPath` / `--config`, `-Server` / `--server`, `QR_REMOTE_CONFIG`, or `QR_REMOTE_SERVER`. Once configured, both clients support `ssh-check`, `doctor`, `console`, and `status` (`connected` = SSH OK, `cli_missing` = server not installed, `sudo_denied` = missing sudo permission). Tunnels forward only the console port by default; pass `-OAuthForward` / `--oauth-forward` only when port `1455` forwarding is needed.

By default, `console` and `login-url` save your local script's absolute path to `ssh_client_hint.json` inside server `STATE` solely to render convenience commands on the SSH sign-in page. Disable with `QR_DISABLE_CLIENT_HINT=1` (client or server) or per run with `-NoClientHint` / `--no-client-hint`, and clear any saved record via `quota-refresh clear-client-hint`. The public listener is disabled by default; see [deploy/ACCESS.md](deploy/ACCESS.md) before enabling HTTPS, admin accounts, and TOTP.

---

### Provider Implementation Details

#### Codex (OpenAI)
- **Credentials**: Isolates ChatGPT subscription OAuth credentials (`auth.json`) per account under local `STATE`, supporting PKCE web OAuth, batch import, SSH sync, and terminal/device-code sign-in.
- **Quota & catalog**: Communicates over the official `codex app-server` JSON-RPC protocol (`account/read`, `account/rateLimits/read` with reset-card details, and locally cached model catalog).
- **Wake-up**: Starts an ephemeral `read-only` thread (`approvalPolicy="never"`, tools disabled, `summary="none"` in minimal mode, `low` reasoning effort by default) via `thread/start` and `turn/start`.
- **Reset cards**: Redeems via `account/rateLimitResetCredit/consume` with persisted idempotency UUIDs (Plan A: 300 s pre-expiry fallback + optional smart early use when an exhausted pool's natural reset is later than card expiry).
- **Client & outbound hosts**: `deploy/install-clients.sh` installs SHA-256 pinned `codex` `rust-v0.172.0` (`aarch64` / `x86_64`). Requires outbound HTTPS to `auth.openai.com`, `api.openai.com`, `chatgpt.com`, and `developers.openai.com` (plus `github.com` during installation).

#### Antigravity (Google)
- **Credentials**: Isolates Google OAuth credentials (`antigravity-oauth-token`) per account under local `STATE`, supporting deployer-configured Google OAuth, batch import, SSH sync, and native `agy` terminal sign-in.
- **Quota & plan metadata**: Queries per-pool 5-hour and weekly usage via `agy -p /usage --settings '{"useG1Credits":false}' --output-format json`, supplemented by Google `userinfo` and `cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` for identity and plan verification.
- **Wake-up**: Runs `agy` in `--mode plan` with `--disable-slash-commands`, minimal agent profile (`qr-minimal`, auto-fallback if unsupported), `toolPermission: "strict"`, and `useG1Credits: false` (never spends G1 credits automatically); configurable per pool.
- **Reset grants**: No separate reset-card redemption flow; relies on per-pool auto-refresh and cross-account early reset detection (`loadCodeAssist` verification).
- **Client & outbound hosts**: `deploy/install-clients.sh` installs SHA-256 pinned `agy` `1.5.20` (`arm64` / `x64`). Requires outbound HTTPS to `accounts.google.com`, `oauth2.googleapis.com`, `www.googleapis.com`, `cloudcode-pa.googleapis.com`, `aistudio.google.com`, `cloud.google.com`, and `antigravity.google` (plus `github.com` during installation).

#### Claude (Anthropic)
- **Credentials**: Uses Claude Code subscription OAuth (`claudeAiOauth`) refreshed centrally by the scheduler with the official client ID so only one holder rotates the refresh token, while the CLI receives a short-lived `CLAUDE_CODE_OAUTH_TOKEN`.
- **Quota collection**: Single read-only `GET /api/oauth/usage?cedar_ember=1&skip_spend=1` fetches 5-hour/weekly windows, Opus/Sonnet weekly limits, and limit-reset grants, respecting `429` `Retry-After` backoff.
- **Wake-up**: Invokes `claude -p` print mode with a minimal Haiku prompt (no tools, no session persistence, no MCP); configurable per pool.
- **Limit resets**: Calls `POST /api/organizations/{org}/reset_rate_limits` only when `usable_now` and `next_grant_id` match, in priority order: (1) covered limit is exhausted and natural reset is later than grant expiry; (2) pre-expiry fallback window; (3) optional smart early use when remaining wait exceeds half the window and 30 minutes. Retries `not_limited` / `cooldown` with a new request ID and replays transport interrupts idempotently with the original ID.
- **Client & outbound hosts**: `deploy/install-clients.sh` installs SHA-512 pinned Claude Code `2.1.337` (`arm64` / `x64`). Requires outbound HTTPS to `api.anthropic.com`, `platform.claude.com`, `claude.com`, and `registry.npmjs.org` during installation.

---

### Deployment, Multi-Runner & Monitoring

- **Native env & multi-runner (`--worker-only`)**: Native installs read `/etc/quota-refresh/env` (`root:qrefresh`, mode `0640`). To scale out a second worker-only runner, set a unique `QR_RUNNER`, shared database connection, and `QR_CONSOLE_PORT=0`, then run `sudo sh deploy/install.sh --worker-only`. Independent worker-only runners keep their own local `STATE` without copying `console.key`: ordinary scheduling commands (`status`, `prune`, `worker`, and worker-only `doctor`) run without the console key, while console listeners, `admin` commands, and `console-key --rotate` always enforce the database key fingerprint.
- **Verified packaging**: Running `quota-refresh install --verify` (POSIX) or `quota-refresh install -Verify` (PowerShell) packages files strictly from [deploy/package.files](deploy/package.files) (verifying git index tracking in worktrees), checks archive and member-list SHA-256 digests before unpacking, deploys the release, and runs isolated verification.
- **Public bootstrap**: Uses a single-use token from `admin bootstrap-token` to display the provisional TOTP QR code without creating a session; submitting the first 6-digit OTP within 15 minutes issues an MFA-verified session. Creating an admin via CLI closes the web bootstrap form immediately.
- **Key rotation**: `console-key --rotate` holds a cross-process file lock over the full lifecycle and creates private `.console.key.pending.<op>.<fingerprint>` candidates. Keep all pending files until recovery finishes; see [deploy/ACCESS.md](deploy/ACCESS.md) for recovery steps.
- **Alerts & external liveness**: Changing alert channels or destinations requires re-entering credentials; `QR_ALERT_ALLOWED_HOSTS` also permits plain HTTP for matched hosts; invalid endpoints, settings read failures, or DB claim errors halt delivery. Active workers check alerts every ~60 s and idle Sentinels wake every ~300 s when offline/expiry alerts are enabled (offline threshold is 300 s, so detection can exceed 5 minutes, and no built-in alert can fire if all runners stop). Monitor heartbeats and `/health` from an independent failure domain.
- **Security reporting**: Follow [SECURITY.md](SECURITY.md#reporting-a-vulnerability); never post reproduction details or credentials in public issues.

---

### High-Impact Operations

Verify the full account ID and impact before running any of these commands (`ID`, `CARD`, and `FILE` are placeholders):

| Operation | POSIX Client | PowerShell Client | Impact |
| --- | --- | --- | --- |
| Live wake test | `quota-refresh wake-test --account ID` | `quota-refresh wake-test -Account ID` | Sends a real provider request and consumes real quota |
| Redeem reset card/grant | `quota-refresh redeem-card --account ID --card CARD` | `quota-refresh redeem-card -Account ID -CardId CARD` | Spends the selected entitlement (irreversible once accepted) |
| Rotate console key | `quota-refresh console-key --rotate` | `quota-refresh console-key -Rotate` | Re-encrypts stored TOTP secrets and revokes all SSH sessions; update offline backups |
| Restore from Recycle Bin | `quota-refresh restore --account ID` | `quota-refresh restore -Account ID` | Moves account back to active list; `--enable` / `-EnableOnRestore` resumes scheduling |

---

### Backup and Archive Restore

> [!CAUTION]
> **Backup archives contain PostgreSQL database rows, plaintext OAuth refresh tokens, and `console.key` — equivalent to full account credentials.** Always encrypt archives and keep permissions at `0600`. Restore only from trusted archives (`psql` executes SQL).

The native installer creates `/var/backups/quota-refresh/` (`qrefresh:qrefresh`, `0700`). Store a non-empty `0600` passphrase file owned by `qrefresh` outside `STATE` and this repository, with a backup copy in a password manager. Archive paths and `--passphrase-file` / `-PassphraseFile` always refer to **paths on the server** (or provide `QR_BACKUP_PASSPHRASE` in the server's protected environment). Never pass passphrases as CLI arguments or write them into `remote.json`.

| Purpose | POSIX Client | PowerShell Client |
| --- | --- | --- |
| Encrypted backup | `quota-refresh backup --out FILE --encrypt --passphrase-file KEYFILE` | `quota-refresh backup -BackupOut FILE -Encrypt -PassphraseFile KEYFILE` |
| Dry-run verify | `quota-refresh restore --in FILE --dry-run --passphrase-file KEYFILE` | `quota-refresh restore -BackupIn FILE -DryRun -PassphraseFile KEYFILE` |
| Offline overwrite restore | `quota-refresh restore --in FILE --force --passphrase-file KEYFILE` | `quota-refresh restore -BackupIn FILE -Force -PassphraseFile KEYFILE` |

Stop every writer sharing the database or `STATE` before taking or restoring a snapshot. In multi-runner setups, run full database + `console.key` backups and restores on the console node that holds `console.key`, and back up/restore each independent worker-only runner's local `STATE` at the same quiescent point. Local systemd checks cannot detect containers, remote hosts, or manually launched processes—stop those explicitly. Database tool invocations pass only allowlisted non-sensitive connection parameters on argv; passwords, `sslpassword`, and `oauth_client_secret` go through a temporary `0600` libpq service file.

~~~sh
archive=/var/backups/quota-refresh/qr-$(date +%Y%m%d-%H%M%S).enc
keyfile=/etc/quota-refresh/backup.passphrase
sudo systemctl stop quota-refresh-worker
sudo -u qrefresh -H /usr/local/bin/quota-refresh backup --out "$archive" --encrypt --passphrase-file "$keyfile"
sudo -u qrefresh -H /usr/local/bin/quota-refresh restore --in "$archive" --dry-run --passphrase-file "$keyfile"
sudo systemctl start quota-refresh-worker
~~~

Passphrase encryption uses the authenticated `QRBK2` format (PBKDF2-derived independent encryption and MAC keys, OpenSSL AES-256-CBC + HMAC-SHA256, verify-then-decrypt). Legacy unauthenticated OpenSSL archives must be migrated offline in a trusted isolated environment using the corresponding older release. Alternatively, install `age` and set `QR_BACKUP_AGE_RECIPIENT` / `QR_BACKUP_AGE_IDENTITY` on the server (do not combine with a passphrase).

- `--dry-run` creates and cleans up a private staging directory on the `STATE` filesystem, verifies archive runner alignment (`QR_RUNNER`), and checks paths, entry counts, sizes, and SHA-256 hashes. Reserve enough disk space for unpacked SQL and `STATE` (plus temporary ciphertext and decrypted files for encrypted archives). This step does not execute SQL or replace existing credentials, and cannot prove that TOTP secrets will decrypt after restore. Only an explicit empty manifest with 0 files is accepted as an empty `STATE`.
- `--force` (mutually exclusive with `--dry-run`) requires stopping all services first and reserving extra disk space beside the archive for a current database dump and full `STATE`. It saves an unencrypted `.qr-rescue-*` rescue copy outside `STATE`, restores SQL in a single transaction, removes stale credentials not in the archive, clears old admin sessions, rotates the SSH logout epoch, verifies `console.key` fingerprint + TOTP decryption, and checks every active local account's database `generation`, `.login-id`, and provider credential files offline (including legacy flat layouts). Any mismatch triggers rescue rollback. These offline checks cannot prove that providers still accept the tokens. An empty `STATE` is allowed only for newly initialized instances without authorized accounts. **Restoring an empty `STATE` removes all existing credentials.** Move or delete the unencrypted rescue directory promptly.
- If restore fails, the tool attempts automatic rollback. If power loss, forced termination, or an error indicates incomplete rollback, keep all services stopped and restore paired `database.sql` and `state/` from the rescue directory manually. Only after a verified restore should you start services, run `wait-ready` and `doctor`, and inspect account identities and policies.

#### Compose Backup and Restore

Prepare a host directory and passphrase file readable by container UID/GID `10001:10001`. Keep the `db` container running and execute in the same shell (`--no-deps` prevents re-running `init`):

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

To restore destructively, run `docker compose stop worker console` and execute `qr_archive restore --in /backups/compose.enc --force` in the same shell. Only after restore succeeds, run `docker compose start console worker`, `docker compose exec console quota-refresh wait-ready`, and `docker compose exec console quota-refresh doctor`.

---

### Native Application and Asset Rollback

`sudo sh deploy/install.sh --rollback` rolls back to `/opt/quota-refresh/.previous-release` (or pass `--rollback RELEASE_ID`). Each release directory bundles application code, `systemd` unit, built-in jobs, launcher, and `release-manifest.json`. The installer verifies schema SHA-256, required database columns, built-in jobs, and CLI capabilities—rejecting unversioned or incompatible releases and automatically failing back if restart, `wait-ready`, or `doctor` fails. Database contents, `STATE`, `/etc/quota-refresh/env`, and vendor CLIs are not rolled back; cross-schema rollbacks require a matching offline backup.

---

### Local Pre-Flight and Isolated Verification

~~~sh
sh deploy/check.sh
~~~

Pre-flight checks Python 3.10 AST syntax + current-interpreter compilation, per-file POSIX `sh -n`, PowerShell AST (when `pwsh` is installed), `Dockerfile` COPY vs `.dockerignore` consistency, LF line endings, and `unittest` discovery. On Windows, run from Git Bash with IANA timezone data available (`tzdata` if missing). Without PostgreSQL enabled, real-DB tests in `tests/test_windows.py` (`BoundaryKeyTests`) are skipped; all other tests run offline with synthetic data and loopback test servers.

`deploy/verify.sh` verifies the active release, installed files, `systemd` state, heartbeat, `/health`, and `doctor`, then runs the full test suite against a disposable `qr_verify_*` PostgreSQL database (or an explicitly supplied disposable `qr_verify_*` database via `QR_VERIFY_DSN` / `QR_VERIFY_DB_PASSWORD_FILE`) with zero skips required. GitHub Actions CI runs `deploy/check.sh` across Python 3.10, 3.11, and 3.12 plus full PostgreSQL 18 integration tests and an encrypted `QRBK2` backup/restore round trip.

---

## License

Released under the [GNU General Public License v3.0 only (`GPL-3.0-only`)](LICENSE). See [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) for third-party attributions and benchmark/template notices.

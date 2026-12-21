# Security Policy

Quota Refresh is an independent, self-hosted tool. It is **not** affiliated with, endorsed by, or
supported by OpenAI, Google, Anthropic or any other vendor whose services it can talk to. Vendor
names are used only to describe compatibility.

## Responsible use

- Only connect accounts that you own or are explicitly authorized to manage, and follow the terms of
  service of every subscription you connect. You are responsible for whether automated wake-ups,
  quota checks or card redemption are permitted for your accounts.
- **Wake-ups send real requests and consume real quota.** The default minimal prompt keeps usage low,
  but it is never zero.
- **Card / limit-reset redemption is irreversible.** Automatic and manual redemption both spend the
  corresponding entitlement; double-check the confirmation dialog before redeeming.
- Optional features such as the Dubias/probe templates and price catalogs download public data from
  third-party sites. Disable them if outbound traffic must be restricted.

## Sensitive data and trust boundaries

| Asset | Sensitivity | Notes |
|---|---|---|
| OAuth refresh tokens / credential files in `STATE` | Critical | Equivalent to a logged-in session for that account. |
| `console.key` | Critical | Signs SSH tickets/cookies and encrypts stored TOTP secrets. Rotate with `console-key --rotate`. Keep all pending files until recovery finishes. |
| Backup archives | Critical | Contain database rows and `STATE` credentials. Encrypt them and store them like passwords. |
| PostgreSQL database | High | Holds account metadata, admin password hashes, encrypted TOTP secrets, sessions and audit logs. |
| Alert channel URL / secret | High | Webhook URLs and bot tokens are credentials for the receiving service. |

Trust boundaries:

- The `qrefresh` Unix service account owns `STATE` and the database role; anyone who can act as that
  account (or `root`) has full control.
- Console administrators (SSH-tunnel holders, or public-listener `admin` role) can manage accounts,
  alert targets and other administrators. `operator` and `viewer` roles are intentionally limited.
- Every runner sharing one PostgreSQL database is trusted equally; only connect runners you operate.
- The public listener enforces TOTP by default. Sessions remember the listener they were created on,
  whether TOTP was actually verified, and the user's security version; password, TOTP, role or
  status changes invalidate older sessions.

### Initial public login

CLI and web creation take the same initialization lock. The web form closes as soon as an
administrator exists. A single-use `admin bootstrap-token` (default lifetime 600 seconds) creates
the account and displays the provisional TOTP QR code. This step grants no console session.
Submit the first six-digit OTP within 15 minutes. Only an accepted, unused step establishes an
MFA-verified session. If the form expires, use the normal password and OTP login or reset the
factor via SSH. Relaxing `QR_PUBLIC_REQUIRE_TOTP` for later logins does not waive this first check.

### Rotation and recovery

Use a single shared STATE for processes serving the same console. A cross-process file lock
covers database commit, outcome checks, file promotion, cleanup and any compensation. Each
`.console.key.pending.<operation>.<fingerprint>` is private. Console startup, `admin` CLI
commands, and `console-key --rotate` check the registered fingerprint even when no candidate
exists and also recognize the legacy `.console.key.pending`. Independent `--worker-only`
(`QR_CONSOLE_PORT=0`) nodes with their own `STATE` do not need `console.key` copied to them for
ordinary scheduling or `status` CLI commands. If a rotation outcome is unknown, preserve the
directory and restore database connectivity. A mismatch without a matching candidate requires a
matching backup. Investigate directory `fsync` errors before relying on the new key after a
restart.

Stop all writers on all runners before backup and restore. The local systemd check cannot see
other machines or containers. In multi-runner deployments sharing one PostgreSQL database, run
full database + `STATE` backup/restore (which verifies `console.key` and admin TOTP secrets) on
the console node holding `console.key`, and back up/restore each worker-only runner's local
`STATE` separately at the same quiescent point. Use the archive matching `QR_RUNNER`. Before
reporting success, restore checks the console key and TOTP, then compares active local accounts'
generations with `.login-id` and validates each provider's credential layout and refresh-token
fields offline. Failure triggers an attempt to restore both the original database and STATE.
Protect the unencrypted rescue copy. These checks do not establish whether the provider still
accepts the credentials.

## Google OAuth client configuration

Inline Google (Antigravity) web login and importing credentials that need a `refresh_token`
refresh require deployer-provided OAuth client credentials:

- `QR_GOOGLE_CLIENT_ID`
- `QR_GOOGLE_CLIENT_SECRET_FILE` (preferred, file mode `0600`) or `QR_GOOGLE_CLIENT_SECRET`

No client secret ships with this repository. Existing refresh tokens are bound to the OAuth client
that issued them, so a different client may not be able to refresh them. Without configuration you can
still sign in through the official CLI on the server (client script action `antigravity-login`, i.e.
`quota-refresh login` on the server), and already signed-in accounts keep working through the native
client.

Register the exact redirect URI used by each flow. SSH loopback uses
`http://127.0.0.1:<local-port>/auth/callback` (the browser's forwarded port, usually 8765).
Public login uses `https://antigravity.google/oauth-callback` and manual code or URL entry.
Use a compatible client that permits the selected redirect and requested scopes. If registration
or consent is unavailable, use the native login path.

The authorization request uses PKCE, offline access, explicit consent and these seven scopes.

- `openid`
- `https://www.googleapis.com/auth/cloud-platform`
- `https://www.googleapis.com/auth/userinfo.email`
- `https://www.googleapis.com/auth/userinfo.profile`
- `https://www.googleapis.com/auth/cclog`
- `https://www.googleapis.com/auth/experimentsandconfigs`
- `https://www.googleapis.com/auth/aicode`

## Outbound alerts

Alerts are **off by default**. When enabled they send a short, redacted summary (event type, provider,
short account prefix, plan badge and a human-readable message) to the configured channel. Internal
account/card identifiers are shortened, e-mail addresses and known secret formats are redacted, and
webhook payloads carry only an opaque `dedupe_key`.

Destination policy (server environment, never editable from the web UI):

- HTTPS is the default. `QR_ALERT_ALLOW_HTTP=1` permits HTTP globally. A URL host matching
  `QR_ALERT_ALLOWED_HOSTS` also permits HTTP for that host even when the global switch is off.
  Plain HTTP exposes the request, including credentials. Keep exceptions narrow.
- URLs with user info or fragments are rejected; redirects are never followed.
- Loopback, private, link-local, unspecified, multicast and reserved addresses are rejected, both
  for literal hosts and for every DNS result, and the connection is pinned to the vetted addresses.
- Self-hosted targets: `QR_ALERT_ALLOW_PRIVATE=1` (RFC 1918 / ULA / CGNAT) or
  `QR_ALERT_ALLOWED_HOSTS=ntfy.lan,.corp.example,10.0.0.0/8` for explicit hosts, suffixes or CIDRs.
- Environment proxies are ignored unless `QR_ALERT_USE_PROXY=1`.
- Switching channels clears inherited URLs, secrets and recipients. Changing the URL clears
  inherited recipients and secrets. Changing a Telegram chat, Bark device key or ntfy topic also
  clears inherited authentication. Supply new values together. If a saved endpoint fails policy,
  delivery stops, including test messages. The bot token never falls back to a default host.
- Automatic delivery stops on database claim errors. Monitor the error log separately.
  Active workers check roughly every 60 seconds. With offline or expiry alerts enabled, an idle
  Sentinel wakes about every 300 seconds. The offline threshold is also 300 seconds, so detection
  can take longer than five minutes. With all runners down there is no sender. Use independent
  probes of worker heartbeats and console `/health` from another failure domain.

## Logging and redaction

Errors written to the database, audit log, console pages and alerts pass through a shared redaction
layer that covers OAuth tokens (snake_case, camelCase and kebab-case keys), JWTs, vendor API keys,
Google client secrets, callback codes and state, Authorization headers, libpq passwords and OAuth
client secrets, TOTP provisioning URIs, SSH tickets and
console cookies. When reporting issues, still review logs and screenshots manually before sharing
them; never paste tokens, `console.key`, backups or database dumps into public issues.

Set `QR_DISABLE_CLIENT_HINT=1` to stop the server from remembering the absolute path of your local
client script (used only to render convenience commands on the SSH login page).

## Reporting a vulnerability

Use **Security → Report a vulnerability** on the upstream repository if private reporting is
enabled. If the button is unavailable, use the verified private contact published by the maintainer
or ask the project distributor for a confidential channel without disclosing the issue. Keep
reproduction details out of public issues, discussions and pull requests.

Before publishing a repository or mirror, maintainers should test private reporting from a
non-maintainer account and publish a monitored fallback contact. This source tree does not
assert that a particular repository has enabled that feature.

Include the affected version or commit, a description, reproduction steps with synthetic data only,
and the impact you observed. We aim to acknowledge reports within 7 days. Please allow reasonable time
for a fix before public disclosure.

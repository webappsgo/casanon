# Administration

The server supports first-run setup, administrator login, a protected
dashboard, server and network settings, Scheduler, Email, SSL/TLS, Metrics,
Logs, Web settings, Tor and I2P status pages, backup management, notification
policy settings, administrator preferences, server-admin invites and account
management, and sign-out. Security pages cover policy overview, security
settings, rate limits, API tokens, firewall status, blocked IPs, allowlists,
and locked administrator accounts. Backup creation, listing, verification,
download, deletion, password, and retention settings are implemented; safe
restore lifecycle handling is not yet available. Updates and authentication
settings still need their complete workflows.

Every admin page shares a footer linking to server information and the project
documentation. Its status indicator reflects the page's current health status.

## First-run setup

On first startup, Casanon creates a one-time setup token in
`setup_token.txt` inside the configured directory. When standard output is an
interactive terminal, the server also prints the token and setup path. Open
`/server/administration/setup`, enter the token, and create the primary
administrator account. The token is shown once during setup; save the API token
in a password manager before completing the wizard. Setup revokes the token
after account activation.

The default configuration directory is platform-specific. See
[Configuration](configuration.md) for its location and overrides.

## Login and protected routes

Use `/server/auth/login` to sign in. The login page uses the public site shell,
and authenticated pages use a separate administration shell and stylesheet at
`/static/css/admin.css`. The default protected root is `/server/administration`;
`server.admin_path` can change that path. The public site does not link to the
administration path. Unauthenticated requests to protected routes go to the
shared login form.

Admin usernames cannot match a reserved administration section such as
`settings`, `security`, `users`, or `setup`, regardless of letter case. This
keeps account routes distinct from server-management routes. Each signed-in
administrator can visit
`/server/administration/{username}/preferences` to save a personal theme, font
size, reduced-motion setting, and date and time formats. The form requires the
administrator's session and CSRF token, and preferences are stored in the
administrator database. An administrator Bearer token can read or partially
update the same five fields through
`/api/v1/server/administration/{username}/preferences`. The stored theme, font
size, and reduced-motion setting are applied throughout the administration
pages.
The scheduler and server-information pages format displayed timestamps with
these date and time choices in the server timezone (`TZ`, defaulting to
`America/New_York`); machine-readable timestamps remain UTC.

The login page accepts either the primary administrator's username and
password or the operator token from `secrets.yml`. These are separate forms;
the login handler rejects a submission that mixes token and account fields.
Successful login creates a persistent server-side session. The token is never
included in the response or stored in browser storage. When a new token is
generated, it is displayed once on an interactive startup terminal or
container stdout; later starts do not display it again.

The Server Settings page exposes `server.address`, `server.port`,
`server.mode`, `server.fqdn`, `server.daemonize`, and `server.pid`. It shows
the configuration source for each value, makes environment- and
flag-overridden values read-only, and saves changes to the file supplying the
value. Listener address/port, mode, and daemonize/PID changes require a restart;
`server.mode` is saved for the next start. The
`--maintenance mode` command takes effect at the next start. The SSL/TLS page
stores the documented HTTPS and Let's Encrypt settings and shows the active
certificate source and expiry. Certificate paths and private keys remain
file-managed. HTTPS uses the configured or discovered certificate when
enabled, and DNS-over-TLS uses port 853 when one is available. The server does
not issue or renew certificates yet. The Email page at
`/server/administration/email` shows SMTP availability, manages relay and
sender settings, keeps the password in `secrets.yml`, and sends a test message
to an explicitly entered address or the signed-in administrator's notification
email. Template defaults and custom templates are managed at
`/server/administration/email/templates`; validation errors keep the embedded
default active. The shared admin header shows current server health and the
usernames of admins with active sessions; it omits session and client details. The
Metrics page controls endpoint availability, root aliases,
authentication policy, collector selection, and Prometheus, Grafana, and Loki
status tokens. The Loki status token is separate from the outbound Loki push
credential.
Collector selection applies after restart; endpoint and token changes apply
immediately. The Network page below covers listener and trusted-proxy
settings. Dedicated Tor and I2P pages show their service status and expose
currently supported actions.

The Notifications page at `/server/administration/notifications` edits the
global email switches for backup completion and failure, urgent certificate
expiry, certificate renewal failure, security alerts, and update availability.
The urgent certificate email threshold is limited to 7, 3, or 1 day before
expiry; the 30-day and 14-day reminders stay in the notification center. The
page uses a native form with the administrator session and CSRF token. It
shows when SMTP is unavailable. Per-administrator notification preferences,
delivery history, and event delivery are not yet implemented. The Bearer-token
API at `/api/v1/server/administration/notifications` reads and updates the
same six policy fields; SMTP credentials are not returned by this resource and
remain on the Email page.

The page also sets the WebUI toast position and success/info and warning
durations. The shared toast container appears in public and admin pages. Browser-side
actions can use `showToast(message, type)` with `success`, `info`, `warning`, or
`error`; visible notifications are capped at five, can be dismissed by click or
Escape, and use `notify.webui.duration` and
`notify.webui.warning_duration` for automatic dismissal. Error notifications
remain until dismissed.

The Administrators page at `/server/administration/admins` shows the signed-in
administrator's own account, an aggregate administrator count, and only the
invitations that administrator created. New invite tokens are stored as
SHA-256 hashes; the complete link is shown once after creation. Invites default
to one use, support explicit unlimited use, and can be revoked by their
creator. Invite acceptance creates the administrator and consumes the invite
in one database transaction. The page also provides username-based disable,
enable, and delete actions without listing other accounts. Disable revokes the
target's sessions and API tokens; the primary administrator cannot be deleted,
and the last active administrator cannot be disabled or deleted. The matching
Bearer API exposes the aggregate count, invite creation/list/revocation, and
username-based management only.

## Web crawler rules

The Web settings page at `/server/administration/web` links to the robots.txt
editor. Administrators can update `web.robots.allow` and `web.robots.deny` at
`/server/administration/web/robots`. The HTML form uses the admin session and
CSRF token; the JSON API at `/api/v1/server/administration/web/robots` uses an
administrator Bearer token. The public `/robots.txt` endpoint and the admin
preview use the same rendering logic. Changes are written to the configuration
layer that supplies the setting and take effect immediately.

The `/server/administration/web/well-known` page lists the currently served
well-known resources, identifies whether `security.txt` comes from its
generated response or the clearnet operator file, and previews the exact
rendered body for `security.txt` and `llms.txt`. Tor requests always use the
generated security.txt variant. Unknown `/.well-known/*`
resources are not listed and return 404. The authenticated well-known metadata
and per-entry preview APIs expose the same list and rendered bodies.

The Web settings page also edits the `web.cors` policy and optional root
`/healthz` alias. CORS defaults to `*` (all origins, without credentials), accepts
a comma-separated origin list, and can be disabled with an empty value. Origin
lists include HTTPS `DOMAIN` entries and origins learned from trusted proxies.
The authenticated `/api/v1/server/administration/web` GET and PATCH endpoints
read or update those settings and report the current well-known resource source
and status as read-only metadata.

## Help pages

The Pages → Help editor at `/server/administration/pages/help` stores the
general Help Markdown in `page.help.content` and the separate MCP project
section in `page.help.mcp`. The values are also available through `GET` and
`PATCH /api/v1/server/administration/pages/help`. Changes are saved to the
configuration layer that supplies each value and applied to the running
server. Help Markdown is escaped and rendered through the server's restricted
Markdown renderer.

## Security keypair

`/server/administration/security/keypair` manages the project OpenPGP key used
for security reports. It can generate the initial keypair, import or export
the private key, rotate or delete the key, and republish the public key to
configured keyservers. Sensitive actions require fresh administrator
authentication, the action-specific confirmation phrase, and a reason; the
attempt is audited, and export is limited to once per hour per administrator.
An imported key with a different project identity requires an explicit,
audited override. Keyserver retry state is persisted and retried by the
scheduler every 15 minutes.

## Administrator API tokens

`/server/administration/security/tokens` lists the signed-in administrator's
named API tokens and provides CSRF-protected rotate and revoke actions. Create
or regenerate the dedicated `profile` token from
`/server/administration/{username}/profile` after entering the current
password. An existing active token of the same administrator can be adopted
there without changing its value, scope, or expiry. Token values are shown
once after creation or rotation; later views show only masked metadata. Stored
values are SHA-256 hashes. The operator token in `secrets.yml` is separate and
is managed from the Security page with fresh authentication. Rotation
invalidates sessions established with the old operator token while password
sessions stay active. Supported token
scopes are `global`, `read-write`, and `read`; expiration choices include
never, 7 days, 1 month, 6 months, 1 year, a custom UTC date, and the configured
default. The configured maximum expiry is enforced.

The Bearer-token API is rooted at
`/api/v1/server/administration/security/tokens`:
`GET` lists metadata, `POST /{id}/rotate` replaces a token while preserving its
settings, and `DELETE /{id}` revokes one token. Profile-token metadata and
creation are also available at
`/api/v1/server/administration/{username}/profile/token`; creation requires
current-password reauthentication. Create and rotate return the raw value
once. `read` tokens cannot call write methods, `read-write` tokens cannot call
delete methods or administrator actions, and only `global` tokens can manage
tokens. The built-in operator token is accepted by administrator APIs.

## Network

`/server/administration/network` displays active listener and TLS, Tor, and I2P
status. Its session- and CSRF-protected form edits the web listener address and
port plus trusted-proxy settings. DNS, HTTP proxy and SOCKS listener settings
and client source ranges are configured in `server.yml` or a drop-in.
Proxy entries accept IPs or CIDRs, one per line. `proxy.ip_header` accepts
`auto` or any HTTP token header name up to 64 characters. Only requests
received from a trusted proxy can use the configured client IP header. Proxy
changes apply immediately; listener changes require a restart. The Bearer-token API is at
`/api/v1/server/administration/network`.

The Blocklists page at `/server/administration/network/blocklists` manages IP
and domain sources, their formats and enable state, update actions, and the
enforcement policy. The page shows the total rule count, active source count,
and blocks during the current day. Administrators can check an IP against the
loaded lists. The GeoIP page at `/server/administration/network/geoip` manages
country allow/deny rules, unknown-location and Tor behavior, content
restrictions, and named country presets. It displays installed database
status and offers a manual update action. If the GeoIP database is unavailable,
country checks fail open; GeoIP is a risk policy and does not replace
authentication. The corresponding Bearer-token APIs are listed in [API](api.md).

## Security allowlist

`/server/administration/security/allowlist` combines address ranges from
configuration with persistent administrator-managed entries. Configuration
entries are read-only. Administrators can add or remove persistent entries and
check whether an IP matches the current allowlist. The server applies changes
immediately and records add/remove actions in the security audit log. The
HTML actions require an administrator session and CSRF token; the Bearer API
is rooted at `/api/v1/server/administration/security/allowlist` and provides
list, add, check, and delete operations.

## Scheduler

`/server/administration/scheduler` shows the registered tasks, persisted
status, schedule, next and last run, success and failure counts, and up to 100
recent runs for each task. The page has a session- and CSRF-protected
**Run now** form. The current runtime registers PGP keyserver retry, GeoIP
database update, blocklist update, database check, administrator session
cleanup, API token cleanup, expired IP-block cleanup, and daily security
cleanup. GeoIP updates default to Sundays at 03:00; blocklist updates default
to daily at 04:00; blocklist updates are enabled only when blocklists and
auto-update are enabled.
Database checks run every minute; administrator session and token cleanup run
every 15 minutes, IP-block cleanup every minute, and security cleanup daily.
The schedules can be edited through session- and CSRF-protected forms. GeoIP
and blocklist updates can be enabled or disabled; database checks and cleanup
tasks are required. The Bearer-token API supports task list, detail, paginated
history, Run now, task settings updates, and enable/disable
routes at `/api/v1/server/administration/scheduler` and its task-specific
subroutes. Five-field cron schedules accept numeric values, lists, ranges, and
steps; month and weekday names are also accepted case-insensitively (for
example, `0 3 * JAN-MAR MON-FRI`).
The public health endpoint also checks that the scheduler completed a polling
cycle within the last two minutes; a stale or missing heartbeat marks that
component unhealthy and degrades the overall service status.

The Server information page at `/server/administration/info` displays the
running build version, commit and build date, operating system, architecture,
Go runtime, server mode, listen address, startup time and uptime. Values that
are not supplied by the build or runtime configuration are shown as
unavailable.

## Tor

`/server/administration/network/tor` is always available to signed-in admins.
The page reports whether Tor is disabled, unavailable, connecting, or running,
and displays the onion hostname after bootstrap. The status API is available at
`/api/v1/server/administration/network/tor`. Tor starts as an app-owned process
when enabled and a binary is available; requests reach the web handler through
a dedicated loopback listener that extracts the opaque circuit ID. The Tor
action API is registered but currently returns `409 TOR_UNAVAILABLE`.
Tor relay and exit-node roles are outside the scope defined by AI.md. Tor
identity operations remain unfinished.

## Updates

`/server/administration/updates` shows the last successful check, current and
latest versions, release channel, and available update actions. The channel,
automatic staging, and stable/beta deferral period are configurable there.
Manual apply requires the typed word `UPDATE`; the server verifies the
release-published checksum, stages the exact release, and requests a restart.
System installs require a root- or Administrator-started process. An eligible
user-owned install may update without elevation. After replacement, the new
server must pass local readiness within 60 seconds or the preserved binary is
restored on the next managed startup. Per-user Windows service-manager
readiness/rollback parity, update audit events, and failure notifications are
still unfinished.

## Backups

`/server/administration/backup` lists archives and provides the implemented
create, verify, download, delete, encryption-password, and retention actions.
Archives are verified after creation and before a restore attempt. The restore
route verifies the archive and its version, but the server currently refuses
to modify live files because it does not yet stop database writers, enter
maintenance mode, and restart safely. The offline maintenance restore command
is also not implemented.

## Logs

`/server/administration/logs` lists available log files; choose a type to open
its newest-first entries. The viewer supports a literal text search, UTC time
range, page size, and previous/next navigation. Downloads use a no-store text
attachment. Log contents are HTML-escaped and common credential fields are
redacted in the viewer and API. The current server emits the configured access
log file (`access.log` by default); other types appear only when their files
exist. Audit logs cannot be cleared. Clearing another available log
requires typing `CLEAR` in the session- and CSRF-protected form.

The Bearer-token API is rooted at
`/api/v1/server/administration/logs`: GET the root to list files, GET
`/{type}` for filtered and paginated entries, GET `/{type}/download` for an
attachment, and DELETE `/{type}` to truncate a non-audit log. Entries are
bounded to the newest 8 MiB of each file; `limit` accepts 1–500, `cursor` is
opaque to clients, `q` is a case-insensitive literal search, and `since` and
`until` accept RFC 3339 timestamps. Rotation, retention, auto-refresh, and
audit/error/security/debug log writers are not implemented yet.

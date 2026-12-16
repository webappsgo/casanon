# Administration

The server supports first-run setup, primary administrator login, a protected
dashboard, Server Settings for the core process options, the Scheduler status
page, and sign-out. Gateway and most other administration workflows are not
implemented yet.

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
`/static/admin.css`. The default protected root is `/server/administration`;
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
value. Listener address/port and daemonize/PID changes require a restart;
`server.mode` changes apply immediately through this page. The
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
immediately. Other dashboard links remain planned. DNS, Tor, I2P, backups, and
security settings remain incomplete. The Network page below covers listener
and trusted-proxy settings; it does not manage Tor or I2P services.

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

## Scheduler

`/server/administration/scheduler` shows the registered tasks, persisted
status, schedule, next and last run, success and failure counts, and up to 100
recent runs for each task. The page has a session- and CSRF-protected
**Run now** form. The current runtime registers database check, administrator
session cleanup, and API token cleanup. Their schedules can be edited through
session- and CSRF-protected forms. Tasks marked as optional by their runtime
definitions can also be enabled or disabled; the currently registered tasks
are required and cannot be disabled. The Bearer-token API supports task list,
detail, paginated history, Run now, task settings updates, and enable/disable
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
a dedicated loopback listener that extracts the opaque circuit ID. Manual
restart, live configuration changes, key import/regeneration, and
vanity-address operations are not implemented yet. Tor actions return
`409 TOR_UNAVAILABLE`.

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

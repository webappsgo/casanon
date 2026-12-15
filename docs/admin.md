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
`server.mode`, `server.fqdn`, `server.daemonize`, `server.pid`,
`proxy.trusted`, and `proxy.ip_header`. It shows the configuration source for
each value, makes environment- and flag-overridden values read-only, and saves
changes to the file supplying the value. Listener and process options require
a restart. Trusted proxy and client IP header changes apply immediately. Dual
HTTP/HTTPS ports are not available because the current runtime has no TLS
listener. Other dashboard links remain planned; DNS, Tor, I2P, backups,
metrics, and security settings are not configurable from those pages yet. The
Network page below covers listener and trusted-proxy settings; it does not
manage Tor or I2P services.

## Administrator API tokens

`/server/administration/security/tokens` lists the signed-in administrator's
named API tokens and provides a CSRF-protected form to create or revoke them.
Token values are shown once after creation or rotation; later views show only
the final four characters. Stored values are SHA-256 hashes. The operator token
in `secrets.yml` is separate and is neither listed nor rotated on this page.
Supported scopes are `global`, `read-write`, and `read`; expiration choices
are never, 7 days, 1 month, 6 months, or 1 year.

The Bearer-token API is rooted at
`/api/v1/server/administration/security/tokens`:
`GET` lists metadata, `POST /{id}/rotate` replaces a token while preserving its
settings, and `DELETE /{id}` revokes one token. Creation is provided by the
server-rendered form. Create and rotate return the raw value once. `read`
tokens cannot call write methods, `read-write` tokens cannot call DELETE
methods, and only `global` tokens can rotate or revoke tokens.

## Network

`/server/administration/network` displays the active listener and current TLS,
Tor, and I2P status, and provides a session- and CSRF-protected form for
listener address/port and trusted-proxy settings. Proxy entries accept IPs or
CIDRs, one per line. `proxy.ip_header` accepts `auto` or any HTTP token header
name up to 64 characters. Only requests received from a trusted proxy can use
the configured client IP header. Proxy changes apply immediately; listener
address and port changes require a restart. The Bearer-token API is at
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

The Server information page at `/server/administration/info` displays the
running build version, commit and build date, operating system, architecture,
Go runtime, server mode, listen address, startup time and uptime. Values that
are not supplied by the build or runtime configuration are shown as
unavailable.

## Tor

`/server/administration/network/tor` is always available to signed-in admins.
When the Tor executable is absent, the page reports **Stopped** and **Tor is
not installed**. The status API is available at
`/api/v1/server/administration/network/tor`; Tor actions return
`409 TOR_UNAVAILABLE` when no executable is installed. Tor process management,
configuration updates, hidden-service keys, and vanity-address operations are
not implemented yet.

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

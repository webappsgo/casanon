# Administration

The server supports first-run setup, administrator login, a protected
dashboard, server and network settings, Scheduler, Email, SSL/TLS, Metrics,
Logs, Web settings, Tor and I2P status pages, backup management, notification
policy settings, administrator preferences, server-admin invites and account
management, and sign-out. Security pages cover policy overview, security
settings, rate limits, API tokens, firewall status, blocked IPs, allowlists,
and locked administrator accounts. Backup creation, listing, verification,
download, deletion, password, retention, online restore, and offline
maintenance restore are available. Update operations and the remaining
authentication lifecycle contracts are still in progress; authentication
settings and provider management APIs are available.

Every admin page shares a footer linking to server information and the
canonical documentation URL. While no hosted documentation service answers, the
Docs link points to the public repository's `docs/` tree. Its status indicator
reflects the page's current health status.

## URL Detection

The URL Detection page at `/server/{admin_path}/url` controls trusted-proxy
domain learning and `server.public_origin`, the fixed origin used for links
that cannot use a request host. Learning requires the configured number of
trusted-proxy observations within the sample window. Explicit `DOMAIN` entries
are never learned, and two or more entries disable learning. Detected hosts
update CORS and CSP state without a restart and persist in `learned_origins`.
The current validator accepts `url_detection.min_samples` from 1 through 1000
and `url_detection.sample_window` from 1 second through 24 hours.
The corresponding Bearer API is
`GET` and `PATCH /api/v1/server/{admin_path}/url/settings`; see the API
reference for its writable fields and response shape.

## Database settings

The Database page at `/server/administration/database` edits the database
connection used after the next server restart. It supports SQLite, libSQL,
PostgreSQL, MySQL/MariaDB, and Microsoft SQL Server. The page validates settings
and can test remote connections. Saving configuration does not switch the live
database; on restart an empty remote database is initialized from existing
local SQLite databases, which remain available as a source copy.

Passwords and libSQL tokens are write-only and stored in `secrets.yml`; leave
a secret field empty to retain its current value. Credential-bearing connection
URLs are also stored there and are never rendered back into the page. The
settings API is available to administrator Bearer tokens at
`PUT /api/v1/server/administration/settings/database` and
`POST /api/v1/server/administration/settings/database/test`. Omitted or empty
secret fields remain unchanged; an explicit JSON `null` clears the corresponding
secret. Successful saves require a restart.

## Branding and SEO

The Branding & SEO page at `/server/administration/branding` edits the
display name, tagline, metadata description, logo, favicon, default theme,
accent color, keywords, author, OpenGraph and Twitter card settings, canonical
origin, robots indexing preference, extra meta tags, and validated site
verification codes. The form requires the
administrator session and CSRF token. Optional PNG, JPEG, WebP, ICO, and
restricted SVG uploads are limited to 256 KiB and stored under
`{data_dir}/assets/` as content-addressed files. The Bearer API at
`/api/v1/server/administration/branding` reads and partially updates the same
settings; image values may reference an existing asset, HTTPS URL, or data URI.
Missing local assets and invalid values are rejected.

The SEO Verification page at `/server/administration/seo` separately edits
Google, Bing, Yandex, and custom verification tags. The form uses the same
administrator-session and CSRF protections and validation as branding.

Public page rendering uses the configured brand name and image, description,
canonical URL, keywords, author, extra meta tags, OpenGraph and Twitter fields,
and the site-wide no-index setting. About, Privacy and Terms editors are under
`/server/administration/pages/{about,privacy,terms}`. They store optional
operator content in `branding.content.*`, retain the built-in About and Privacy
sections, and allow Terms content to replace the built-in terms. The index at
`/server/administration/pages` links to all five standard page editors. The Footer
editor at `/server/administration/footer` stores optional sanitized HTML before
the built-in footer rows. Editors provide sanitized previews and reset actions.
The matching Bearer APIs are under
`/api/v1/server/administration/pages/{page}` and
`/api/v1/server/administration/footer`; image caching, variants and clustered
asset synchronization remain pending.

The public sitemap honors `seo.sitemap.max_urls` and
`seo.sitemap.include_images`; when image entries are enabled, it includes the
configured OpenGraph image only while OpenGraph metadata is enabled. Empty
Atom and RSS feeds use the configured feed title, falling back to the display
brand and then the project name.

## First-run setup

On first startup, Casanon creates a one-time setup token in
`setup_token.txt` inside the configured directory. When standard output is an
interactive terminal, the server also prints the token and setup path. Open
`/server/administration/setup`, enter the token, and create the primary
administrator account. The token is shown once during setup; save the API token
in a password manager before completing the wizard. Setup revokes the token
after account activation.

After a restore to a different installation, the primary administrator must
enter a separate restore recovery token at
`/server/administration/setup`. The restored password, MFA state and API token
remain intact, but primary-admin sign-in and existing sessions stay blocked
until the token is verified. The token is displayed once only when the offline
restore command has an interactive operator terminal; otherwise, root must
rotate it through `--maintenance setup-token`.

For a single-instance server, the recovery marker is a private file in the
configured directory. In Cluster Mode, it is stored as shared database state
so every node enforces the same verification; nodes do not create a local
recovery-token file. `--maintenance setup-token` requires root plus interactive
input and output terminals, replaces the pending token, and displays the new
value once. It refuses after setup and recovery are complete.

The default configuration directory is platform-specific. See
[Configuration](configuration.md) for its location and overrides.

## Login and protected routes

Use `/server/auth/login` to sign in. The login page uses the public site shell,
and authenticated pages use a separate administration shell and stylesheet at
`/static/css/admin.css`. The default protected root is `/server/administration`;
`server.admin_path` can change that path. The public site does not link to the
administration path. Unauthenticated requests to protected routes go to the
shared login form.

External administrator sign-in supports named OIDC, LDAP, and SAML providers.
Manage providers at `/server/administration/security/auth`; provider-family
pages allow administrators to create, edit, test, enable, disable, and remove
configurations. Provider secrets remain encrypted in the secrets file and are
not shown again after saving. External accounts are synchronized only when
their mapped groups grant Server Admin access. Each synchronized account has a
local fallback password, and enrolled TOTP or recovery-key checks apply after
either local or external credential verification.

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

The profile links to `/server/administration/{username}/profile/security` for
TOTP and passkey status and recovery-key counts. The TOTP setup flow verifies
the current password, displays a QR code and manual key, verifies an
authenticator code, and requires acknowledgement after showing ten
single-use recovery keys. Secret and recovery-key responses are not cached.
Disabling an enrolled TOTP credential requires the current password and
exactly one current TOTP code or unused recovery key. The recovery-key path
consumes that key in the same database transaction that removes TOTP; recovery
keys remain available if an active passkey still needs them.
Registered passkeys can be renamed or revoked from this page; revocation
requires the current password. The dedicated passkey setup page requires the
current password, then uses a CSRF-protected WebAuthn registration ceremony.
New passkeys remain pending until the administrator acknowledges the one-time
recovery keys. The ceremony requires JavaScript and a compatible authenticator;
TOTP remains available without JavaScript. Recovery keys can be regenerated
from this page after entering the current password and the account's active
second factor. Passkey-only accounts use a five-minute WebAuthn reauthentication
challenge; accounts without a second factor use the password alone. Replacing
the set invalidates every previous key, and the new ten keys are shown once.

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
enabled, and DNS-over-TLS uses port 853 when one is available. The server
issues and automatically renews Let's Encrypt certificates using HTTP-01,
TLS-ALPN-01, or DNS-01. The administrator Bearer API can request an immediate
renewal of an app-managed certificate; system- and user-managed certificates
are rejected. The request has a 60-second limit and records an audit event and
an administrator notification-center entry. The daily `ssl_renewal` task
checks every managed or supplied certificate against the 30-, 14-, 7-, 3-,
and 1-day reminder rungs, once per rung per certificate. The 30- and 14-day
rungs log a warning and create a notification-center entry but never send
email. The 7-, 3-, and 1-day rungs send email only when the global
`notify.email.events_ssl_expiring` switch is enabled and the rung is at or
below `notify.email.ssl_expiring_days` (default 7); each administrator's
`ssl_expiring` email preference controls their message. Messages go to the
notification address, falling back to the account email. The admin panel
shows an urgent expiry banner. Successful renewal ends the reminder ladder
and sends the separate `ssl_renewed` event.
The Email page at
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

The read-only Maintenance page at `/server/administration/maintenance` shows
the current fixed reason, recovery state and counters, plus the configured
self-healing retry interval and attempt limit. It has no maintenance toggle or
settings form; change retry pacing in `server.yml` or a drop-in. If the
database is unavailable, the authenticated admin page cannot load and the
administrator root instead serves the sessionless maintenance diagnostic
shell.

The Announcements page at `/server/administration/announcements` edits
`web.announcements.enabled` and the complete `web.announcements.messages` list.
Each message has a unique ID, one of the warning/info/error/success types, a
title, message, ISO 8601 start and end times with explicit time zones, and a
dismissible flag. Active messages appear in the public page banner dock;
dismissal is a same-origin, CSRF-protected form and stays saved for the browser
while the announcement ID remains unchanged. The editor uses a server-rendered form with the admin
session and CSRF token. It can add one message per save and remove checked rows;
the Bearer API at `/api/v1/server/administration/announcements` reads and
replaces the same object. Saving writes to the configuration layer that
supplies the values and records a `config.updated` audit event.

The Notifications page at `/server/administration/notifications` edits the
global `notify.*` settings assigned to Notifications in AI.md: event email
switches, notification-center retention, database-error and low-disk
thresholds, and toast display settings. SMTP connection and sender settings
remain on the Email page.
The urgent certificate email threshold setting accepts 7, 3, or 1 day before
expiry. Certificate reminders follow the daily `ssl_renewal` task and fixed
30/14/7/3/1-day ladder described above. WebUI delivery follows each
administrator's `ssl_expiring` WebUI preference, while urgent email delivery
also requires the global event switch and the administrator's email
preference. Notification-center retention is 1–3650 days, failure and disk
thresholds are range-checked, and operational repeat intervals must be
positive Go durations.
page uses a native form with the administrator session and CSRF token. It
shows when SMTP is unavailable. Each administrator has a personal history at
`/server/administration/{admin_username}/notifications` and delivery
preferences at `/server/administration/{admin_username}/notifications/preferences`.
The history supports marking one or all notifications as read and clearing the
personal list; security audit events remain in the audit log. Required security
event preferences remain enabled. Logins from a new IP or device, password and
two-factor changes, recovery-key use, and low-key warnings are recorded in the
personal notification center. Other administrators can also receive WebUI
notices when an administrator signs in or out. Profile-token regeneration
notices honor the server email switch and each administrator's WebUI/email
preferences.
Other event producers are still being connected to these delivery settings.

The Bearer-token API at `/api/v1/server/administration/notifications` reads
and updates the same global policy fields. Personal history is available at
`/api/v1/server/administration/{admin_username}/notifications` with optional
`?unread=true`; `POST` to `/read-all` or `/{notification_id}/read` updates read
state, and `DELETE` clears the personal history. Personal channel preferences
are read and partially updated at
`/api/v1/server/administration/{admin_username}/notifications/preferences`.
SMTP credentials are not returned by the global policy resource and remain on
the Email page.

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
editor and the security.txt settings page. Administrators can update `web.robots.allow` and `web.robots.deny` at
`/server/administration/web/robots`. The HTML form uses the admin session and
CSRF token; the JSON API at `/api/v1/server/administration/web/robots` uses an
administrator Bearer token. The public `/robots.txt` endpoint and the admin
preview use the same rendering logic. Changes are written to the configuration
layer that supplies the setting and take effect immediately.

At `/server/administration/web/security`, administrators can edit the security
report URL, optional security email, keyserver host list, and expiration date.
The generated instance report-form URL is read-only. The page includes a
security.txt preview; its form is session-authenticated and CSRF-protected.
`GET` and partial `PATCH /api/v1/server/administration/web/security` expose the
same settings to administrator Bearer tokens, and
`GET /api/v1/server/administration/web/security/preview` returns the rendered
file. Empty security email omits the mail contact. The Expires default is one
year from generation and the file is regenerated with the configured expiry.
On Tor and I2P requests, clearnet reporting contacts are suppressed and saves
leave those clearnet-only values unchanged.

The `/server/administration/web/well-known` page lists the currently served
well-known resources, identifies whether `security.txt` comes from its
generated response or the clearnet operator file, and previews the exact
rendered body for `security.txt` and `llms.txt`. It also reports the dynamic
`/.well-known/change-password` redirect and a PGP public-key entry while a
project keypair exists. Tor requests always use the generated security.txt
variant. Unknown `/.well-known/*`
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
server. Help Markdown is rendered with Goldmark and sanitized with bluemonday.

## Security acknowledgments

The `/server/administration/security/thanks` page manages existing public
researcher acknowledgment entries created when a disclosed report's researcher
opted in to credit. It supports sorting by disclosure date or severity, hiding
or showing an entry, and editing its public display label. Saving requires the
administrator session and CSRF token and records an audit event without storing
researcher contact details. The `handle` form field replaces the `credit`
label when non-empty; the current database schema stores only one display label.

## Analytics tracking

`/server/administration/tracking` configures a supported analytics provider and
its site ID or self-hosted URL. Tracking scripts and the Simple Analytics
fallback are emitted only after the visitor grants analytics consent under the
current privacy policy. Tracking is omitted on Tor and I2P requests. The
administrator page validates provider-specific settings, previews the generated
provider tag, and can test a self-hosted endpoint using a public-address-only
connection check to prevent requests to private or local networks.

## Security keypair

`/server/administration/security/keypair` manages the project OpenPGP key used
for security reports. It can generate the initial keypair, import or export
the private key, rotate or delete the key, and publish or retry publication
of the public key to configured keyservers. Sensitive actions require fresh administrator
authentication, the action-specific confirmation phrase, and a reason; the
attempt is audited, and export is limited to once per hour per administrator.
An imported key with a different project identity requires an explicit,
audited override. Keyserver retry state is persisted and retried by the
scheduler every 15 minutes.

## Disclosure policy

`/server/administration/security/policy` edits the public disclosure policy in
`web.security.policy`. The Markdown is limited to 65,536 UTF-8 bytes. Saving
records the setting name and byte count in the audit log without recording the
policy text; Reset to default removes the override. The public policy page
sanitizes Markdown and renders external links as text.

## Administrator API tokens

`/server/administration/security/tokens` lists the signed-in administrator's
API tokens, including short-lived login tokens, and provides CSRF-protected
rotate and revoke actions. Login tokens are labelled `API login (24 hour)` and
expire automatically. Create
or regenerate the dedicated `profile` token from
`/server/administration/{username}/profile` after entering the current
password. An existing active token of the same administrator can be adopted
there without changing its value, scope, or expiry. Token values are shown
once after creation or rotation; later views show only masked metadata. Stored
values are SHA-256 hashes. Rotating an administrator token records the
`admin.token_regenerated` audit event and sends the configured notice when
server and personal email preferences allow it. The operator token in
`secrets.yml` is separate and
is managed from the Security page with fresh authentication. Rotation
invalidates sessions established with the old operator token while password
sessions stay active. Supported token
scopes are `global`, `read-write`, and `read`; expiration choices include
never, 7 days, 1 month, 6 months, 1 year, a custom UTC date, and the configured
default. The configured maximum expiry is enforced. Regenerating an existing
profile token records the event in the administrator notification center and
sends the configured token-regenerated email when enabled in both server and
personal notification preferences.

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

The administrator profile page also provides a CSRF-protected password change
form. It verifies the current password, applies the configured password policy
and history, keeps the current browser session active, revokes other sessions,
records an audit event, and sends the password-change email when delivery is
available.

Administrators with a verified email can request a one-time reset link at
`/server/auth/password/forgot`. The form accepts exactly one username or email
and returns the same confirmation for matching and non-matching accounts. The
link expires after `user.password_reset_ttl` (one hour by default); opening it
does not consume it. A CSRF-protected password submission applies the current
password policy and history, consumes the token once, revokes administrator
sessions, and records the request and completion audit events without storing
the submitted identity. The API mirrors are documented in [API](api.md).
Maintenance setup remains available for operator recovery when email delivery
is unavailable.

The API login route (`POST /api/v1/server/auth/login`) returns a distinct,
24-hour Bearer token and sets no browser cookie. If the account requires
two-factor authentication, it returns a single-use partial token first; the
client completes that flow at `POST /api/v1/server/auth/2fa`. Passkey API
sign-in uses the challenge and verify routes documented in [API](api.md).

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
**Run now** form. It shows the registered task list and each task's persisted
schedule, status, timing, counts, and recent history. GeoIP, blocklist, CVE,
and release update tasks choose and persist a random minute between 03:00 and
05:59 on first run. The CVE task downloads NVD JSON 2.0 feeds and refreshes the
optional Trivy OCI database when enabled. Blocklist updates run only when
blocklists and automatic updates are enabled. Schedules can be edited through
session- and CSRF-protected forms. The Bearer-token API supports task list,
detail, paginated
history, Run now, task settings updates, and enable/disable
routes at `/api/v1/server/administration/scheduler` and its task-specific
subroutes. Five-field cron schedules accept numeric values, lists, ranges, and
steps; month and weekday names are also accepted case-insensitively (for
example, `0 3 * JAN-MAR MON-FRI`).
The `public_ip_refresh` task runs at startup and every 12 hours by default.
It tries the built-in IP lookup services in order over IPv4 and IPv6,
accepts only a bare public address, and uses a global interface IPv6 address
when external IPv6 lookup is unavailable. Its cached addresses are used for
startup URL resolution after higher-priority host sources.
The required global `cookie_key_rotation` task runs daily at 03:20 by default.
It rotates `cookie_signing_key` after 90 days, retains the previous key for a
seven-day verification overlap, and records the change in the security audit
log.
The public health endpoint also checks that the scheduler completed a polling
cycle within the last two minutes; a stale or missing heartbeat marks that
component unhealthy and degrades the overall service status.
The optional `disk_check` task runs the disk availability probe every five
minutes and can be disabled from the scheduler settings.
The required `healthcheck_self` task runs every five minutes and requests
`/api/v1/server/healthz` through the listener's loopback address. HTTP 200 and
maintenance-mode HTTP 503 count as successful self-checks; HTTPS checks skip
public-certificate verification because they connect to the local listener.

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

`/server/administration/backup` lists archives and provides create, verify,
download, delete, encryption-password, retention, and restore actions. Archives
are verified after creation and before a restore attempt. Restore requests
require typing `RESTORE`; when version warnings apply, the administrator must
also enter the archive version exactly. The online controller enters
maintenance, stops scheduled and background work, drains in-flight writers,
restores through the shared adapter, reopens database state, and requests a
supervised restart. The WebUI returns a localized `202` page in the shared
admin shell and refreshes to the backup page without JavaScript. A restore
failure before live files change recovers service operation; a failure after
live files change remains in maintenance for operator recovery. The
Bearer-token status endpoint is
`GET /api/v1/server/administration/backup/restore/status`.

The scheduled daily backup takes one snapshot, writes a differential archive
against the newest full backup, then writes a full archive from that same
snapshot. On the first run there is no base, so only the full archive is
created. If the scheduled backup password changed since the base full, the
differential is skipped and a new full is written with the current password.
The optional hourly task replaces one cumulative differential against the
newest full backup and stays disabled until enabled in the scheduler.

For offline recovery, stop the server and run
`casanon --maintenance restore [backup-file]`; non-interactive use also needs
`--confirm RESTORE`. The command checks server-stopped and administrator
authorization, verifies the archive before confirmation, and asks for archive
and replacement scheduled-backup passwords when required. Encrypted backups
can use the project-specific backup password and new-password environment
variables documented in [Configuration](configuration.md). When restore
version warnings apply, the command reports and acknowledges the archive
version before applying it. Each archive records a SHA-256 fingerprint of the
installation encryption key. A matching fingerprint identifies a same-server
restore; a different or missing fingerprint requires primary-admin restore
verification. The command reports that decision and writes the recovery marker
before returning. A server process without an operator terminal does not
disclose the token; use `--maintenance setup-token` from a root terminal to
rotate and display it.

## Logs

`/server/administration/logs` lists available log files; choose a type to open
its newest-first entries. The viewer supports a literal text search, UTC time
range, page size, and previous/next navigation. Downloads use a no-store text
attachment. Log contents are HTML-escaped and common credential fields are
redacted in the viewer and API. The current server emits the configured access
log file (`access.log` by default); other types appear only when their files
exist. Audit logs cannot be cleared. Clearing another available log
requires typing `CLEAR` in the session- and CSRF-protected form.

Successful administrator sign-ins are recorded in the audit database with the
administrator name, source IP, user agent, authentication method, and whether
a second factor was used. External identity-provider sign-ins leave
`mfa_used` unknown unless a local second factor was also verified. Sign-out
records the administrator and session duration.

The Bearer-token API is rooted at
`/api/v1/server/administration/logs`: GET the root to list files, GET
`/{type}` for filtered and paginated entries, GET `/{type}/download` for an
attachment, and DELETE `/{type}` to truncate a non-audit log. Entries are
bounded to the newest 8 MiB of each file; `limit` accepts 1–500, `cursor` is
opaque to clients, `q` is a case-insensitive literal search, and `since` and
`until` accept RFC 3339 timestamps. Rotation, retention, auto-refresh, and
audit/error/security/debug log writers are not implemented yet.

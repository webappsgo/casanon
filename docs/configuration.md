# Configuration

At startup, Casanon creates private configuration files and directories. The
main file is `server.yml`; YAML files in `server.d/` are merged in filename
order, and `secrets.yml` is loaded after those files. The config directory and
files are restricted to the current user. Supported settings are validated;
invalid values generally fall back to defaults or a lower-priority layer and
are logged.

## Files

The configuration directory varies by platform; see [Paths](#paths) for the
full platform table. Casanon creates `server.yml` on first start and loads
optional `server.d/*.yml` and `server.d/*.yaml` files in byte-wise filename
order. Hidden files, backups ending in `.bak`, `~` or `.orig`, other
extensions, and subdirectories are ignored. `secrets.yml` is loaded after the
configuration files and contains credentials and generated tokens. A legacy
`server.yaml` filename is renamed to `server.yml` when the latter does not yet
exist.

## Precedence currently implemented

For settings read from files, the effective order is built-in defaults,
`server.yml`, each recognized drop-in in filename order, and `secrets.yml`.
Supported every-start environment variables and command-line flags override
the corresponding file values. The setting-specific sections below identify
these overrides where known.

For example, `server.port: 8080` in `server.yml` is replaced by
`server.port: 8081` in `server.d/20-listener.yml`; `PORT=8082` overrides both,
unless the explicit `--port 8083` flag is supplied.

## Missing, empty, and invalid values

Missing settings use their built-in default or a lower-precedence configured
value. Empty strings are setting-specific: an empty `tor.binary` or
`i2p.binary` requests automatic executable detection; an empty
`i2p.sam_address` disables the external SAM fallback; an empty
`notify.email.smtp_host` enables local SMTP relay detection; and an empty
`page.help.content` selects the built-in Help page. For settings without an
explicit empty-value meaning, leave the key unset to use a lower layer or the
default. Invalid values are rejected where validation is implemented and may
fall back; validation and diagnostic behavior is not yet complete for every
configuration key. Invalid or duplicate `update.*` values are ignored with a
warning naming the source file, line and key, and do not replace a valid value
from a lower-priority layer. The loader checks configuration paths against
the AI.md key catalogue and the gateway listener keys declared in IDEA.md.
Unknown paths are ignored with one warning naming the source file, line, and
key. Documented dynamic GeoIP maps, branding content, and webhook transport
names remain supported. Per-key type and range validation is still incomplete.

## Where changes are saved

Config-backed admin settings write to the file currently supplying that key;
credentials and generated service tokens are stored in `secrets.yml`. Other
admin workflows persist to the application database. Environment- or
flag-overridden settings cannot be changed through the settings form while
that override is active. Per-key source reporting is available only for some
settings; the full source catalogue required by AI.md is not yet complete.

## Environment variables

### URL detection

`server.public_origin` is an optional absolute origin used for generated
activation and administrator invitation links that must not depend on the
request host. Set it in `server.yml` or a `server.d/` drop-in; it has no
environment override. Clearnet origins require HTTPS. HTTP is accepted only
for loopback, private, or overlay hosts. The `url_detection.*` settings control
trusted-proxy learning, its sample threshold and window, change logging, and
live reload. The current validator accepts `url_detection.min_samples` from 1
through 1000 and `url_detection.sample_window` from 1 second through 24 hours.
Learned hosts are retained for 30 days and capped at 1,000 rows.
When no hostname source resolves, startup URL resolution uses the cached
public IPv6 address first, then public IPv4. The server refreshes these through
the built-in lookup services at startup and every 12 hours; if external IPv6
lookup fails, it can use a global unicast IPv6 address from a local interface.

AI.md defines a closed set of environment variables for configuration. There is
no generic `CASANON_*` configuration override. Each variable is read only for
the purpose and lifetime shown below. Every-start variables that map to
settings override file values and are not written to configuration files;
terminal and operational-detection variables follow their own rules.

| Variable | When and effect |
| --- | --- |
| `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`, `BACKUP_DIR` | Every start. Select the matching directory; a matching command-line flag takes precedence. |
| `DATABASE_DIR` | Every start. Selects the SQLite database directory, defaulting to `{data_dir}/db`; there is no command-line flag or YAML key. |
| `LISTEN`, `PORT` | Every start. Override the listener address or port; `--address` and `--port` take precedence. |
| `DNS_PORT`, `SOCKS_PORT`, `HTTP_PROXY_PORT` | Every start. Override the respective raw-protocol listener port. |
| `MODE` | Every start. Selects `production`, `development`, or `debug`; `--mode` takes precedence. |
| `DEBUG` | Every start. A truthy value enables debug mode; `--debug` takes precedence. It is not a configuration key and is not listed by the configuration-source display. |
| `PID_FILE` | Every start. Selects the PID file path unless `--pid` is supplied; it is not a configuration key. |
| `DOMAIN` | Every start. Supplies the public hostname list for URL resolution; the first entry is primary unless a valid request-time trusted-proxy or host rule applies. |
| `HOSTNAME` | Every start as an operating-system/container fallback after `os.Hostname()`; it is not an operator override and is never stored. |
| `TZ` | Every start. Sets the server timezone; the default is `America/New_York`. |
| `NO_COLOR`, `TERM` | Every start. Control terminal output. A non-empty `NO_COLOR` overrides configured color; `TERM=dumb` forces plain output and disables ANSI color and emojis. |
| `CASANON_OUTPUT_COLOR`, `CASANON_OUTPUT_EMOJI` | Every start. Set terminal output color or emoji behavior for Casanon binaries. |
| `LANG`, `LC_ALL` | CLI output only. Participate in system-locale language selection when no configured language or flag takes precedence. |
| `CASANON_BACKUP_PASSWORD` | `--maintenance restore` and `--maintenance backup test` only; supplies an archive password and is never logged. |
| `CASANON_BACKUP_PASSWORD_NEW` | `--maintenance restore` only; supplies the new scheduled-backup password and is never logged. |
| `CASANON_UPDATE_ATTEMPT` | Internal self-update marker only. The updater sets it for the re-executed candidate; it is not an operator setting. |
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | First run only. Seed `branding.title` and `branding.tagline`. |
| `DATABASE_URL`, `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | First run only. Seed database settings; `DATABASE_URL` takes precedence over the separate `DB_*` variables. Credentials are stored in `secrets.yml`. `DATABASE_DRIVER` is a deprecated alias for `DB_TYPE`. |
| `CACHE_URL`, `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | First run only. Seed the cache connection; `CACHE_URL` takes precedence over separate settings. Credential-bearing URLs and `CACHE_PASSWORD` are saved to `secrets.yml`. |
| `I2P_ENABLED` | First run only. Seeds `i2p.enabled`. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_PASSWORD`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | First run only. Seed email settings; `SMTP_PASSWORD` is stored in `secrets.yml`. An unset `SMTP_HOST` leaves SMTP autodetection enabled. |
| `CLUSTER_API_KEY`, `CLUSTER_API_SERVER` | Not implemented. These variables do not currently start an automated cluster join or change server configuration. |

Configuration references of the form `${NAME}` are also resolved at each
configuration load using the operator-named environment variable. Operational
detection variables such as `HOME`, `USERPROFILE`, `DISPLAY`, `WAYLAND_DISPLAY`,
`SHELL`, remote-session markers, and service-manager markers are governed by
their respective path and startup rules; they do not override configuration
keys or appear as configuration sources.

`MODE` and `--mode` accept `production`, `development`, `debug`, and the
aliases `prod`, `dev`, and `devel` (case-insensitive). A bad mode from a file,
environment variable, or server flag is ignored with a warning so the next
valid lower-priority value applies; if none is valid, the mode is
`production`. The separate `--maintenance mode` command treats an invalid
command argument as a usage error.

Database and required-file probe failures put the health endpoint in
`maintenance` state and reject mutating HTTP requests with `503 Service
Unavailable`. Health responses include a fixed reason and message, the time
maintenance began, and retry counters. Database and disk checks run through
the scheduled health probe. Retry counters advance only on scheduled health
probes after the configured interval. Reaching a positive `max_attempts`
stops retrying until restart. JSON, flat text, negotiated human-readable text,
and the browser health page expose the fixed reason and message, maintenance
start time, and self-healing enabled/exhausted state and counters. Changes to
these retry settings require a restart. If the database is
unavailable, the administrator root page returns a read-only, sessionless
diagnostic dashboard with the public maintenance details and fixed operator
guidance. It does not show configuration values, paths, credentials, or logs;
other non-health routes return 503. The dashboard shows a fixed missing-contact
notice only when no administrator contact address can be read. Maintenance
entry and self-healing exhaustion notifications use the configured admin
contact and embedded/custom email templates; lifecycle events are written to
the operations audit log when storage is available. The authenticated,
read-only `/server/{admin_path}/maintenance` page shows the state, counters,
and retry pacing when the database can serve it. A private `maintenance.state`
file in the data directory preserves the maintenance start time across an
operator restart, resets the retry count, and enables the recovery notification
when the service starts healthy. When used-disk space crosses the configured
threshold, cleanup applies the cached backup retention policy, removes log
files older than `maintenance.cleanup.log_retention_days`, and removes
regular temporary files older than 24 hours from `{cache_dir}/tmp/` only when
their basename starts with `{internal_name}-`. It does not follow symlinks,
leave that directory, or scan the shared operating-system temporary directory.

First-run seeding recognizes `DATABASE_URL` or the separate database
variables `DB_TYPE`, `DATABASE_DRIVER` (deprecated alias), `DB_HOST`,
`DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, and `DB_TOKEN`. A
`DATABASE_URL` takes precedence over the separate variables; otherwise
`DB_TYPE` takes precedence over `DATABASE_DRIVER`. Connection settings are
saved to configuration and credentials to `secrets.yml`. Once a database
connection is saved, later changes to these variables are ignored and a
warning names variables that differ. The all-in-one image supplies the
PostgreSQL connection through `DB_TYPE`, `DB_HOST`, `DB_NAME`, `DB_USER`, and
`DB_PASSWORD`; those values seed the connection on first run.

Cache first-run seeding also recognizes `CACHE_URL`, `CACHE_TYPE`,
`CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, and `CACHE_PASSWORD`.
`CACHE_URL` accepts `valkey://`, `valkeys://`, `redis://`, `rediss://`, and
`unix://` URLs and takes precedence over the separate variables. Without a
type, `CACHE_HOST` selects Valkey. The port defaults to `6379`, the database
index to `0`, and `CACHE_PORT` is ignored for a Unix socket. Credentials are
saved to `secrets.yml`; after the first connection is saved, later environment
changes are ignored and warnings name only differing variable names.

Other first-run seeding recognizes `I2P_ENABLED` and the `SMTP_HOST`,
`SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_FROM_NAME`,
`SMTP_FROM_EMAIL`, and `SMTP_PASSWORD` variables. SMTP values are written to
configuration or `secrets.yml` on initial creation; later environment changes
do not replace saved values. The full AI.md closed environment-variable
catalogue is not implemented yet; variables not listed here should not be
assumed to configure the application.

## Cluster Mode

Cluster configuration synchronization is not currently implemented. The
loader treats any `server.d/cluster.yml` file as an ordinary drop-in, and does
not generate it from a database or provide read-only degraded operation. Do
not use it to distribute shared configuration between servers.

## Upgrading

The current loader renames `server.yaml` to `server.yml` if `server.yml` is
absent. It does not yet migrate a `yaml.d/` directory to `server.d/`, or
perform the full AI.md legacy-key migration and `.bak` preservation workflow.
Make a private backup of configuration before upgrading between versions.

## Reference

This reference describes settings currently wired into the application. It is
not yet a complete key-by-key catalogue of every setting specified by AI.md;
check each feature page below for its current behavior and implementation
status.

### Database settings

AI.md defines the following database settings. The application supports SQLite,
libSQL, PostgreSQL, MySQL/MariaDB, and Microsoft SQL Server. The administration
page saves settings for the next start and can test a configured remote
connection. Database settings are restart-required: saving them does not switch
the active database in a running process. On restart, an empty remote database
is initialized from the local SQLite databases when those files exist; the
source files are retained.

| YAML key | Default | Purpose |
|----------|---------|---------|
| `db.driver` | `sqlite` | `sqlite`, `libsql`, `postgres`, `mysql` (including `mariadb`), or `mssql`; an empty value uses SQLite. |
| `db.url` | empty | Complete connection URL or the selected driver's native connection string. It takes precedence over `host`, `port`, `name`, `username`, `password`, and `sslmode`. An empty value selects SQLite at `{db_dir}/server.db`. |
| `db.token` | empty | Write-only libSQL authentication token, stored in `secrets.yml`. |
| `db.host` | `localhost` | Remote database host. |
| `db.port` | empty | Driver port; defaults are PostgreSQL `5432`, MySQL/MariaDB `3306`, and SQL Server `1433`. |
| `db.name` | `{project_name}` | Database name. |
| `db.username` | `{project_name}` | Database user. |
| `db.password` | empty | Write-only database password, stored in `secrets.yml`. |
| `db.sslmode` | empty | `disable`, `prefer`, `require`, `verify-ca`, or `verify-full`; empty uses TLS only when requested by the connection string. |
| `db.cache.path` | `{data_dir}/db/cache.db` | Path reserved for the local SQLite mirror beside a remote primary database. |
| `db.cache.sync_interval` | `30s` | Configured interval for pulling changes into the mirror. |
| `db.cache.max_age` | `1h` | Configured age after which reads go to the reachable remote database. |
| `db.replicas` | empty list | Optional downstream replicas with `name`, `driver`, `url`, `read_only`, and optional `sync`; omitted `sync` inherits `db.sync.enabled`, while `false` denotes a manual copy. |
| `db.sync.enabled` | `true` | Enable synchronization between databases. |
| `db.sync.interval` | `5s` | Database synchronization check interval. |
| `db.pool.max_open` | `25` | Maximum open connections. |
| `db.pool.max_idle` | `5` | Maximum idle connections. |
| `db.pool.max_lifetime` | `5m` | Maximum connection lifetime. |
| `db.pool.max_idle_time` | `1m` | Maximum idle connection time. |
| `db.ssl_ca` | empty | Private CA path; not used by libSQL. |
| `db.ssl_cert` | empty | Client certificate path for mutual TLS; not used by libSQL. |
| `db.ssl_key` | empty | Client key path for mutual TLS; not used by libSQL. |

The `db.cache.*`, `db.sync.*`, and `db.replicas` values are recognized settings,
but the local mirror, offline-write journal/replay, reconciliation, and
downstream replication runtime are not implemented yet.

SQLite files default to `{data_dir}/db/server.db` and
`{data_dir}/db/users.db`. `DATABASE_DIR` changes that directory on every start;
the app creates both files there with private permissions. AI.md defines
`DATABASE_URL` and the `DB_TYPE`, `DB_HOST`, `DB_PORT`,
`DB_NAME`, `DB_USER`, `DB_PASSWORD`, and `DB_TOKEN` variables as first-run
seeds, not ongoing overrides. `DATABASE_URL` takes precedence over the
separate `DB_*` variables. Passwords and tokens belong in `secrets.yml`; a
credential-bearing URL is also secret and must not be placed in `server.yml`,
a drop-in, a command argument, or a log. Empty or omitted password and token
inputs leave stored credentials unchanged; an explicit API `null` clears the
credential. Database environment variables are first-run seeds. The libSQL URL
token is normalized into `secrets.yml`; an already configured `db.token` takes
precedence. Secret values are never returned by the settings API or logged.
Settings updates retain the source layer for non-secret values, while secrets
are written to the secret store.

### Cache settings

The cache defaults to process-local memory. `none` disables cache storage;
`valkey` and `redis` use the Redis protocol and can share rate-limit counters
across application processes. Cache settings are read from `server.yml`,
recognized `server.d/*.yml` drop-ins, and `secrets.yml`; saved settings take
precedence over first-run environment variables. A failed remote cache
connection leaves process-local rate-limit counters active and reports the
cache health check as unavailable.

| YAML key | Default | Purpose |
|----------|---------|---------|
| `cache.type` | `memory` | `none`, `memory`, `valkey`, or `redis`. |
| `cache.url` | empty | `valkey://`, `valkeys://`, `redis://`, `rediss://`, or `unix://` connection URL. A URL with userinfo or a `password`, `pwd`, `token`, or `authToken` query value is stored in `secrets.yml`. |
| `cache.host` | `localhost` | Host name, IP address, or absolute Unix socket URL. |
| `cache.port` | `6379` | TCP port; unused for Unix sockets. |
| `cache.db` | `0` | Numeric database index. |
| `cache.username` | empty | ACL user name. |
| `cache.password` | empty | Write-only cache password stored in `secrets.yml`. |
| `cache.tls` | `false` | Enable TLS for a connection configured with separate fields. |
| `cache.tls_skip_verify` | `true` | Accept an unverified TLS certificate when TLS is enabled. Set to `false` to verify it. |
| `cache.tls_ca` | empty | Private CA path; relative paths are under `{config_dir}/ssl/`. |
| `cache.tls_cert` | empty | Client certificate path; relative paths are under `{config_dir}/ssl/`. |
| `cache.tls_key` | empty | Client key path; relative paths are under `{config_dir}/ssl/`. |
| `cache.pool_size` | `10` | Maximum Redis/Valkey connection pool size. |
| `cache.min_idle` | `2` | Minimum idle Redis/Valkey connections. |
| `cache.timeout` | `5s` | Dial, read, write, and health-check timeout. |
| `cache.prefix` | `casanon:` | Prefix for keys written by Casanon. |
| `cache.ttl` | `1h` | Default lifetime for entries without a caller-provided TTL. |
| `cache.cluster` | `false` | Connect using Redis/Valkey Cluster semantics. |
| `cache.cluster_nodes` | empty list | Cluster node addresses, such as `node1:6379`. |

When `cache.url` is set, it selects the backend and overrides the separate
connection fields. Valkey/Redis TLS URL schemes enable TLS. Client certificate
and key paths must be configured together. Cache settings are restart-required;
saving a new connection does not replace the active client.

All `db.*` settings below are restart-required under AI.md; the active database
is never switched by a settings save. Their types are shown by the value shape
in the defaults column.

| YAML key | Purpose |
|----------|---------|
| `server.address` | IP address for the HTTP listener; defaults to `[::]` |
| `server.port` | HTTP listener port; a free port in `64000`–`64999` is selected and persisted when omitted |
| `server.mode` | `production`, `development`, or `debug`; accepts and normalizes the `prod`, `dev`, and `devel` aliases |
| `server.fqdn` | Hostname recorded for operator reference; it is not used as the public URL host |
| `server.pid` | Create/check the server PID file on Unix outside application containers; defaults to `true` |
| `server.daemonize` | Detach on a manual Unix start; defaults to `false` and is ignored for service-manager and container starts |
| `server.baseurl` | URL path prefix; defaults to `/` |
| `server.admin_path` | Protected administration route segment; defaults to `administration` |
| `healthz.root.enabled` | Mount `/healthz` as a direct alias to `/server/healthz`; defaults to `false` |
| `data.dir` | Data directory |
| `data.cve.source` | NVD JSON 2.0 data-feed base URL; defaults to `https://nvd.nist.gov/feeds/json/cve/2.0`; no API key is used |
| `data.trivy.enabled` | Enable the optional Trivy vulnerability database; defaults to `false` |
| `data.trivy.source` | Trivy database OCI image reference; defaults to `ghcr.io/aquasecurity/trivy-db:2` |
| `cache.dir` | Cache directory |
| `log.dir` | Log directory |
| `log.access.type` | Access log layout: `apache`, `nginx`, `json`, or `custom`; defaults to `apache` |
| `log.access.file` | Access log filename inside `log.dir`; defaults to `access.log` |
| `log.custom` | Custom access log format when `log.access.type` is `custom` |
| `tor.enabled` | Start the hidden service when Tor is available; defaults to `true`. Health reports Tor as disabled when the binary is unavailable |
| `tor.binary` | Tor executable path; empty selects automatic detection |
| `tor.contact_email` | Optional contact address shown on Tor responses |
| `tor.expose` | Whether the onion address may appear in autodiscovery; defaults to `false` |
| `tor.use_network` | Whether app-owned outbound requests use Tor; defaults to `false` |
| `tor.allow_user_preference` | Whether users may override the outbound Tor preference; defaults to `true` |
| `backup.dir` | Backup directory |
| `proxy.trusted` | Additional trusted proxy IP addresses, CIDR ranges, or DNS names; defaults to an empty list |
| `proxy.ip_header` | `auto` or any HTTP token header name up to 64 characters; defaults to `auto` |
| `limit.max_active_requests` | Optional active-handler cap, from 1 to 65,536; defaults to `max(32, min(4096, logical CPUs × 64))` |
| `limit.max_body_size` | Request body cap with a byte unit such as `10MB`; defaults to `10MB` |
| `limit.read_timeout` | HTTP read timeout; defaults to `30s` |
| `limit.write_timeout` | HTTP write timeout; defaults to `30s` |
| `limit.idle_timeout` | HTTP idle-connection timeout; defaults to `120s` |
| `scheduler.timezone` | IANA timezone for cron schedules; defaults to `America/New_York` |
| `scheduler.catch_up_window` | Maximum age for a missed scheduled task to run at startup; defaults to `1h` |
| `maintenance.self_healing.retry_interval` | Delay between failed database or required-file health probes; defaults to `30s`, maximum `24h` |
| `maintenance.self_healing.max_attempts` | Failed maintenance probes before automatic retries stop; defaults to `0` (unlimited) |
| `maintenance.notify.on_enter` | Send the `maintenance_entered` email to `contact.admin.email` when maintenance starts; defaults to `true` |
| `maintenance.notify.on_exit` | Send the `maintenance_recovered` email to `contact.admin.email` when maintenance ends; defaults to `true` |
| `maintenance.cleanup.disk_threshold` | Used-disk percentage that triggers cleanup; defaults to `90` |
| `maintenance.cleanup.log_retention_days` | Log age in days used by disk-pressure cleanup; defaults to `7` |
| `scheduler.<task>.schedule` | Cron or `@every` schedule for a registered task |
| `scheduler.<task>.enabled` | Task switch; tasks required by AI.md cannot be disabled |
| `scheduler.<task>.retry_on_fail` | Whether to retry failures; the default is task-specific (`true` for GeoIP, blocklist, and CVE updates) |
| `scheduler.<task>.retry_delay` | Delay before the first retry; defaults to `1h` for GeoIP/blocklist and `5m` for CVE and other tasks |
| `scheduler.<task>.timeout` | Maximum duration of one task attempt; defaults to `1h` |
| `web.robots.allow` | Paths emitted as `Allow` rules in `/robots.txt`; defaults to `/` and `/api` |
| `web.robots.deny` | Paths emitted as `Disallow` rules; defaults to `/server/{admin_path}` |
| `web.cors` | CORS policy: `*` allows all origins without credentials; a comma-separated list can include origins, `fqdn`, or `remote` and adds HTTPS `DOMAIN` entries plus trusted-proxy-learned origins; an empty string disables CORS headers |

The GeoIP, blocklist, CVE, and release update tasks choose a random minute
between 03:00 and 05:59 on their first run and persist that schedule. The
`cve_update` task consumes NVD JSON 2.0 data feeds and optionally refreshes the
Trivy OCI database when `data.trivy.enabled` is `true`. Their noncritical
health checks are `cve_nvd` and, when enabled, `trivy_db`; both become degraded
after 72 hours without a fresh copy.

`backup_daily` is enabled by default. It snapshots once, writes a cumulative
differential against the newest full backup, then writes a full archive from
the same snapshot. The first run creates only the full archive. `backup_hourly`
is disabled by default; when enabled, it replaces one cumulative differential
against the newest full archive. Both tasks can be disabled in scheduler
settings.
| `web.security.policy` | Optional disclosure-policy Markdown, limited to 65,536 UTF-8 bytes; empty or whitespace uses the built-in policy |
| `web.announcements.enabled` | Show active public announcements; defaults to `true` |
| `web.announcements.messages` | List of announcement objects with unique `id`, `type`, `title`, `message`, ISO 8601 `start` and `end`, and `dismissible`; defaults to an empty list |
| `page.help.content` | Optional Markdown content for `/server/help`; an empty value uses the built-in Help content |
| `page.help.mcp` | Markdown project section for MCP help; first-run `server.yml` includes the Casanon default, and older configs without a value use the generated section |
| `privacy.data.sold` | Whether the instance reports that data is sold or shared for value; defaults to `false` |
| `privacy.data.stored_on_server` | Read-only fact shown on the Privacy page; defaults to `true` |
| `privacy.data.sharing` | List of configured sharing conditions, timing, and data involved |
| `privacy.retention.period` | Operator-supplied retention statement |
| `privacy.retention.export_available`, `privacy.retention.deletion_available` | Whether the Privacy page says export or deletion is available; defaults to `true` |
| `privacy.consent.show_until_acknowledged` | `true` | Keep showing the consent banner until the visitor acts; a valid consent cookie suppresses it. |
| `privacy.consent.message` | Built-in notice that essential cookies are used and preferences and analytics require consent | Banner text when the instance does not declare that data is sold or shared for value. |
| `privacy.consent.message_if_sold` | Built-in notice that data may be shared or sold as described in the privacy policy | Banner text when `privacy.data.sold` is `true`. |
| `privacy.consent.policy_text` | `Privacy Policy` | Text for the privacy-policy link. |
| `privacy.consent.policy_url` | `/server/privacy` | Relative path or HTTPS URL for the privacy policy. |
| `privacy.consent.policy_version` | `1` | Version recorded when the visitor saves consent. |
| `privacy.consent.buttons_decline` | `Decline` | Decline button text. |
| `privacy.consent.buttons_accept` | `I Agree` | Accept button text. |
| `privacy.consent.show_preferences` | `true` | Show the granular preference link. |
| `privacy.consent.preferences_text` | `Manage Preferences` | Granular preference link text. |
| `privacy.cookies.preferences_enabled`, `privacy.cookies.analytics_enabled` | Whether visitors may opt into these cookie categories; both default to `true` |
| `privacy.third_party.services` | Operator-supplied third-party service, purpose, data sent, and HTTPS policy URL entries |
| `tracking.type` | Analytics provider: empty disables tracking; supported values are `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare`, and `none` |
| `tracking.id` | Provider-specific site or beacon identifier; unused by Simple Analytics |
| `tracking.url` | HTTPS self-hosted provider URL; required for Matomo, Piwik, Open Web Analytics, and Umami, optional for Fathom and Plausible |
| `notify.webui.position` | Toast location: `top-right` (default), `top-left`, `bottom-right`, or `bottom-left` |
| `notify.webui.duration`, `notify.webui.warning_duration` | Automatic toast dismissal durations in seconds; defaults are 3 and 5, and `0` disables automatic dismissal |
| `geoip.deny_countries`, `geoip.allow_countries` | Country-code deny list and optional allow-only list; both default to empty |
| `geoip.unknown_behavior`, `geoip.tor_behavior` | Policy for unknown locations and Tor requests; both default to `allow` |
| `geoip.content_restrictions` | Country-code keyed content restriction lists |
| `geoip.presets` | Named country-code lists available on the GeoIP admin page |
| `security.blocklists.enabled` | Enable blocklist enforcement; defaults to `true` |
| `security.blocklists.auto_update` | Update enabled sources on schedule; defaults to `true` |
| `security.blocklists.action` | `reject` with HTTP 403 (default) or `drop` the connection |
| `security.blocklists.reject_message` | Optional custom rejection text; empty uses the translated forbidden message |
| `security.blocklists.log_blocked` | Log blocked requests; defaults to `true` |
| `security.blocklists.extra_sources` | Additional validated IP/domain blocklist sources; the built-in source remains active |
| `security.ip_block.*` | Persistent IP-block enablement, offense escalation, initial/maximum durations, and released/expired history retention |
| `security.account_lockout.*` | Soft-lock, hard-lock, and permanent-lock attempt thresholds and windows |
| `limit.*` | Runtime request budgets and windows for read, write, health, strict, failed-authentication, file-upload, and global-burst classes |
| `web.csp.enabled`, `web.hsts.enabled`, `web.hsts.max_age_seconds` | Browser policy headers and HSTS duration; editable from the Security settings page |
| `page.contact.enabled` | Enable the private report form and its API; defaults to `true` |
| `page.contact.captcha` | Anonymous form challenge provider: `simple` (default), `recaptcha`, or `hcaptcha`; incomplete provider credentials fall back to `simple` |
| `page.contact.captcha_site_key` | Public widget key for reCAPTCHA or hCaptcha |
| `page.contact.success_message` | Message shown after a standard contact report is accepted |
| `contact.admin.email` | Private server-operator recipient; defaults to `webmaster@{fqdn}` and is never shown publicly |
| `contact.security.email` | Security-report recipient; defaults to `security@{fqdn}` and is used as the optional `security.txt` mail contact; an explicitly empty value omits the public mail contact |
| `contact.abuse.email` | Optional abuse/DMCA recipient; falls back to `contact.general.email`, then the private admin recipient |
| `contact.general.email` | Optional public general address and fallback recipient; not used as a public form type |
| `contact.dpo.name`, `contact.dpo.email` | Optional data protection officer identity; privacy report delivery falls back to general, then admin |
| `contact.<role>.webhooks_<transport>` | Optional role notification endpoints for `telegram`, `discord`, `slack`, or `generic`; webhook URLs and their `_secret` values belong in `secrets.yml` |
| `notify.email.smtp_host` | SMTP relay host; an empty value enables local relay detection |
| `notify.email.smtp_port` | SMTP port; defaults to `587` |
| `notify.email.smtp_username` | Optional SMTP authentication username |
| `notify.email.smtp_tls` | `auto`, `starttls`, `tls`, or `none`; defaults to `auto` |
| `notify.email.from_name` | Sender display name; defaults to the application title |
| `notify.email.from_email` | Sender mailbox; defaults to `no-reply@{fqdn}` |

The SMTP password is stored only as `notify.email.smtp_password` in the private
`secrets.yml` file. Do not put it in `server.yml`, drop-ins, or a command-line
argument. The Email page writes relay settings to the configuration layer that
supplies them and writes password changes to `secrets.yml`.

The contact form offers abuse, DMCA, and privacy reports only. Security
reports are accepted through the rotating link published by `/server/security`
and `/.well-known/security.txt`. Contact CAPTCHA secrets belong in
`secrets.yml` as `page.contact.captcha_secret_key`; `security.encryption_key`
and webhook URLs/secrets are also private values. The built-in `simple`
challenge works without JavaScript or third-party requests. Provider CAPTCHA
verification fails closed, and Tor/I2P requests always use the local simple
challenge.

SMTP environment variables seed configuration only when `server.yml` is first
created: `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_PASSWORD`,
`SMTP_FROM_NAME`, and `SMTP_FROM_EMAIL`. The password is seeded into
`secrets.yml`; the other values go into `server.yml`. Later environment changes
do not override the saved settings.

At startup and after an Email settings change, the server performs an SMTP
handshake. A configured but unreachable relay disables email with a warning;
it does not stop startup or reject a settings save. If `smtp_host` is empty,
the server probes local SMTP candidates in priority order and keeps a successful
host in memory for that process. No discovered value is written to a file.
Email is unavailable when no relay responds, and messages are neither queued
nor attempted while unavailable.

With `smtp_tls: auto`, port `465` uses implicit TLS. Other ports start with a
plain SMTP greeting and `EHLO`, then use STARTTLS when the relay offers it.
Explicit `starttls` requires a successful upgrade; `tls` uses implicit TLS on
the selected port; `none` uses a plain SMTP connection. SMTP credentials are
sent only after TLS is established. TLS certificate verification is relaxed
only when the configured host is a private, loopback, link-local, or
shared-address-space IP literal; hostnames remain verified even when they
resolve to private addresses.

Set `DOMAIN` to a comma-separated list of public hostnames when generated
absolute URLs need a configured host. A trusted proxy's validated forwarded
host takes precedence. A direct request host is used only when it matches an
explicit `DOMAIN` entry; otherwise URL generation falls back to the first
configured domain, so an untrusted `Host` value cannot control generated links.

Tor settings load from the layered configuration files. When enabled and a Tor
binary is available, the server starts its own process and stores the v3
hidden-service identity under `data.dir/tor/site`. `tor.expose` enables the onion field in
autodiscovery and `Onion-Location` on top-level clearnet HTML navigations.
`tor.use_network` enables Tor's private SOCKS
listener, but application outbound clients and user preferences do not yet use
it. `tor.contact_email` is loaded but is not yet displayed on Tor responses.
Manual Tor configuration and identity actions are also unfinished.

Access requests are written to the private `log.access.file` under `log.dir`.
The server supports Apache Combined, Nginx Common, JSON Lines, and custom
layouts selected by `log.access.type`. Custom layouts use `log.custom` and the
placeholders listed in AI.md's “Custom Format Variables” section. Successful
GET requests to the health endpoints are omitted; failed health responses are
logged. Query strings are excluded from the standard layouts. Log rotation,
retention, and administrator editing of logging settings are not implemented.

When retries are enabled, the scheduler makes up to three retries with
exponential delays (for example, `5m`, `10m`, and `20m`).

Example:

```yaml
limit:
  max_active_requests: 128
  max_body_size: 10MB
  read_timeout: 30s
  write_timeout: 30s
  idle_timeout: 120s

scheduler:
  session_cleanup:
    schedule: "@every 15m"
    enabled: true
    retry_on_fail: true
    retry_delay: 5m
```

These five values can be set in `server.yml` or a `server.d/*.yml` drop-in.
Drop-ins override `server.yml` in filename order. An invalid value is ignored
with a warning that names its file, line, and key; a lower-priority value then
applies. An omitted `max_active_requests` uses the CPU-scaled default without
a warning.
The current server reads these limits at startup; live reload of limit changes
is not implemented yet.

The authenticated Server Settings page and its Bearer-token API expose the six
`server.address`, `server.port`, `server.mode`, `server.fqdn`,
`server.daemonize`, and `server.pid` values. A save updates the layer that
currently supplies each key (`server.yml` by default, or its overriding
drop-in) with an atomic private-file replacement. Values overridden by `LISTEN`,
`PORT`, `MODE`, `--address`, `--port`, `--mode`, or `--daemon` are read-only.
Listener address/port, mode, and daemonize/PID changes require a restart.
`server.mode` is saved for the next start and reports `restart_required: true`;
it does not change the running process mode. The `--maintenance mode` command
also applies its saved value at the next start. Proxy settings are managed on
the Network page and API; saves take effect immediately and are resolved again
from the merged config layers, so an empty or invalid drop-in continues to fall
back to the lower layer.
`server.port` accepts one port or a comma-separated HTTP/HTTPS pair, such as
`80,443`. With a pair, cleartext HTTP redirects to HTTPS except for loopback,
`.onion`, `.i2p`, and ACME HTTP-01 challenge requests. A single port uses TLS
when `ssl.enabled: true`; port 443 is treated as HTTPS. The runtime loads a
valid `ssl.cert`/`ssl.key` pair first, then searches the system Let's Encrypt
directory and the configured Let's Encrypt and local certificate directories
in the AI.md order. Certificate names must match the first `DOMAIN` host when
set, otherwise `server.fqdn`, and the certificate must be current.
DNS-over-TLS uses port 853 and the same certificate when lookup succeeds;
without one, DoT is unavailable.

The SSL/TLS page and its authenticated API persist `ssl.enabled` and the
`ssl.letsencrypt.enabled`, `email`, `staging`, `challenge`, `dns_provider`,
and `domains` settings to the supplying configuration layer. Defaults are
disabled HTTPS, disabled Let's Encrypt, `http-01`, and an empty domain list.
The runtime applies `ssl.enabled`, `ssl.cert`, `ssl.key`, and
`ssl.min_version`. Let's Encrypt issuance and scheduled renewal support
HTTP-01, TLS-ALPN-01, and lego DNS-01 providers. DNS credentials use the
dedicated encrypted credential workflow and are excluded from the general
settings resource. The SSL page and API mask stored values and clear the
DNS validation timestamp when the provider or credentials change.

The built-in scheduler runs in the server process and writes its task state to
`server.db`. Its activity is written to `scheduler.log` under the configured
log directory. The first scheduler startup chooses and persists a random
minute and hour from 03:00 through 05:59 for `geoip_update` (on Sundays),
`blocklist_update` (daily), and `update_check` (daily), unless an explicit
schedule is configured. `database_check` runs every minute,
`session_cleanup` every 15 minutes, `token_cleanup` every 15 minutes,
`ip_block_cleanup` every minute, and `security_cleanup` daily at 03:30.
`public_ip_refresh` performs an initial refresh before startup output and then
runs every 12 hours by default; set `scheduler.public_ip_refresh.enabled` to
`false` to disable the startup and scheduled external refreshes. Its cached
result is used only after the configured and hostname-based URL sources.
Blocklist updates run only when blocklists and automatic updates are enabled.
When Tor is enabled and installed, `tor_health` checks the authenticated Tor
control port every 10 minutes and requests a managed restart if Tor is no
longer bootstrapped.
Schedules support standard five-field cron expressions and `@every` intervals
of at least 10 seconds. Schedule edits made in the authenticated admin page or
API are persisted in `server.db` and loaded at startup. Other AI.md scheduled
tasks and live reload of configuration files are not implemented yet.

`/robots.txt` treats all crawlers, including AI crawlers, the same. It writes
the configured `Allow` and `Disallow` rules and includes the absolute
`/sitemap.xml` URL only when the request origin resolves safely. The sitemap
contains public content pages and API documentation allowed by those rules;
it never lists API endpoints or administration paths. It returns `503` when
the origin is unresolved.

`seo.sitemap.max_urls` caps the number of listed public routes (the default
is 50,000). Set `seo.sitemap.include_images: true` to add the configured
OpenGraph image to each listed route when OpenGraph metadata is enabled.
`seo.feed.title` overrides the Atom and RSS channel title; without it the
display brand and then the project name are used. Casanon has no primary
public item resource, so both feeds are valid and contain no entries.

Other settings described in AI.md are not implemented yet. The current
`secrets.yml` contains the generated operator token at `server.token`. It is
created on first startup and retained across restarts. The token must use the
`adm_` prefix followed by 32 alphanumeric characters; a malformed configured
value disables operator-token authentication until it is corrected. Other
secret keys are not active yet. An invalid operator token adds the
`server_token_invalid` degraded-health reason while critical health checks stay
available. If `secrets.yml` cannot be parsed, Casanon leaves the file untouched,
starts without operator authentication, and reports `secrets_unreadable` in
degraded health. Repair the file and restart; Casanon does not replace it or
generate credentials over it.

### Trusted reverse proxies

Configure upstream proxies in `server.yml` or a `server.d/*.yml` drop-in:

```yaml
proxy:
  trusted:
    - 203.0.113.10
    - 198.51.100.0/24
    - lb.internal.example
  ip_header: auto
```

The list accepts individual IP addresses, CIDR ranges, and DNS names. DNS
names are resolved at startup and refreshed every five minutes. Invalid entries
invalidate that layer's `proxy.trusted` value; the loader warns with the file,
line, and key, then keeps the lower-priority value. Empty or missing lists
leave lower layers in effect.

Loopback, private, and link-local address ranges are trusted automatically.
The listener's own IPv4 `/24` or IPv6 `/64` is also trusted for container
sidecars. Those ranges do not belong in `proxy.trusted`. Only requests whose
immediate TCP peer is in the effective trusted set may use forwarded scheme,
host, or client IP headers. A directly connected public peer cannot forge
those headers to affect URL construction or client IP attribution.
`proxy.ip_header` defaults to `auto`, which checks `X-Forwarded-For`,
`Forwarded`, `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, then
`X-Client-IP`. Set it to one of those or a custom HTTP token header name to
pin the source. For `X-Forwarded-For` and `Forwarded`, the server walks from
the nearest hop toward the client, skipping trusted proxy addresses and
stopping at the first untrusted address; an invalid hop falls back to the
nearest valid hop to its right. Other pinned headers provide one address.
Headers are accepted only from trusted peers. The resolved canonical address
is used for login rate limiting and audit/session IP records. A proxy using a
single-value header must overwrite it rather than pass through client input.
Both proxy settings are available on the authenticated Network page and take
effect immediately after a successful save.

### DNS forwarding

| Setting | Default | Description |
| --- | --- | --- |
| `dns.enabled` | `true` | Enables the raw DNS UDP/TCP listener. |
| `dns.address` | `[::]` | Address used by the UDP/TCP listener. |
| `dns.port` | `53` | DNS UDP/TCP port. Resolvers require the standard port by default. |
| `dns.allowed_sources` | `[]` | IP addresses or CIDRs allowed to query DNS, DoT, and DoH. Empty allows all clients. Configure in `server.yml` or a drop-in. |
| `http_proxy.enabled` | `true` | Enables the public HTTP forward-proxy listener. |
| `http_proxy.address` | `[::]` | Public HTTP proxy listener address. |
| `http_proxy.port` | `3128` | Public HTTP proxy listener port. |
| `http_proxy.allowed_sources` | `[]` | IP addresses or CIDRs allowed to use the HTTP proxy. Empty allows all clients. |
| `socks.enabled` | `true` | Enables the public SOCKS5 listener. |
| `socks.address` | `[::]` | Public SOCKS5 listener address. |
| `socks.port` | `9050` | Public SOCKS5 listener port. |
| `socks.allowed_sources` | `[]` | IP addresses or CIDRs allowed to use SOCKS5. Empty allows all clients. |
| `ssl.enabled` | `false` | Serve HTTPS on the web listener using the configured or discovered certificate. |
| `ssl.cert` | `""` | Optional manual PEM certificate path; relative paths are under `config.dir/ssl`. |
| `ssl.key` | `""` | Optional separate PEM private-key path; relative paths are under `config.dir/ssl`. Empty uses a key embedded in `ssl.cert`. |
| `ssl.min_version` | `TLS1.2` | Minimum TLS version (`TLS1.2` or `TLS1.3`). |
| `ssl.letsencrypt.enabled` | `false` | Request and renew certificates through Let's Encrypt. The server supports HTTP-01, TLS-ALPN-01, and DNS-01 challenges; DNS provider credentials are encrypted in `secrets.yml`. Configure `ssl.letsencrypt.email`, `ssl.letsencrypt.challenge`, `ssl.letsencrypt.dns_provider`, and `ssl.letsencrypt.domains` as needed. |

`DNS_PORT`, `HTTP_PROXY_PORT`, and `SOCKS_PORT` override the respective listener
ports on every start. Address, enabled state, port, and source-range changes
take effect after restart. Ordinary DNS queries are forwarded to the system-
configured resolver. `.onion` queries use the managed Tor DNSPort and `.i2p`
queries use the local I2P SAM address book. Unknown overlay names return
NXDOMAIN; unavailable overlay resolvers return SERVFAIL. A successful I2P
address-book lookup does not yield an IP address, so A and AAAA questions
return NOERROR with an empty answer section (NODATA). DNS responses are not
cached. UDP/TCP listeners are disabled with
`dns.enabled: false`; the `/dns-query` DoH endpoint remains available. The
application can serve HTTPS and DNS-over-TLS with a valid configured or
discovered certificate; otherwise configure a trusted reverse proxy to serve
DoH over HTTPS. The DNS source policy applies to DoH,
using the resolved client IP only when the HTTP peer is trusted.

The DNS-over-HTTPS endpoint at `/dns-query` and the UDP/TCP listeners (port 53
by default) forward ordinary DNS wire messages to the operating system's
configured DNS servers. On Unix systems, system DNS servers come from
`/etc/resolv.conf`; on Windows, they come from the configured network
interfaces. Casanon tries each configured server and retries over TCP when a
UDP reply is truncated. There is no separate upstream setting in `server.yml`.
The `.onion` resolver uses the managed Tor DNSPort and `.i2p` uses the local
I2P SAM address book. Unknown overlay names return NXDOMAIN; unavailable
overlay resolvers return SERVFAIL. A successful I2P address-book lookup does
not yield an IP address, so A and AAAA questions return NOERROR with an empty
answer section (NODATA). DNS responses are not cached. The UDP/TCP listeners bind to
`dns.address`. `dns.allowed_sources` supports individual IPs and CIDRs; an
empty list allows IPv4 and IPv6 clients. DNS-over-TLS is
available on port 853 when certificate lookup succeeds, and uses the same
source-range policy as UDP/TCP and DoH. The DNS bind address is configurable.

### Debug endpoints

Debug endpoints are available only when `--debug` or a truthy `DEBUG` enables
the debug flag. `--mode debug` and `MODE=debug` enable it by default; an
explicit false debug flag keeps the endpoints off. With the flag off, the
root `/debug/*` paths return `404`. With it on, every debug request requires
`Authorization: Bearer {server.token}`. The versioned API has no debug alias.
The authenticated tree provides pprof, redacted expvar output, safe
configuration details, registered routes, cache and database diagnostics,
scheduler status, memory and goroutine summaries, the themed error-page check,
and the component gallery. Query values and referrer query strings are
redacted from debug logs. Debug request and response headers are logged with
credential, cookie, and session values replaced by `xxxxx`. Request and
response bodies are omitted unless `debug.log_bodies` is `true`; JSON and
URL-encoded form fields with sensitive names are redacted, and unsupported or
invalid formats are logged as redacted markers. `debug.max_body_log_size`
limits captured body bytes and marks truncated records.

### Remote syslog

Remote syslog delivery is disabled by default and runs asynchronously. It
forwards access, server, error, audit, and security events. Debug events are
sent only when debug mode is producing them and
`log.syslog.forward_debug` is true. Each sink has its own bounded queue; a
full queue drops the newest event and increments
`casanon_syslog_dropped_events_total`.

| Setting | Default | Description |
| --- | --- | --- |
| `log.syslog.enabled` | `false` | Enables the remote syslog sink; requires a valid address. |
| `log.syslog.forward_debug` | `false` | Also forwards debug events to this sink when debug mode is active. |
| `log.syslog.address` | `""` | Host, host and port, bracketed IPv6 and port, or an absolute Unix socket path. Empty disables the sink. |
| `log.syslog.transport` | `udp` | `udp`, `tcp`, or `tls`; defaults to port 514 for UDP/TCP and 6514 for TLS when the address omits a port. |
| `log.syslog.app_name` | project name | RFC 5424 APP-NAME. |
| `log.syslog.facility` | `user` | RFC 5424 facility. |
| `log.syslog.tls_verify_peer` | `true` | Verifies the collector certificate and hostname for TLS. TLS requires version 1.2 or newer. |
| `log.syslog.tls_ca_file` | `""` | Optional CA bundle, resolved inside `{config_dir}/ssl/`. |
| `log.syslog.tls_client_cert_file` | `""` | Optional mutual TLS client certificate inside `{config_dir}/ssl/`. |
| `log.syslog.tls_client_key_file` | `""` | Optional mutual TLS key inside `{config_dir}/ssl/`; the private key must be mode `0600`. |

UDP sends one best-effort RFC 5424 datagram per message. TCP uses RFC 6587
octet-counted framing. TLS uses RFC 5425 over TCP with peer verification.
Unix socket paths are valid only for UDP and TCP and cannot include a port.
Plain UDP and TCP do not provide confidentiality or peer authentication; TLS
is recommended. Referenced CA, client certificate, and client key files are
included in backups and restored to their configured `ssl/` paths. In cluster
mode, provision these files on every node; cluster join does not copy them.

### Metrics

| Setting | Default | Description |
| --- | --- | --- |
| `metrics.enabled` | `true` | Enables the authenticated metrics endpoints. |
| `metrics.root.enabled` | `true` | Enables `/metrics[/{service}]` aliases. |
| `metrics.allow_unauthenticated` | `false` | Disables service-token checks; use only on firewalled internal networks. |
| `metrics.include_system` | `true` | Exposes CPU, memory, and data-directory disk metrics. |
| `metrics.include_runtime` | `true` | Exposes Go runtime metrics. |
| `metrics.duration_buckets` | `[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]` | Increasing positive HTTP latency histogram bounds in seconds. |
| `metrics.size_buckets` | `[100, 1000, 10000, 100000, 1000000, 10000000]` | Increasing positive HTTP request/response histogram bounds in bytes. |
| `metrics.loki.enabled` | `false` | Enables asynchronous outbound Loki log delivery; requires the full push URL below. |
| `metrics.loki.url` | `""` | Full URL ending in `/loki/api/v1/push`; HTTPS is required for public hosts. HTTP is accepted only for loopback or private-network hosts. |
| `metrics.loki.debug` | `false` | Also sends debug records when debug logging is active. |
| `metrics.loki.tenant` | `""` | Optional tenant sent as `X-Scope-OrgID`. |
| `metrics.loki.environment` | `""` | Optional low-cardinality `environment` stream label. |
| `metrics.loki.token.push` | `""` | Optional bearer credential, stored in `secrets.yml`. |
| `metrics.loki.username` / `metrics.loki.password` | `""` | Optional paired Basic credentials, stored in `secrets.yml`; use instead of the push token. |

The Loki sink batches up to 1,000 log records and flushes once per second. Its
10,000-record pending queue, including a batch in delivery, never blocks
application logging; a full queue drops the newest record. Debug records are
sent only when debug mode is producing them and `metrics.loki.debug` is true.
The service label is the project name, and level is the only other automatic
label. `/server/metrics/loki` reports local delivery state
without contacting the collector or returning log content, URL, or credentials.
The outbound push credential and the generated `metrics.loki.token.pull`
status-endpoint credential are separate.

Prometheus, Grafana, and Loki service tokens are generated into `secrets.yml`
when absent. The authenticated Metrics page can update endpoint, alias,
authentication, and collector settings. Collector selection takes effect after
restart. Prometheus, Grafana, and Loki status tokens can be replaced or
regenerated there; the Loki status token is separate from the outbound push
credential. Each new value is shown once. The Bearer-token API is available at
`/api/v1/server/administration/metrics` and returns regenerated credentials once.

### Paths

Use `--config`, `--data`, `--cache`, `--log`, and `--backup` to override their
respective paths. `--pid` sets the PID file path; `PID_FILE` supplies the same
path when the flag is absent. Outside Windows and application containers, the
default is `/var/run/webappsgo/casanon/casanon.pid` for privileged startup and
`{data_dir}/casanon.pid` for unprivileged startup. Defaults are:

| Environment | Config | Data | Cache | Logs | Backups |
|-------------|--------|------|-------|------|---------|
| Linux container | `/config/casanon` | `/data/casanon` | `/data/casanon/cache` | `/data/log/casanon` | `/data/backups/casanon` |
| Privileged Linux/BSD | `/etc/webappsgo/casanon` (BSD: `/usr/local/etc/webappsgo/casanon`) | `/var/lib/webappsgo/casanon` (BSD: `/var/db/webappsgo/casanon`) | `/var/cache/webappsgo/casanon` | `/var/log/webappsgo/casanon` | `/mnt/Backups/webappsgo/casanon` (BSD: `/var/backups/webappsgo/casanon`) |
| Unprivileged Linux/BSD | `~/.config/webappsgo/casanon` | `~/.local/share/webappsgo/casanon` | `~/.cache/webappsgo/casanon` | `~/.local/log/webappsgo/casanon` | `~/.local/share/Backups/webappsgo/casanon` |
| macOS | `~/Library/Application Support/webappsgo/casanon` (privileged: `/Library/Application Support/webappsgo/casanon`) | Same as config when unprivileged; `/Library/Application Support/webappsgo/casanon/data` when privileged | `~/Library/Caches/webappsgo/casanon` (privileged: `/Library/Caches/webappsgo/casanon`) | `~/Library/Logs/webappsgo/casanon` (privileged: `/Library/Logs/webappsgo/casanon`) | `~/Library/Backups/webappsgo/casanon` (privileged: `/Library/Backups/webappsgo/casanon`) |
| Windows | `%APPDATA%\webappsgo\casanon` (privileged: `%ProgramData%\webappsgo\casanon`) | `%LOCALAPPDATA%\webappsgo\casanon` | `%LOCALAPPDATA%\webappsgo\casanon\cache` | `%LOCALAPPDATA%\webappsgo\casanon\logs` | `%LOCALAPPDATA%\Backups\webappsgo\casanon` |

The `~` paths are relative to the account running Casanon. Run `casanon --help`
for the path override flags.

### Environment and precedence

`CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`, and `BACKUP_DIR` override
default paths. `LISTEN`, `PORT`, `MODE`, and `DEBUG` provide environment
settings. Explicit command-line flags take precedence over environment
variables, which take precedence over supported file values and defaults.

The server accepts `--address`, `--port`, `--baseurl`, `--mode`, `--color`,
`--lang`, `--debug`, `--daemon`, and `--pid` in addition to the path flags.
`--daemon` overrides `server.daemonize` for a manual Unix start. Daemonization
is skipped for service-managed or container starts; Windows remains in the
foreground and reports that daemon mode is unsupported.
Run `casanon --help` for the complete current flag list.

### Internationalization

| YAML key | Default | Purpose |
|----------|---------|---------|
| `i18n.available_languages` | `[en, es, fr, de, it, ar]` | Enabled locales offered by the Preferences picker and considered for `Accept-Language`. The six required locales must remain enabled; additional registered locales can be narrowed. |
| `i18n.default_language` | `en` | Supported locale used when the request has no supported `lang` query, language cookie, or `Accept-Language` match. |

The public language preference is changed only from `/server/preferences`.
Its language select lists enabled locales by registry native name and starts with
Automatic, which follows request detection. A supported `?lang=` query selects
that response and is stored for one year only when the Preferences consent
category is accepted. Otherwise it affects only that response. Selecting
Automatic removes the language cookie. Request detection uses the supported
query value, then the language cookie, then the best supported
`Accept-Language` match, then `i18n.default_language`, and finally English.
Unsupported or disabled explicit query and cookie values resolve to English.

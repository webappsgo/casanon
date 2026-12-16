# Configuration

At startup, Casanon creates private configuration files and directories. The
main file is `server.yml`; YAML files in `server.d/` are merged in filename
order, and `secrets.yml` is loaded after those files. The config directory and
files are restricted to the current user. Invalid settings are not all rejected
yet, so use only the settings listed here.

## Supported settings

The current file loader reads these keys:

| YAML key | Purpose |
|----------|---------|
| `server.address` | IP address for the HTTP listener; defaults to `[::]` |
| `server.port` | HTTP listener port; a free port in `64000`–`64999` is selected and persisted when omitted |
| `server.mode` | `production`, `development`, or `debug` |
| `server.fqdn` | Hostname recorded for operator reference; it is not used as the public URL host |
| `server.pid` | Create/check the server PID file on Unix outside application containers; defaults to `true` |
| `server.daemonize` | Detach on a manual Unix start; defaults to `false` and is ignored for service-manager and container starts |
| `server.baseurl` | URL path prefix; defaults to `/` |
| `server.admin_path` | Protected administration route segment; defaults to `administration` |
| `healthz.root.enabled` | Mount `/healthz` as a direct alias to `/server/healthz`; defaults to `false` |
| `data.dir` | Data directory |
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
| `scheduler.<task>.schedule` | Cron or `@every` schedule for a registered task |
| `scheduler.<task>.enabled` | Task switch; tasks required by AI.md cannot be disabled |
| `scheduler.<task>.retry_on_fail` | Whether to retry failures; the default is task-specific (`true` for GeoIP, blocklist, and CVE updates) |
| `scheduler.<task>.retry_delay` | Delay before the first retry; defaults to `1h` for GeoIP/blocklist and `5m` for CVE and other tasks |
| `scheduler.<task>.timeout` | Maximum duration of one task attempt; defaults to `1h` |
| `web.robots.allow` | Paths emitted as `Allow` rules in `/robots.txt`; defaults to `/` and `/api` |
| `web.robots.deny` | Paths emitted as `Disallow` rules; defaults to `/server/{admin_path}` |
| `web.cors` | CORS policy: `*` allows all origins without credentials; a comma-separated list can include origins, `fqdn`, or `remote` and adds HTTPS `DOMAIN` entries plus trusted-proxy-learned origins; an empty string disables CORS headers |
| `page.help.content` | Optional Markdown content for `/server/help`; an empty value uses the built-in Help content |
| `page.help.mcp` | Markdown project section for MCP help; first-run `server.yml` includes the Casanon default, and older configs without a value use the generated section |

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
Listener and process changes require a restart; the settings API reports
`restart_required` after a successful patch. Proxy settings are managed on the
Network page and API; saves take effect immediately and are resolved again
from the merged config layers, so an empty or invalid drop-in continues to
fall back to the lower layer.
The current listener supports one HTTP port only. Dual HTTP/HTTPS ports and
TLS listener setup remain unfinished, so the settings form and API reject a
comma-separated port value instead of saving a configuration the runtime
cannot start.

The built-in scheduler runs in the server process and writes its task state to
`server.db`. Its activity is written to `scheduler.log` under the configured
log directory. The current runtime registers `database_check` every minute,
`session_cleanup` every 15 minutes, and `token_cleanup` every 15 minutes.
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

## Trusted reverse proxies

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

## DNS forwarding

| Setting | Default | Description |
| --- | --- | --- |
| `dns.enabled` | `true` | Enables the raw DNS UDP/TCP listener. |
| `dns.address` | `[::]` | Address used by the UDP/TCP listener. |
| `dns.port` | `53` | DNS UDP/TCP port. Resolvers require the standard port by default. |
| `dns.allowed_sources` | `[]` | IP addresses or CIDRs allowed to query DNS. Empty allows all clients. Configure in `server.yml` or a drop-in. |
| `http_proxy.enabled` | `true` | Enables the public HTTP forward-proxy listener. |
| `http_proxy.address` | `[::]` | Public HTTP proxy listener address. |
| `http_proxy.port` | `3128` | Public HTTP proxy listener port. |
| `http_proxy.allowed_sources` | `[]` | IP addresses or CIDRs allowed to use the HTTP proxy. Empty allows all clients. |
| `socks.enabled` | `true` | Enables the public SOCKS5 listener. |
| `socks.address` | `[::]` | Public SOCKS5 listener address. |
| `socks.port` | `9050` | Public SOCKS5 listener port. |
| `socks.allowed_sources` | `[]` | IP addresses or CIDRs allowed to use SOCKS5. Empty allows all clients. |

`DNS_PORT`, `HTTP_PROXY_PORT`, and `SOCKS_PORT` override the respective listener
ports on every start. Address, enabled state, port, and source-range changes
take effect after restart. UDP/TCP listeners are disabled with
`dns.enabled: false`; the `/dns-query` DoH endpoint remains available. The
application does not yet provide built-in TLS, so configure a trusted reverse
proxy to serve that endpoint over HTTPS. The DNS source policy applies to DoH,
using the resolved client IP only when the HTTP peer is trusted.

The DNS-over-HTTPS endpoint at `/dns-query` and the UDP/TCP listeners (port 53
by default) forward clearnet DNS wire messages to the operating system's configured DNS
servers. The UDP/TCP listeners bind to `dns.address`. On Unix systems, system
DNS servers come from `/etc/resolv.conf`; on Windows, they come from the configured
network interfaces. Casanon tries each configured server and retries over TCP
when a UDP reply is truncated. `dns.allowed_sources` supports individual IPs
and CIDRs; an empty list allows IPv4 and IPv6 clients. There is no separate upstream setting in
`server.yml`. `.onion` and `.i2p` queries return DNS SERVFAIL until their
overlay resolvers are implemented. DNS-over-TLS is not yet available. The DNS
bind address is configurable.

## Metrics

| Setting | Default | Description |
| --- | --- | --- |
| `metrics.enabled` | `true` | Enables the authenticated metrics endpoints. |
| `metrics.root.enabled` | `true` | Enables `/metrics[/{service}]` aliases. |
| `metrics.allow_unauthenticated` | `false` | Disables service-token checks; use only on firewalled internal networks. |
| `metrics.include_system` | `true` | Exposes CPU, memory, and data-directory disk metrics. |
| `metrics.include_runtime` | `true` | Exposes Go runtime metrics. |
| `metrics.duration_buckets` | `[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]` | Increasing positive HTTP latency histogram bounds in seconds. |
| `metrics.size_buckets` | `[100, 1000, 10000, 100000, 1000000, 10000000]` | Increasing positive HTTP request/response histogram bounds in bytes. |

Prometheus, Grafana, and Loki service tokens are generated into `secrets.yml`
when absent. The administrator metrics settings page and API are not implemented
yet; configure these values in `server.yml` or a drop-in.

## Paths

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

## Environment and precedence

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

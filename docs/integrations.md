# Integrations

The current implementation exposes health, OpenAPI, GraphQL prototype, and
autodiscovery routes. Autodiscovery returns the project name, version, current
API version, CLI minimum version, and an empty CLI version map. It includes the
managed Tor onion address only when Tor is running and `tor.expose` is enabled;
public health output also suppresses the hostname while exposure is off. The
`urls` list remains empty. When exposure is enabled, top-level clearnet
HTML navigations also receive an `Onion-Location` header. Tor requests are
recognized only on the managed hidden-service listener when the request host
matches the active onion hostname. Their generated absolute URLs use the onion
host and `http://`, and session, CSRF, consent, and preference cookies retain
the `Secure` attribute. Server-rendered Tor and I2P pages display external
clearnet project and attribution links as plain text so the browser stays on
the overlay site.
The I2P manager starts a dedicated `i2pd` process when available, otherwise it
can connect to an operator-configured SAM bridge. It creates a persistent
eepsite identity and serves the admin-enabled `.b32.i2p` host on a loopback
backend. I2P is enabled by default in an application container and disabled by
default on a host; `i2p.expose` controls whether its hostname appears in public
discovery and health output. The server checks provider health every 30 seconds
and retries failed restarts with a 30/60/120-second backoff that remains capped
at 120 seconds until the provider recovers or the server shuts down.

OIDC, LDAP, and SAML provider management and login callback routes are
available. Password/TOTP/recovery-key API login issues a distinct 24-hour
Bearer token, and passkey assertion login is available through the server API.
Recovery keys can be regenerated from the account security page or Bearer API
after current-password and configured second-factor reauthentication. The
administrator authentication settings API exposes password policy, MFA and
credential-free provider summaries. OIDC sessions retain encrypted refresh
tokens, refresh on the configured interval, and end locally when refresh fails;
provider removal revokes its sessions. Browser passkey enrollment is available
from the administrator's account security page
and requires the current password, a compatible authenticator, JavaScript, and
acknowledgement of the one-time recovery keys. TOTP remains available without
JavaScript. Webhooks, activated agents, federation, and native-app
associations are not implemented. The generated AI discovery document is served at
`/.well-known/llms.txt` and `/llms.txt`; other unsupported well-known entries
return 404. `/robots.txt` and `/sitemap.xml` are generated using the configured
crawler rules and request origin. The MCP endpoint is available at `/mcp`,
`/api/mcp`, and `/api/v1/server/mcp` and exposes registry-backed API tools to
valid administrator Bearer tokens according to their scopes. It supports
`ping`, `tools/list`, and `tools/call`; it does not negotiate sessions or
accept the legacy `initialize` handshake. Connection help is available from
`/server/help/mcp` and `/api/v1/server/help/mcp`. The DNS-over-HTTPS handler
accepts GET base64url queries and POST `application/dns-message` requests, and
returns DNS wire-format responses. The resolver core routes clearnet, `.onion`,
and `.i2p` questions through separate backends and has no direct-clearnet
fallback. Ordinary names use the system resolver. The server exposes this
resolver at `/dns-query` and over UDP/TCP;
UDP/TCP bind to `dns.address` and port 53 by default. DNS-over-TLS uses port
853 when a valid certificate is available. HTTPS can use the same configured
or discovered certificate; otherwise serve `/dns-query` through a trusted
TLS-terminating reverse proxy. `.onion` queries use the managed Tor DNSPort
and `.i2p` queries use the local I2P SAM address book. Unknown overlay names
return NXDOMAIN; unavailable overlay resolvers return SERVFAIL. A successful
I2P address-book lookup confirms a destination name but does not yield an IP
address, so A and AAAA queries return NOERROR with an empty answer section
(NODATA). DNS name comparison folds ASCII letters only; non-ASCII label bytes
remain distinct. DNS responses are not cached. DNS source ranges are configurable
in `server.yml` or a drop-in with `dns.allowed_sources` and apply to UDP, TCP,
DoT, and DoH. SOCKS access can be restricted with `socks.allowed_sources`.

The DNS wire and extension behavior targets RFC 1034, RFC 1035, RFC 2181, and
RFC 6891. DNS-over-TLS follows RFC 7858, DNS-over-HTTPS follows RFC 8484, and
`.onion` handling follows RFC 7686. Full clause-by-clause DNS RFC conformance
coverage is still in progress.

I2P hostnames map locally to I2P destinations through the router's address
book; they are not Internet IP addresses. See the [I2P naming and address
book documentation](https://i2p.net/en/docs/overview/naming/) and [RFC
1035 response codes](https://www.rfc-editor.org/rfc/rfc1035).

The HTTP forward proxy listens on port 3128. The SOCKS5 listener accepts
no-auth CONNECT sessions on port 9050. Both bound concurrency, apply their
configured source ranges, and route clearnet and onion destinations through
Tor. Outbound `.i2p` destinations are unsupported and fail closed; I2P serves
the local eepsite and address-book DNS lookups. Aggregate bandwidth accounting
is not yet connected to the listeners.

## Metrics

When `metrics.enabled` is true, Prometheus exposition is available at
`/server/metrics` and `/server/metrics/prometheus`; `/metrics` is enabled by
default and can be disabled with `metrics.root.enabled`. Each service uses a
separate Bearer token stored in `secrets.yml`. Metrics currently include
application metadata, HTTP request counts and histograms using configured
buckets, active requests, database connection-pool counts, authentication
attempts and active administrator sessions, Go runtime statistics, and system
CPU/memory/data-directory disk usage when enabled. The Grafana endpoint
returns the Grafana dashboard document, and the Loki endpoint reports local
outbound delivery state. When enabled, Loki delivery uses bounded asynchronous
batches, tenant and bearer or Basic authentication settings, and the configured
low-cardinality labels. The push URL must end in `/loki/api/v1/push`; HTTPS is
required for public hosts, while HTTP is accepted only for loopback or
private-network hosts. Redirects are not followed. The endpoint never probes Loki
or returns log content, target details, or credentials. The administrator Metrics page and
Bearer-token API at
`/api/v1/server/administration/metrics` control endpoint access, collector
options, and Prometheus, Grafana, and Loki status tokens. The Loki status token
is distinct from the outbound push credential. Keep these endpoints on an
internal network and do not expose them through a public reverse proxy.

Remote syslog is a separate optional sink configured with `log.syslog.*`. It
emits RFC 5424 messages over UDP, octet-counted TCP, or TLS over TCP. UDP and
TCP default to port 514; TLS defaults to 6514. TLS verifies the collector's
certificate and hostname and requires TLS 1.2 or newer. It supports a custom
CA bundle and mutual TLS client certificate and key, all resolved below
`{config_dir}/ssl/`. The client key must have mode `0600`. Absolute Unix
socket paths are supported with UDP and TCP only. The sink is asynchronous
with a bounded queue; queue overflow drops the newest event and increments
`casanon_syslog_dropped_events_total`. Debug forwarding is independent from
Loki and requires `log.syslog.forward_debug: true` while debug mode is
producing events. Referenced TLS files are backed up and restored to the same
paths; in cluster mode, configure them separately on each node.

## Progressive web app

Public pages link to the embedded `/manifest.json`, versioned icons, and the
service worker at `/sw.js`; `/favicon.ico` serves the multiresolution icon.
Service workers require HTTPS, except on browser
localhost origins. The worker checks navigation over the network first and
keeps offline copies only for eligible public pages, keyed by the rendered
theme, language, and consent variant. It never caches API responses or
administrator-session pages. When no cached page is available it renders an
offline or server-unavailable message and retries navigation automatically.
Static assets use a seven-day worker cache with a 50 MB cap.

The Help page at `/server/help#install` has browser-specific installation
steps. Its Install button appears only when the browser provides the install
prompt; otherwise the browser's built-in installation controls remain
available. Installed apps can receive a service-worker update prompt. The
page also displays an offline status indicator when the browser reports that
it has lost connectivity. Build-stamp cookies and ETags support cache recovery
after an update; the purge header clears caches and storage, never cookies.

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
the `Secure` attribute. Server-rendered Tor pages display external project and
attribution links as plain text so the browser does not leave the onion site.
The I2P manager starts a dedicated `i2pd` process when available, otherwise it
can connect to an operator-configured SAM bridge. It creates a persistent
eepsite identity and serves the admin-enabled `.b32.i2p` host on a loopback
backend. I2P is enabled by default in an application container and disabled by
default on a host; `i2p.expose` controls whether its hostname appears in public
discovery and health output.

External identity, webhooks, agents, federation, and native-app associations
are not implemented. The generated AI discovery document is served at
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
return NXDOMAIN; unavailable overlay resolvers return SERVFAIL; known I2P
destinations do not synthesize A/AAAA records. DNS cache
is also unfinished. DNS source ranges are configurable
in `server.yml` or a drop-in with `dns.allowed_sources` and apply to UDP, TCP,
and DoH. SOCKS access can be restricted with `socks.allowed_sources`.

The HTTP forward proxy listens on port 3128. The SOCKS5 listener accepts
no-auth CONNECT sessions on port 9050. Both bound concurrency, apply their
configured source ranges, route clearnet and onion destinations through Tor,
and route `.i2p` destinations through the active I2P SAM session. Every route
fails closed when its provider is unavailable. Aggregate bandwidth accounting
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
returns an initial dashboard document, and the Loki endpoint reports a disabled
delivery state. Database query/error, cache and scheduler instrumentation, Loki
delivery, and complete dashboard coverage are not implemented yet. The
administrator Metrics page and Bearer-token API at
`/api/v1/server/administration/metrics` control endpoint access, collector
options, and Prometheus, Grafana, and Loki status tokens. The Loki status token
is distinct from the outbound push credential. Keep these endpoints on an
internal network and do not expose them through a public reverse proxy.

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

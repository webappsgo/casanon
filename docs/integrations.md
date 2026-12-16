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
I2P runtime management is not implemented.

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
fallback. The app forwards clearnet queries to the system-configured DNS
servers, retrying configured servers and using TCP when a UDP response is
truncated. The server exposes this resolver at `/dns-query` and over UDP/TCP;
UDP/TCP bind to `dns.address` and port 53 by default. Built-in TLS is not
implemented, so serve `/dns-query` over HTTPS through a trusted TLS-terminating
reverse proxy. `.onion` and `.i2p` queries currently return DNS SERVFAIL
because their overlay resolver adapters are not wired; DoT, HTTP/SOCKS
source-range controls, and cache are also unfinished. DNS source ranges are
configurable in `server.yml` or a drop-in with `dns.allowed_sources` and apply
to UDP, TCP, and DoH.

The HTTP forward-proxy core and SOCKS5 CONNECT handler are reusable
components in `src/proxy`. The SOCKS5 handler negotiates no-auth sessions,
routes destinations through an injected dialer, and relays the connection;
neither proxy currently has a public listener or runtime configuration.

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

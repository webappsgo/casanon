# Security

The current server applies bounded HTTP timeouts, a 10 MiB request-body cap,
a CPU-scaled concurrency limit, baseline browser security headers, URL
canonicalization, path traversal rejection, and UUID request IDs. The initial
setup and administrator login use one-time setup credentials, password
hashing, CSRF checks, session cookies, and login throttling. Administrator
Bearer tokens are stored as SHA-256 hashes, scoped to their owner, and checked
for expiration and scope on each request. Profile-token creation and operator
token regeneration require fresh authentication. Operator credentials live in
`secrets.yml`; first start prints a newly generated value once, while runtime
authentication caches only its SHA-256 hash. Regeneration updates the live
credential, revokes operator-token sessions, preserves password sessions, and
writes an audit event without recording the token value. Trusted-proxy address
resolution is restricted to configured peers. Tor requests are accepted on a
dedicated loopback listener with PROXY-protocol circuit IDs; the application
uses the circuit marker instead of a client IP, ignores forwarded host and
scheme headers, emits HTTP onion origins, and keeps cookies `Secure`. The
onion address is advertised to clearnet browsers only when `tor.expose` is
enabled. Public Tor pages render external targets as plain text, and
administrator scheduler and server-information timestamps use UTC. Several
controls required by AI.md, including the complete
authorization matrix, global rate limits, audit-event coverage, and secret
lifecycle management, remain unfinished.

Health output is public and contains component states, version/build
information, runtime mode, and aggregate counters. It does not expose client
addresses or filesystem paths. Do not add secrets or diagnostic error details
to public responses.

## Security reporting

`/robots.txt` is generated from `web.robots.allow` and `web.robots.deny`. It
includes a per-request absolute sitemap URL when the request origin resolves.
`/sitemap.xml` lists public content pages and API documentation while excluding
API routes and paths denied by the robots rules. The required `llms.txt`
discovery document is served at `/.well-known/llms.txt` and `/llms.txt`.
`/.well-known/security.txt` publishes the GitHub private vulnerability
reporting URL, the request-origin disclosure policy URL, and an expiry one
year after generation. An operator file at
`{data_dir}/web/.well-known/security.txt` replaces the generated body for
clearnet requests; Tor requests use the generated onion-only variant, which
does not read the operator file. The endpoint is available without
authentication over GET and HEAD; unsupported methods receive 405. Tor
requests receive onion URLs and the optional `tor.contact_email` instead of
the clearnet GitHub contact. Contact-form, email, PGP, and the coordinated
disclosure workflow remain unfinished. Unknown `/.well-known/` paths return
404. MCP requires a
valid Bearer token on every request. Browser Origins must match an own origin,
a configured public origin, or an explicit CORS allow-list entry; wildcard
CORS does not authorize MCP. Cookies do not authenticate it.

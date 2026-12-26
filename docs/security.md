# Security

The current server applies bounded HTTP timeouts, a 10 MiB request-body cap,
a CPU-scaled concurrency limit, baseline browser security headers, URL
canonicalization, path traversal rejection, and UUID request IDs. The initial
setup and administrator login use one-time setup credentials, password
hashing, CSRF checks, session cookies, per-IP rate limits, and persistent
account lockout and IP-block enforcement. Administrator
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
enabled. Public Tor and I2P pages render external clearnet targets as plain
text. Administrator
security settings include rate-limit budgets, CSP/HSTS controls, account-lockout
thresholds, IP-block escalation, and the administrator path. Further
authorization, audit-event, and secret-lifecycle requirements remain tracked
in the implementation backlog.

The `admin_session` browser cookie is HMAC-SHA256 signed with the shared
`cookie_signing_key`, scoped to `/`, and accepted only when its signature
matches the current key or the previous key during its seven-day overlap.
Unsigned, malformed, or invalidly signed values are treated as absent. The
global `cookie_key_rotation` task rotates the key after 90 days and records the
rotation in the security audit log.

Trusted source ranges appear on the administrator allowlist page. Entries from
configuration are read-only; persistent entries added by administrators are
audited and applied immediately. Allowlisted addresses bypass the configured
blocklist, rate limits, and GeoIP country checks, but administrator routes
still require authentication.

Health output is public and contains component states, version/build
information, runtime mode, and aggregate counters. It does not expose client
addresses or filesystem paths. Do not add secrets or diagnostic error details
to public responses.

The supported well-known resources are `/.well-known/security.txt`, the
generated `/.well-known/llms.txt`, and `/.well-known/pgp-key.asc` while a
project keypair exists. `/.well-known/change-password` redirects an
authenticated administrator to that administrator's profile page and sends an
unauthenticated request to the password recovery path. Responses are not
cached. Unknown well-known paths return 404.

The administrator recovery form accepts exactly one username or verified email
at `/server/auth/password/forgot` and returns a generic confirmation. Reset
tokens are stored only as SHA-256 digests. The reset link is not cached or
allowed to set a referrer; its GET validates without consuming it, and its
CSRF-protected POST applies password policy/history, consumes it once, revokes
administrator sessions, and records audit events without retaining the
submitted identity. The API routes are listed in [API](api.md).

## Security reporting

On clearnet, security reports use the configured private vulnerability
reporting URL, a rotating 48-hour instance report URL, and the optional
`contact.security.email` address in that order. The instance link accepts the
current and previous window, and its raw token is never logged. Tor responses
omit the clearnet reporting URL and security email, showing only
`tor.contact_email` when configured. I2P responses omit clearnet contacts and
all email addresses. When
`page.contact.enabled` is false, the instance-form contact is omitted and
contact GET/POST requests return 404.

Administrators manage the report URL, optional mail contact, keyserver hosts,
and expiry at `/server/administration/web/security`. Its preview and the
Bearer-protected GET/PATCH API use the same configuration as the public file.
The generated instance report URL is read-only. An empty security email omits
the mail contact; the default expiry is one year from generation.

The public `/server/contact` page offers only abuse, DMCA, and privacy
reports. It is never placed in navigation, the footer, or the sitemap. Form
pages use noindex headers and metadata, same-origin checks, a single-use
signed form token, a CAPTCHA, a hidden honeypot, bounded in-memory rate
limits, content validation, and a separate review-and-confirm step. Standard
reports send one plain-text email using the configured From address and the
reporter's address only as Reply-To; the server never sends an automatic
reply. Tor and I2P submissions use the self-hosted arithmetic challenge.

Security-mode submissions are encrypted to the generated project OpenPGP key
when it exists; otherwise they use AES-256-GCM under
`security.encryption_key`. Researcher contact details are encrypted
separately. The project private key is stored as an Argon2id-derived
AES-256-GCM envelope under `{config_dir}/security/pgp.priv.asc.enc`; its
public key is available at `/.well-known/pgp-key.asc`. The administrator
security keypair page shows the fingerprint and supports generation, private
key import and export, rotation, deletion, and publication to configured
keyservers. Sensitive actions require fresh authentication, a typed action
phrase, and a reason; attempts are audited and limited per administrator.
Import identity mismatches require an explicit audited override. Failed
keyserver submissions are kept in persistent retry state.
A submitted OpenPGP public key is validated and used to encrypt the
acknowledgment. The maintainer notification contains the encrypted report
payload, never plaintext vulnerability details. The authenticated report
tracker exposes decrypted details only to administrators; the public status
link shows status, researcher-visible comments, and disclosure date.
Tracking IDs and status tokens are never written to the access log. Contact
block events record only the reason and client IP in `security.log`.

The security-report storage schema includes encrypted report and contact
blobs, status and disclosure metadata, single-use daily status-token hashes,
and researcher-credit rows. Closed reports are removed by the scheduled
security-cleanup task according to `security.reports.retention_days`. The
public security policy and acknowledgment routes are available at
`/server/security/policy` and `/server/security/thanks`. Researcher status
notifications are not implemented yet.

MCP requires a valid Bearer token on every request. Browser Origins must
match an own origin, a configured public origin, or an explicit CORS
allow-list entry; wildcard CORS does not authorize MCP. Cookies do not
authenticate it.

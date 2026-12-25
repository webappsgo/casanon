# API

The current API version is `v1`.
The administrator path defaults to `administration`; replace that segment in
admin routes when `server.admin_path` is configured to another value.

## URL Detection settings

`GET /api/v1/server/{admin_path}/url/settings` returns writable settings in
`data.settings`, plus readonly `data.detected_domains` and
`data.inferred_wildcard`. `PATCH` accepts a nested partial YAML-shaped object
containing `url_detection.learning`, `url_detection.min_samples`,
`url_detection.sample_window`, `url_detection.log_changes`,
`url_detection.live_reload`, and `server.public_origin`. Unknown or readonly
keys return `400`; invalid values return `422`; successful saves apply without
a restart and record a `config.updated` audit event.
The current validator accepts `url_detection.min_samples` from 1 through 1000
and `url_detection.sample_window` from 1 second through 24 hours; validation
errors identify the invalid key.

| Method | Path | Response |
|--------|------|----------|
| GET | `/api/v1/server/healthz` | Health JSON; `200` when degraded, `503` when a critical component is unhealthy or maintenance is active; database health is cached from two-second read/write probes on a 30-second scheduler interval; scheduler health requires a heartbeat within two minutes; Tor's component check appears only when a provider is installed; degraded reasons include malformed operator tokens or unreadable secrets; maintenance responses include only a fixed reason/message and self-healing state/counters |
| GET | `/api/v1/server/healthz.txt` | Flat health text, including the same public-safe maintenance fields when maintenance is active |
| GET | `/api/healthz` | Unversioned health JSON alias |
| GET | `/server/healthz` | Browser health page or negotiated text; both show public-safe maintenance fields when maintenance is active |
| GET | `/healthz` | Optional direct alias to `/server/healthz` when `healthz.root.enabled: true` |
| GET | `/api/v1/server/metrics`, `/api/metrics` | Default Prometheus metrics endpoint and unversioned alias; per-service Bearer token required unless unauthenticated access is explicitly enabled |
| GET | `/api/v1/server/metrics/{service}`, `/api/metrics/{service}` | Service-specific metrics, Grafana dashboard, or Loki status endpoint; access requires the service token |
| GET | `/api/v1` | API discovery response |
| GET | `/api/v1/server/swagger` | OpenAPI JSON |
| GET | `/api/swagger` | OpenAPI JSON alias |
| GET | `/api/v1/server/graphql` | Read-only GraphQL prototype; currently returns health data and does not parse query selections |
| POST | `/api/v1/server/graphql` | Read-only GraphQL prototype; currently returns health data and does not parse query selections |
| GET | `/api/graphql` | Unversioned GraphQL alias |
| POST | `/api/graphql` | Unversioned GraphQL alias |
| GET | `/api/autodiscover` | Public project/API/CLI metadata; the onion address is present only when Tor is running and `tor.expose` is enabled |
| POST | `/api/v1/server/auth/login` | Validate administrator credentials; returns a 24-hour `adm_` Bearer login token, or a single-use partial token when two-factor verification is required |
| POST | `/api/v1/server/auth/password/forgot` | Accept exactly one `username` or `email`; always returns the same `202` response and sends a reset link only for an enabled administrator with a verified email and working SMTP |
| POST | `/api/v1/server/auth/password/reset` | Accept `{ "token": "…", "password": "…" }`; apply password policy/history, atomically consume the single-use token, and revoke administrator sessions |
| POST | `/api/v1/server/auth/2fa` | Complete an administrator API login with TOTP or a recovery key and return a 24-hour Bearer login token |
| POST | `/api/v1/server/auth/recovery/use` | Complete a partial administrator login with a recovery key and return a login token |
| GET | `/api/v1/server/auth/check` | Validate the supplied Bearer token and return its credential kind and scope |
| POST | `/api/v1/server/auth/passkey/challenge` | Start a discoverable WebAuthn assertion for API sign-in |
| POST | `/api/v1/server/auth/passkey/verify` | Verify a WebAuthn assertion and return a 24-hour `adm_` Bearer login token |
| POST | `/server/auth/passkey/challenge`, `/server/auth/passkey/verify` | CSRF and same-origin protected browser passkey sign-in; success creates an administrator session cookie |
| GET, POST | `/server/auth/password/forgot` | Request an administrator password reset with exactly one `username` or `email`; the response does not reveal whether an account matched |
| GET, POST | `/server/auth/password/reset/{token}` | Validate the emailed one-time link without consuming it on GET; the CSRF-protected POST changes the password and consumes the token |
| GET | `/api/v1/server/help` | Public Help page content as Markdown and registered Help pages |
| GET | `/api/v1/server/help/mcp` | MCP connection details, resolved endpoint URLs, read-scoped tools, and the project section |
| POST | `/api/v1/server/mcp`, `/api/mcp`, `/mcp` | MCP Streamable HTTP endpoint; Bearer token required |
| GET | `/.well-known/llms.txt`, `/llms.txt` | Generated AI discovery document from public and authenticated API routes |
| GET | `/.well-known/security.txt` | RFC 9116 security contacts, disclosure policy URL, and yearly expiry |
| GET | `/.well-known/change-password` | Redirects an authenticated administrator to their profile and other visitors to the password recovery path; response is `no-store` |
| GET | `/api/v1/server/contact` | Public report-form metadata, field constraints, captcha instructions, a single-use form token, offered types, security URL, and abuse address only |
| POST | `/api/v1/server/contact` | Submit the report in two calls: the first returns a signed review and delivers nothing; the confirmed second call delivers a standard report or stores an encrypted security report |
| GET | `/api/v1/server/security` | Public coordinated-disclosure contacts and generated reporting URLs; Tor and I2P responses omit clearnet contacts, and I2P omits all email contacts |
| GET | `/api/v1/server/security/policy` | Public disclosure policy Markdown |
| GET | `/api/v1/server/security/thanks` | Public researcher acknowledgments |
| GET | `/.well-known/pgp-key.asc` | Project security public key; returns `404` until generated |
| GET | `/server/{admin_path}/security/keypair` | Administrator keypair status page and fingerprint |
| POST | `/server/{admin_path}/security/keypair/generate` | Generate the initial project keypair when none exists |
| POST | `/server/{admin_path}/security/keypair/rotate` | Rotate the project keypair and re-encrypt stored reports |
| POST | `/server/{admin_path}/security/keypair/import` | Import an armored private key; multipart form |
| POST | `/server/{admin_path}/security/keypair/export` | Download the armored private key |
| POST | `/server/{admin_path}/security/keypair/delete` | Delete the active project keypair |
| POST | `/server/{admin_path}/security/keypair/publish` | Publish or retry publication of the public key to configured keyservers |
| GET | `/api/v1/server/administration/security/reports` | List security-report metadata; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/security/reports/{tracking_id}` | Update report status, severity, researcher-visible comment, disclosure date, or CVE; administrator Bearer token required |
| POST | `/server/consent` | Browser form action for accept, decline, or granular consent save; same-origin and CSRF protected |
| POST | `/server/announcements/dismiss` | Dismiss a configured public announcement for this browser; same-origin and CSRF protected |
| POST | `/server/preferences` | Browser form action for theme and consent settings, including the preference reset action |
| POST | `/server/ccpa` | Save or withdraw the browser's sale/sharing opt-out; sessionless, CSRF protected, and available when `privacy.data.sold` is enabled |
| GET | `/server/preferences/sync` | Server-rendered export and import page; also negotiates text/plain and JSON |
| POST | `/server/preferences/sync` | CSRF-protected browser import form; redirects with `303` |
| GET | `/server/preferences/sync/import` | Shared preference import link; only writes cookies when this browser already accepted preference cookies |
| GET | `/api/v1/server/preferences` | Current guest preference values in the standard JSON response envelope |
| GET | `/api/v1/server/preferences/sync` | Current preferences plus an absolute import URL and portable short code |
| GET | `/api/v1/server/preferences/sync/import` | Stateless import; returns applied/ignored values and never writes consent or credentials |
| POST | `/api/v1/server/preferences` | Partial guest preference update using JSON or form fields; no ambient authentication or CSRF required |
| GET | `/api/v1/server/administration/network` | Read listener and trusted-proxy settings, plus Tor and I2P status; administrator Bearer token required |
| GET, PATCH | `/api/v1/server/administration/security/auth` | Read or update password policy and MFA settings, with credential-free OIDC, LDAP, and SAML provider summaries; administrator Bearer token required |
| GET, POST | `/api/v1/server/administration/security/auth/{family}/providers` | List or create named OIDC, LDAP, or SAML identity providers; credentials are accepted in write bodies and never returned |
| GET, PATCH, DELETE | `/api/v1/server/administration/security/auth/{family}/providers/{provider}` | Read, update, or remove one OIDC, LDAP, or SAML identity provider; administrator Bearer token required |
| POST | `/api/v1/server/administration/security/auth/{family}/providers/{provider}/test` | Test provider connectivity and configuration without exposing provider credentials |
| GET | `/api/v1/server/administration/security/auth/saml/providers/{provider}/metadata` | Download the provider's SP metadata XML |
| POST | `/api/v1/server/administration/security/auth/saml/providers/{provider}/certificate` | Generate a new SAML SP certificate or upload a PEM certificate and key |
| GET | `/api/v1/server/administration/admins/count` | Read the aggregate administrator count; no administrator listing is available |
| POST | `/api/v1/server/administration/admins/invite` | Create an anonymous administrator invitation; the absolute URL is returned once, while only its SHA-256 hash is stored |
| GET | `/api/v1/server/administration/admins/invites` | List only the authenticated administrator's invitations, without URLs or token hashes |
| DELETE | `/api/v1/server/administration/admins/invites/{id}` | Revoke only the authenticated administrator's invitation |
| POST | `/api/v1/server/administration/admins/{username}/disable` | Disable a known administrator, revoke sessions and tokens, and record the reason |
| POST | `/api/v1/server/administration/admins/{username}/enable` | Enable a known administrator and record the reason |
| DELETE | `/api/v1/server/administration/admins/{username}` | Delete a known non-primary administrator |
| GET | `/api/v1/server/administration/backup` | List available backups; administrator Bearer token required |
| POST | `/api/v1/server/administration/backup` | Create a backup; returns `201` with its record |
| GET | `/api/v1/server/administration/backup/{id}` | Read backup metadata |
| DELETE | `/api/v1/server/administration/backup/{id}` | Delete a backup unless it is a base required by another backup |
| GET | `/api/v1/server/administration/backup/{id}/download` | Download a backup; response is marked `no-store` |
| POST | `/api/v1/server/administration/backup/test` | Verify a backup archive and return the verification result |
| POST | `/api/v1/server/administration/backup/restore` | Verify version acknowledgement and archive, then accept a restore with `202`; the controller enters maintenance, stops background work, drains writers, restores through the shared adapter, reopens database state, and requests a supervised restart. A new-installation restore blocks primary-admin access until the restore token is verified |
| GET | `/api/v1/server/administration/backup/restore/status` | Read the persisted restore operation state and sanitized failure class |
| GET, PATCH | `/api/v1/server/administration/backup/settings` | Read or update backup schedule, retention, and encryption settings |
| GET | `/api/v1/server/auth/invite/server/{token}` | Validate an administrator invitation without consuming it |
| POST | `/api/v1/server/auth/invite/server/{token}` | Atomically consume an administrator invitation and create the account |
| PATCH | `/api/v1/server/administration/network` | Update web listener and trusted-proxy settings; invalid values return `422`, and listener address/port changes report that a restart is required |
| POST | `/api/v1/server/administration/ssl/renew` | Request a bounded renewal of an app-managed certificate; system- and user-managed certificates return `409`, and renewal failures return a sanitized error class |
| GET | `/api/v1/server/administration/privacy` | Read the configured privacy and consent settings; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/privacy` | Update a partial set of validated privacy and consent settings |
| GET | `/api/v1/server/administration/announcements` | Read `web.announcements.enabled` and the configured message list; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/announcements` | Replace the enabled flag and message list; invalid or duplicate IDs and invalid date ranges return `422` |
| GET | `/api/v1/server/administration/{admin_username}/notifications` | Read the authenticated administrator's notification history, newest first; `?unread=true` filters unread items |
| POST | `/api/v1/server/administration/{admin_username}/notifications/{notification_id}/read` | Mark one owned notification as read |
| POST | `/api/v1/server/administration/{admin_username}/notifications/read-all` | Mark all of the authenticated administrator's notifications as read |
| DELETE | `/api/v1/server/administration/{admin_username}/notifications` | Clear the authenticated administrator's personal history; security audit events are retained |
| GET, PATCH | `/api/v1/server/administration/{admin_username}/notifications/preferences` | Read or partially update per-administrator WebUI and email event preferences; required security events stay enabled |
| GET | `/api/v1/server/administration/security/settings` | Read the security policy, request budgets, browser headers, account lockout, and IP-block settings |
| PATCH | `/api/v1/server/administration/security/settings` | Partially update security settings; unknown keys return `400`, invalid values return `422` |
| GET | `/api/v1/server/administration/{username}/profile/security` | Read the signed-in administrator's TOTP, recovery-key, and passkey status |
| POST | `/api/v1/server/administration/{username}/profile/security/totp/setup` | Start TOTP enrollment after current-password verification |
| POST | `/api/v1/server/administration/{username}/profile/security/totp/verify` | Verify a TOTP enrollment code and return recovery keys once |
| POST | `/api/v1/server/administration/{username}/profile/security/recovery-keys/ack` | Acknowledge saving the one-time recovery keys and activate TOTP |
| POST | `/api/v1/server/administration/{username}/profile/security/totp/disable` | Disable TOTP after password and exactly one second-factor proof |
| POST | `/api/v1/server/administration/{username}/profile/security/totp/recovery-keys` | Replace recovery keys after password and required second-factor proof |
| POST | `/api/v1/server/administration/{username}/profile/security/reauthenticate/passkey/challenge` | Start a short-lived passkey reauthentication challenge |
| POST | `/api/v1/server/administration/{username}/profile/security/passkey/setup` | Start passkey enrollment after current-password verification |
| POST | `/api/v1/server/administration/{username}/profile/security/passkey/register` | Verify a passkey registration and return recovery keys once |
| PATCH, DELETE | `/api/v1/server/administration/{username}/profile/security/passkey/{id}` | Rename or revoke one of the signed-in administrator's passkeys |
| GET | `/api/v1/server/administration/security/policy` | Read the effective disclosure policy Markdown and whether it uses the default |
| PUT | `/api/v1/server/administration/security/policy` | Replace disclosure policy Markdown; content is limited to 65,536 UTF-8 bytes |
| DELETE | `/api/v1/server/administration/security/policy` | Remove the disclosure policy override and restore the built-in default |
| GET | `/api/v1/server/administration/security/ratelimit` | Read request-budget settings |
| PATCH | `/api/v1/server/administration/security/ratelimit` | Partially update request-budget settings |
| GET, POST | `/api/v1/server/administration/security/blocked-ips` | List active block records and create a manual block |
| GET | `/api/v1/server/administration/security/blocked-ips/{ip}` | Read details for one block record |
| PATCH, DELETE | `/api/v1/server/administration/security/blocked-ips/{ip}` | Update a block or remove it |
| POST | `/api/v1/server/administration/security/blocked-ips/bulk` | Apply a bulk block-management action |
| GET | `/api/v1/server/administration/security/blocked-ips/export` | Export block records |
| DELETE | `/api/v1/server/administration/security/blocked-ips/expired` | Purge expired block records |
| GET | `/api/v1/server/administration/security/locked-accounts` | List locked administrator accounts |
| DELETE | `/api/v1/server/administration/security/locked-accounts/{kind}/{id}` | Unlock a locked administrator account |
| GET | `/api/v1/server/administration/security/allowlist` | List merged configured and persistent trusted address ranges |
| POST | `/api/v1/server/administration/security/allowlist` | Add a persistent IP or CIDR entry with an optional description |
| GET | `/api/v1/server/administration/security/allowlist/check/{ip}` | Check whether an IP is currently trusted |
| DELETE | `/api/v1/server/administration/security/allowlist/{id}` | Delete a persistent entry; configuration entries are read-only |
| GET | `/api/v1/server/administration/updates` | Read the current update snapshot and settings |
| PATCH | `/api/v1/server/administration/updates` | Partially update release channel, auto-install, deferral, and minimum-version settings |
| POST | `/api/v1/server/administration/updates/check` | Check the configured release channel and persist the successful result |
| POST | `/api/v1/server/administration/updates/apply` | Require `{"confirm":"UPDATE"}`, stage and restart; `202` accepted or `409 NOT_ELEVATED` |
| POST | `/api/v1/server/administration/updates/dismiss` | Dismiss a version for the current administrator |
| POST | `/api/v1/server/administration/restart` | Require `{"confirm":"RESTART"}` and request a server restart |
| GET | `/api/v1/server/administration/settings` | Read editable process settings with their configuration file sources; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/settings` | Partially update process settings; unknown keys return `400`, invalid values `422`, and environment/flag overrides `409` |
| PUT | `/api/v1/server/administration/settings/database` | Save the configured database settings |
| POST | `/api/v1/server/administration/settings/database/test` | Test the configured database connection |
| GET, PATCH | `/api/v1/server/administration/url/settings` | Read or update URL detection settings and the configured public origin |
| GET, PATCH | `/api/v1/server/administration/notifications` | Read or update global notification settings |
| GET, PATCH | `/api/v1/server/administration/pages/help` | Read or update general Help content and its separate MCP project section |
| GET, PATCH | `/api/v1/server/administration/pages/contact` | Read or update public contact-form settings |
| GET, PATCH, DELETE | `/api/v1/server/administration/pages/{page}` | Read, update, or reset editable About, Privacy, or Terms content |
| POST | `/api/v1/server/administration/pages/{page}/preview` | Preview supported operator-authored page content |
| GET, PATCH | `/api/v1/server/administration/footer` | Read or update the optional footer content |
| GET | `/api/v1/server/administration/branding` | Read branding and SEO settings; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/branding` | Partially update branding and SEO settings; unknown keys return `400`, invalid values `422`, and image data over 256 KiB decoded returns `413` |
| GET | `/api/v1/server/administration/network/tor` | Read managed Tor hidden-service status; administrator Bearer token required |
| GET, PATCH | `/api/v1/server/administration/network/i2p` | Read I2P provider status and settings, or update settings; updates report `restart_required` |
| POST | `/api/v1/server/administration/network/i2p/validate` | Validate I2P settings without saving them |
| POST | `/api/v1/server/administration/network/i2p/restart` | Request an I2P provider restart; accepted requests return `202` |
| POST | `/api/v1/server/administration/network/i2p/regenerate` | Request I2P address regeneration after `confirm: REGENERATE`; accepted requests return `202` |
| GET | `/api/v1/server/administration/network/geoip` | Read country policy and installed GeoIP database metadata; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/network/geoip` | Update country policy, unknown/Tor behavior, content restrictions, and presets |
| POST | `/api/v1/server/administration/network/geoip/update` | Queue a GeoIP database update; returns `202` when accepted |
| GET | `/api/v1/server/administration/network/blocklists` | Read blocklist policy, configured sources, counts, and update status; administrator Bearer token required |
| GET | `/api/v1/server/administration/network/blocklists/stats` | Read blocklist statistics |
| GET | `/api/v1/server/administration/network/blocklists/check/{ip}` | Check an IP against loaded blocklist rules |
| PATCH | `/api/v1/server/administration/network/blocklists` | Update blocklist enforcement settings |
| POST | `/api/v1/server/administration/network/blocklists/sources` | Add a validated IP or domain source |
| PATCH, DELETE | `/api/v1/server/administration/network/blocklists/sources/{id}` | Update or remove a configured source |
| POST | `/api/v1/server/administration/network/blocklists/update` | Queue updates for enabled sources |
| POST | `/api/v1/server/administration/network/blocklists/update/{id}` | Queue an update for one source |
| PATCH | `/api/v1/server/administration/network/tor` | Tor configuration action; currently returns `409 TOR_UNAVAILABLE` |
| POST | `/api/v1/server/administration/network/tor/validate` | Validate a Tor configuration; currently returns `409 TOR_UNAVAILABLE` |
| POST | `/api/v1/server/administration/network/tor/regenerate` | Regenerate Tor service identity; currently returns `409 TOR_UNAVAILABLE` |
| POST | `/api/v1/server/administration/network/tor/restart` | Restart managed Tor; currently returns `409 TOR_UNAVAILABLE` |
| GET | `/api/v1/server/administration/network/tor/vanity` | Read vanity-address generation status; administrator Bearer token required |
| POST, DELETE | `/api/v1/server/administration/network/tor/vanity` | Start or cancel vanity-address generation; currently returns `409 TOR_UNAVAILABLE` |
| POST | `/api/v1/server/administration/network/tor/vanity/apply` | Apply a generated vanity address; currently returns `409 TOR_UNAVAILABLE` |
| POST | `/api/v1/server/administration/network/tor/import` | Import Tor service configuration; currently returns `409 TOR_UNAVAILABLE` |
| GET | `/api/v1/server/administration/security/tokens` | List the authenticated administrator's token metadata; raw values are never returned |
| POST | `/api/v1/server/administration/security/tokens/{id}/rotate` | Replace a token value while preserving its settings; returns the new raw value once |
| DELETE | `/api/v1/server/administration/security/tokens/{id}` | Revoke one of the authenticated administrator's tokens |
| GET | `/api/v1/server/administration/{username}/profile/token` | Read the authenticated administrator's masked profile-token metadata; returns `404` if none exists |
| POST | `/api/v1/server/administration/{username}/profile/token` | Create or rotate the profile token after current-password reauthentication; returns the raw token once |
| POST | `/api/v1/server/administration/{username}/profile/password` | Change the signed-in administrator's password using `{ "current_password", "new_password" }`; applies policy and history, revokes browser sessions, and returns `204` |
| GET | `/api/v1/server/administration/scheduler` | Scheduler task list; administrator Bearer token required |
| GET | `/api/v1/server/administration/scheduler/{id}` | Scheduler task details; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/scheduler/{id}` | Update `schedule` and/or `enabled`; validates cron/interval syntax and required-task constraints |
| POST | `/api/v1/server/administration/scheduler/{id}/enable` | Enable a task; administrator Bearer token required |
| POST | `/api/v1/server/administration/scheduler/{id}/disable` | Disable an optional task; required tasks return `422 TASK_REQUIRED` |
| POST | `/api/v1/server/administration/scheduler/{id}/run` | Run a task immediately; returns `202` when accepted |
| GET | `/api/v1/server/administration/scheduler/{id}/history` | Paginated task history (`page`, `limit`; maximum limit 100) |
| GET | `/api/v1/server/administration/email` | Read SMTP settings and runtime availability; password values are never returned |
| PATCH | `/api/v1/server/administration/email` | Update SMTP and sender settings; accepts a write-only password field |
| POST | `/api/v1/server/administration/email/test` | Send a real test message to the requested recipient or the authenticated admin's stored address |
| GET | `/api/v1/server/administration/email/templates` | List embedded templates and whether each uses a custom file |
| GET | `/api/v1/server/administration/email/templates/{name}` | Read an email template and its allowed variables |
| PUT | `/api/v1/server/administration/email/templates/{name}` | Save a validated custom subject/body template |
| POST | `/api/v1/server/administration/email/templates/{name}/reset` | Remove a custom template and restore the embedded default |
| POST | `/api/v1/server/administration/email/templates/{name}/preview` | Render the supplied template with sample values |
| POST | `/api/v1/server/administration/email/templates/{name}/test` | Send the supplied rendered template as a real test email |
| GET | `/api/v1/server/administration/{username}/preferences` | Read the authenticated administrator's five appearance preferences |
| PATCH | `/api/v1/server/administration/{username}/preferences` | Partially update `theme`, `font_size`, `reduce_motion`, `date_format`, or `time_format` |
| GET | `/api/v1/server/administration/logs` | List available administrator log files; administrator Bearer token required |
| GET | `/api/v1/server/administration/logs/{type}` | Read a filtered, paginated log; administrator Bearer token required |
| GET | `/api/v1/server/administration/logs/{type}/download` | Download a log; administrator Bearer token required |
| DELETE | `/api/v1/server/administration/logs/{type}` | Clear a supported log; the audit log is append-only and cannot be cleared |
| GET | `/api/v1/server/administration/web/robots` | Read crawler allow and deny rules; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/web/robots` | Update crawler rules; changes take effect immediately |
| GET | `/api/v1/server/administration/web/robots/preview` | Preview the generated `robots.txt`; administrator Bearer token required |
| GET | `/api/v1/server/administration/web/security` | Read security.txt contacts, expiry, and keyservers; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/web/security` | Partially update security.txt contacts, expiry, and keyservers; invalid values return `422`; administrator Bearer token required |
| GET | `/api/v1/server/administration/web/security/preview` | Preview the generated security.txt; administrator Bearer token required |
| GET | `/api/v1/server/administration/web` | Read CORS settings, root health alias state, and current well-known resource source/status metadata; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/web` | Update `web.cors` and/or `healthz.root.enabled`; changes apply immediately |
| GET | `/api/v1/server/administration/web/well-known` | Read supported well-known entry status and sources; administrator Bearer token required |
| GET | `/api/v1/server/administration/web/well-known/preview/{name}` | Preview `security.txt` or `llms.txt`; administrator Bearer token required |
| GET | `/api/v1/server/administration/setup` | Read setup status when authenticated with the one-time setup Bearer token |
| POST | `/api/v1/server/administration/setup/verify` | Verify the one-time setup Bearer token; for a restore marker, records `admin.restore_verified` before removing the marker |
| GET, POST | `/dns-query` | DNS-over-HTTPS wire-format endpoint. GET accepts an unpadded base64url `dns` query value; POST requires `application/dns-message`. Responses use `application/dns-message` and are not cached. Ordinary queries use system-configured DNS servers; `.onion` queries use the managed Tor DNSPort and `.i2p` queries use the local I2P SAM address book. Unknown overlay names return NXDOMAIN; unavailable overlay resolvers return SERVFAIL; known I2P destinations do not synthesize A/AAAA records. Custom access logs redact the GET query payload. The raw DNS listener also serves DNS-over-TLS on port 853 when a valid certificate is available. |

## Maintenance responses

When critical storage or required-file health checks put the server in
maintenance, mutating API requests return `503 Service Unavailable` with the
canonical `MAINTENANCE` error envelope. Its message is localized; `details`
contains the fixed reason code and whether self-healing is enabled. Responses
include `X-Maintenance-Mode: true`, `X-Maintenance-Reason`, and `Retry-After`
while retries are enabled, and disable caching. Health endpoints remain
available with the public-safe maintenance reason, translated message, start
time, and retry counters. Other reads remain available only while the database
or configured cache can serve them; if neither is usable, only health routes
and the read-only maintenance dashboard are available.

```json
{
  "ok": false,
  "error": "MAINTENANCE",
  "message": "Service unavailable",
  "details": {
    "reason": "database_connection",
    "self_healing": true
  }
}
```

The single `web.cors` policy applies to every route, including APIs. Its default
`*` allows all origins without credentials; an origin list is additive with
`DOMAIN` HTTPS origins and trusted-proxy-learned origins. An empty value disables
CORS headers. Preflight requests receive `204 No Content` and the configured
allow headers, methods, and 24-hour max age.

Contact form pages carry `X-Robots-Tag: noindex, nofollow` and a matching
robots meta tag; they are not linked from the site-wide navigation or listed
in the sitemap. `page.contact.enabled: false` returns 404 for contact GET and
POST requests and removes the generated contact-form line from `security.txt`.
The first contact POST only returns review metadata and a signed review token.
The client must repeat the submitted fields with `confirmed: true` to deliver.
Security-mode submissions require a currently valid rotating `security_id`;
the report body and researcher contact are encrypted before storage.

Scheduler API routes require an active administrator API token in the
`Authorization: Bearer …` header. Scheduler settings also have a
session- and CSRF-protected server-rendered form at
`/server/administration/scheduler/{id}`. Task schedules and enabled state are
persisted in `server.db` and loaded when the scheduler starts.

The administrator preferences API also requires an active administrator API
token. It returns the standard JSON envelope, accepts partial updates, rejects
unknown fields with `400`, and rejects invalid values with `422`. The matching
server-rendered form is available only to the signed-in administrator at
`/server/administration/{username}/preferences` and requires CSRF protection.

The authentication settings API returns the configured password policy and MFA
policy together with provider summaries containing only family, name, display
name, and enabled state. `PATCH` accepts partial updates for
`security.password.min_length`, the four password complexity booleans,
`security.password.max_age_days`, `security.password.history_count`,
`security.mfa.enabled`, and `security.mfa.methods` (`totp` and/or `passkey`).
Provider credentials and private key material are never included in this
resource. Refresh tokens issued by OIDC providers are encrypted before they are
stored in administrator sessions; sessions refresh at the provider's configured
interval, and a failed refresh expires the local session.

Email API routes require an active administrator Bearer token. The settings
resource masks credential values; password updates are write-only and persist
to `secrets.yml`. The test route sends only when the runtime SMTP connection
check passes and masks the recipient in its response. Template routes use the
embedded defaults unless a valid custom file exists under
`{config_dir}/template/email/`; template saves fail when a required variable is
missing, a variable is unknown, or the subject/body format is invalid. The
server-rendered settings and template forms use the admin session and CSRF
protection.

Administrator token API routes accept an administrator Bearer token or the
operator token from `secrets.yml`. Token creation is available in the signed-in
administrator's profile page and through the profile-token API after
current-password reauthentication. Token hashes and display metadata are
stored; the raw value is shown only by successful create and rotate responses.
A successful password, two-factor, or passkey API login returns a distinct
24-hour `adm_` token; the API does not set a cookie. Login tokens appear in the
token list with `login_token: true`, can be revoked like other tokens, and are
removed by `token_cleanup` after expiry. They are not created through the
named-token form.

`POST /api/v1/server/administration/{username}/profile/security/totp/disable`
requires the signed-in administrator's current password and exactly one of
`totp_code` or `recovery_key`; both or neither returns `422`. A successful
recovery-key request consumes the key atomically with disabling TOTP. The
server-rendered form is at
`/server/administration/{username}/profile/security/totp/disable` and uses the
admin session and CSRF token.

TOTP enrollment uses the Bearer routes
`POST /api/v1/server/administration/{username}/profile/security/totp/setup`
and `/totp/verify`, followed by
`POST /api/v1/server/administration/{username}/profile/security/recovery-keys/ack`.
The setup response returns the secret and `otpauth_url`; verification returns
ten one-time recovery keys and an acknowledgement ID while enrollment remains
pending. TOTP becomes active only after the acknowledgement succeeds. The
server-rendered profile flow provides the same setup, verification, and
acknowledgement steps without JavaScript.
Recovery keys can be replaced with
`POST /api/v1/server/administration/{username}/profile/security/totp/recovery-keys`.
The request requires `current_password`, plus `totp_code` when TOTP is active
or a `challenge_id` and WebAuthn `credential` for a passkey-only account. An
account with no second factor supplies only the password. Passkey assertions
use the five-minute, single-use
`POST /api/v1/server/administration/{username}/profile/security/reauthenticate/passkey/challenge`
challenge, bound to the authenticated account and session or Bearer token.
Success returns ten replacement keys once and invalidates the previous set;
responses are marked `Cache-Control: no-store`.
A `read` token cannot make write requests, a `read-write` token cannot make
delete requests or administrator actions, and rotation or revocation requires
`global` scope. Listing returns only the caller's own token metadata.

The Server Settings API accepts nested `server` keys for `address`, `port`,
`mode`, `fqdn`, `daemonize`, and `pid`. It persists each changed value to the
configuration file that supplies it, or returns `503` when that file cannot be
updated. `server.mode` is saved for the next start and reports
`restart_required: true`; the running process keeps its current mode.
Listener address/port and daemonize/PID changes also require a restart. The `--maintenance mode` command applies
its saved value at the next start. `server.port` accepts a single port or an
HTTP/HTTPS pair such as `80,443`; the HTTP listener redirects to HTTPS, with
the documented loopback, overlay, and ACME HTTP-01 exceptions.

The SSL settings resource is available at
`/api/v1/server/administration/ssl` to an administrator Bearer token. GET
returns editable listener and Let's Encrypt settings, active certificate source
and expiry, and no private key or DNS credential values. PATCH accepts a
partial nested `settings.ssl` object; unknown and secret fields are rejected.
Changing `ssl.enabled` reports `restart_required`. HTTPS uses a configured or
discovered certificate when enabled, and DNS-over-TLS uses port 853 when one is
available. Let's Encrypt supports HTTP-01, TLS-ALPN-01, and DNS-01 issuance and
scheduled renewal. DNS provider credentials are submitted separately, encrypted
at rest, masked in responses, and never returned by this settings resource.
`POST /api/v1/server/administration/ssl/renew` requests immediate renewal of
an app-managed certificate. It has a 60-second deadline, returns the new UTC
expiry on success, and records audit and notification events on success or
failure. System- and user-managed certificates are not renewed by this
endpoint. The daily `ssl_renewal` task checks each certificate once at the
30-, 14-, 7-, 3-, and 1-day expiry rungs. The early 30- and 14-day rungs
create notification-center notices without email; urgent 7-, 3-, and 1-day
emails require the global `notify.email.events_ssl_expiring` switch, the
configured `notify.email.ssl_expiring_days` threshold, and each administrator's
`ssl_expiring` email preference. Each rung is recorded once per certificate.

The MCP endpoint accepts JSON-RPC 2.0 over HTTP `POST` and requires a valid
administrator Bearer token. It supports `ping`, `tools/list`, and `tools/call`;
legacy `initialize` handshakes receive the unsupported-protocol-version error.
Tool definitions come from the route registry, and calls dispatch in-process
to registered HTTP handlers. The endpoint validates `Origin`, protocol-version
and routing headers, keeps no MCP session, and ignores `Mcp-Session-Id`. The
HTML connection guide is `/server/help/mcp`; the JSON guide is
`/api/v1/server/help/mcp`. The public Help API is `/api/v1/server/help`.
Administrator help settings are available at
`/api/v1/server/administration/pages/help` and on the signed-in
`/server/administration/pages/help` page. The discovery document is served at
both `/.well-known/llms.txt` and `/llms.txt`; its endpoint list comes from
public routes marked for discovery and omits setup-token operations.

The Network API is rooted at `/api/v1/server/administration/network` and uses
an active administrator Bearer token. `GET` returns listener, TLS, trusted
proxy, Tor, and I2P status. `PATCH` accepts `address`, `port`, and
`trusted_proxies`; the latter has optional `additional` (up to 256 IP/CIDR
entries, replacing the list) and `client_ip_header` (`auto` or an HTTP token
header name up to 64 characters). Trusted proxy changes apply immediately.
Listener address/port changes set `restart_required` in the successful response. DNS listener and source-range settings are configured in `server.yml` or a drop-in.
Invalid proxy entries return `422` and identify their array index. The
session-authenticated page and CSRF-protected form are at
`/server/administration/network`.

The public API mirrors About, Privacy and Terms at
`/api/v1/server/about`, `/api/v1/server/privacy`, and
`/api/v1/server/terms`. About and Terms return the configured operator source
in a `markdown`, `html`, or `text` field (or the built-in page as Markdown).
Privacy returns only its sanitized operator extension. Administrator content
uses the Bearer-only `/api/v1/server/administration/pages/{about,privacy,terms}`
GET/PATCH routes, a DELETE reset route, and a POST preview route. The separate
`/api/v1/server/administration/footer` GET/PATCH API edits the optional footer
HTML and returns a sanitized preview; an empty HTML value resets it.
The branding GET/PATCH resource also carries validated site verification codes
and custom verification meta tags in `seo.verification`.

The browser documentation pages are `/server/docs/swagger` and
`/server/docs/graphql`. Public pages are `/server/about`, `/server/privacy`,
`/server/terms`, and `/server/help`. Initial administrator setup and login are
available. DNS responses are not cached, and full RFC conformance coverage
remains in progress. Some AI.md-required endpoint workflows are incomplete,
including portions of authentication, administrator, and configuration
behavior. Online restore failures before live files are touched restore service
availability; failures after files change leave maintenance active for operator
recovery. The status endpoint reports persisted operation state without
exposing backup contents or credentials.
Metrics exposition and Grafana/Loki status endpoints are available at
`/server/metrics[/{prometheus|grafana|loki}]`, with API aliases; per-service
Bearer tokens are generated in `secrets.yml`. The Metrics administration
settings API is available at `/api/v1/server/administration/metrics` using GET
and PATCH. PATCH accepts a `settings` object with the supported metrics
booleans and an optional `regenerate_tokens` array containing `prometheus`,
`grafana`, and/or `loki` (the Loki status token). GET masks token values; PATCH
returns each regenerated token once. Complete metric families remain
unfinished. The managed Tor
hidden service starts when enabled and a Tor
binary is available. The core Server Settings and Network APIs listed above
are available.

The Help page links to the Swagger UI and GraphQL documentation. The OpenAPI
JSON remains at `/api/v1/server/swagger` and currently documents health,
DNS-over-HTTPS, and the authenticated Network overview/update operations. The
Network operations use the active administrator Bearer token shown in the
OpenAPI security scheme. Gateway service instructions on the
public pages describe intended product behavior; clearnet DNS forwarding is
wired over HTTPS, UDP, and TCP. The HTTP proxy is available on port 3128 and
SOCKS5 on port 9050, both with source-range controls; clearnet and onion egress
use managed Tor. Outbound `.i2p` destinations are unsupported and fail closed;
I2P is used for eepsite hosting and local address-book DNS lookups.
Destinations fail closed when their provider is unavailable. DNS-over-TLS uses
port 853 when a valid certificate is available; `.onion` uses Tor DNSPort and
`.i2p` uses the local SAM address book. Unknown overlay names return NXDOMAIN;
unavailable resolvers return SERVFAIL; known I2P names have no synthetic
A/AAAA records. Tor and I2P process status is
reported by health and Network responses.

The browser consent and preference-save forms require the signed `csrf_token`
cookie/form pair and same-origin checks. Consent responses set a one-year
`cookie_consent` cookie and redirect to a local public page. Preference export
and import are stateless: the short code contains only the theme and language
values, while consent remains device-specific. Import is additive and writes
only after that browser has accepted preference cookies. The JSON API mirror
uses the standard `{ "ok": true, "data": ... }` response envelope and accepts
only UI preferences; it cannot write consent or credentials.
Invalid or unsupported preference names appear in `ignored`; control fields,
including `cookie_consent`, are omitted. When preference consent is absent,
valid requested values also appear in `ignored` and `consent_required` is true.

# API

The current API version is `v1`.

| Method | Path | Response |
|--------|------|----------|
| GET | `/api/v1/server/healthz` | Health JSON; `200` when degraded, `503` when a critical component is unhealthy; degraded reasons include malformed operator tokens or unreadable secrets |
| GET | `/api/v1/server/healthz.txt` | Flat health text |
| GET | `/api/healthz` | Unversioned health JSON alias |
| GET | `/server/healthz` | Browser health page or negotiated text |
| GET | `/api/v1` | API discovery response |
| GET | `/api/v1/server/swagger` | OpenAPI JSON |
| GET | `/api/swagger` | OpenAPI JSON alias |
| GET | `/api/v1/server/graphql` | Prototype response; query validation and resolution are incomplete |
| POST | `/api/v1/server/graphql` | Prototype response; query validation and resolution are incomplete |
| GET | `/api/graphql` | GraphQL prototype alias |
| POST | `/api/graphql` | GraphQL prototype alias |
| GET | `/api/autodiscover` | Public project name and version |
| POST | `/server/consent` | Browser form action for accept, decline, or granular consent save; same-origin and CSRF protected |
| POST | `/server/preferences` | Browser form action for theme and consent settings, including the preference reset action |
| GET | `/server/preferences/sync` | Server-rendered export and import page; also negotiates text/plain and JSON |
| POST | `/server/preferences/sync` | CSRF-protected browser import form; redirects with `303` |
| GET | `/server/preferences/sync/import` | Shared preference import link; only writes cookies when this browser already accepted preference cookies |
| GET | `/api/v1/server/preferences` | Current guest preference values in the standard JSON response envelope |
| GET | `/api/v1/server/preferences/sync` | Current preferences plus an absolute import URL and portable short code |
| GET | `/api/v1/server/preferences/sync/import` | Stateless import; returns applied/ignored values and never writes consent or credentials |
| POST | `/api/v1/server/preferences` | Partial guest preference update using JSON or form fields; no ambient authentication or CSRF required |
| GET | `/api/v1/server/administration/settings` | Read the six core process settings and their configuration file sources; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/settings` | Partially update those settings; unknown keys return `400`, invalid values `422`, and environment/flag overrides `409` |
| GET | `/api/v1/server/administration/security/tokens` | List the authenticated administrator's token metadata; raw values are never returned |
| POST | `/api/v1/server/administration/security/tokens/{id}/rotate` | Replace a token value while preserving its settings; returns the new raw value once |
| DELETE | `/api/v1/server/administration/security/tokens/{id}` | Revoke one of the authenticated administrator's tokens |
| GET | `/api/v1/server/administration/scheduler` | Scheduler task list; administrator Bearer token required |
| GET | `/api/v1/server/administration/scheduler/{id}` | Scheduler task details; administrator Bearer token required |
| PATCH | `/api/v1/server/administration/scheduler/{id}` | Update `schedule` and/or `enabled`; validates cron/interval syntax and required-task constraints |
| POST | `/api/v1/server/administration/scheduler/{id}/enable` | Enable a task; administrator Bearer token required |
| POST | `/api/v1/server/administration/scheduler/{id}/disable` | Disable an optional task; required tasks return `422 TASK_REQUIRED` |
| POST | `/api/v1/server/administration/scheduler/{id}/run` | Run a task immediately; returns `202` when accepted |
| GET | `/api/v1/server/administration/scheduler/{id}/history` | Paginated task history (`page`, `limit`; maximum limit 100) |
| GET | `/api/v1/server/administration/{username}/preferences` | Read the authenticated administrator's five appearance preferences |
| PATCH | `/api/v1/server/administration/{username}/preferences` | Partially update `theme`, `font_size`, `reduce_motion`, `date_format`, or `time_format` |
| GET, POST | `/dns-query` | Not implemented yet |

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

Administrator token API routes also require a Bearer token. Token creation is
available in the authenticated admin page. Token hashes and display metadata
are stored; the raw value is shown only by successful create and rotate page or
API responses. A `read` token cannot make write requests, a `read-write` token
cannot make DELETE requests, and rotation or revocation requires `global`
scope. Listing returns only the caller's own token metadata.

The Server Settings API accepts nested `server` keys for `address`, `port`,
`mode`, `fqdn`, `daemonize`, and `pid`. It persists each changed value to the
configuration file that supplies it, or returns `503` when that file cannot be
updated. Successful updates report whether a restart is required. The current
listener supports one HTTP port; dual HTTP/HTTPS ports and TLS are not
implemented.

The Network API is rooted at `/api/v1/server/administration/network` and uses
an active administrator Bearer token. `GET` returns listener, TLS, trusted
proxy, Tor, and I2P status. `PATCH` accepts `address`, `port`, and
`trusted_proxies`; the latter has optional `additional` (up to 256 IP/CIDR
entries, replacing the list) and `client_ip_header` (`auto` or an HTTP token
header name up to 64 characters). Trusted proxy changes apply immediately.
Address or port changes set `restart_required` in the successful response.
Invalid proxy entries return `422` and identify their array index. The
session-authenticated page and CSRF-protected form are at
`/server/administration/network`.

The browser documentation pages are `/server/docs/swagger` and
`/server/docs/graphql`. Public pages are `/server/about`, `/server/privacy`,
`/server/terms`, and `/server/help`. Initial administrator setup and login are
available, but the gateway listeners and most authentication, admin, metrics,
and configuration APIs from AI.md remain unimplemented. The core Server
Settings and Network APIs listed above are available.

The Help page links to the Swagger UI and GraphQL documentation. The OpenAPI
JSON remains at `/api/v1/server/swagger` and currently documents health,
DNS-over-HTTPS, and the authenticated Network overview/update operations. The
Network operations use the active administrator Bearer token shown in the
OpenAPI security scheme. Gateway service instructions on the
public pages describe intended product behavior; the DNS, HTTP proxy, SOCKS,
Tor, and I2P listeners are not available in this build.

The browser consent and preference-save forms require a same-origin request
and a short-lived CSRF cookie/token pair. Consent responses set a one-year
`cookie_consent` cookie and redirect to a local public page. Preference export
and import are stateless: the short code contains only the theme and language
values, while consent remains device-specific. Import is additive and writes
only after that browser has accepted preference cookies. The JSON API mirror
uses the standard `{ "ok": true, "data": ... }` response envelope and accepts
only UI preferences; it cannot write consent or credentials.
Invalid or unsupported preference names appear in `ignored`; control fields,
including `cookie_consent`, are omitted. When preference consent is absent,
valid requested values also appear in `ignored` and `consent_required` is true.

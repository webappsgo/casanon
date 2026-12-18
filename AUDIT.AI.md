# Project Audit

Started: 2026-12-15

## Pass 1: Security

- [ ] TLS and HTTPS: certificate loading validates hostname, expiry and keypair; configured HTTPS and DNS-over-TLS on port 853 use the certificate loader. ACME issuance/renewal, live certificate refresh, dual HTTP/HTTPS ports and encrypted DNS credentials remain incomplete.
- [ ] Shared transfer cap: no shared accounting enforcement covers Tor, I2P, DNS, HTTP proxy and SOCKS traffic as required by IDEA.md and SPEC.md. This is a product requirement, not an AI.md defect.
- [x] Network source allowlists: DNS, HTTP proxy and SOCKS ranges are parsed and applied to their listeners; tests cover enforcement.

## Pass 2: Code Quality

- [ ] Admin route dispatch: `src/server/auth.go` registers dedicated provider APIs and browser routes, and `src/server/admin_auth_providers.go` renders provider workflows. OIDC/LDAP/SAML configuration and management are present; the complete AI.md PART 17 protocol, lifecycle, and page/action contracts still need route-by-route verification.
- [ ] Route conformance test: `src/server/route_registry_test.go` checks the three-way AI.md/IDEA.md/registration inventory, and `src/server/route_exercise_test.go` checks handler reachability plus authenticated fixed-path HTML shells. The exercise still does not assert endpoint-specific response bodies, exact auth/status contracts, or page actions across every registered feature.

## Pass 3: Logic

- [x] CORS preflight: `src/server/cors.go` derives methods from the matched route, includes OPTIONS, and returns 404 without CORS headers for an unmatched path. The route-specific and unmatched cases pass in `TestCORSOriginPolicyAndPreflight`.
- [x] Required `security.txt`: `/.well-known/security.txt` is generated per request with RFC 9116 contact, policy URL and one-year expiry; it supports an operator file on clearnet and omits clearnet identifiers from Tor responses. GET/HEAD, unsupported methods, Tor privacy, file override and previews are covered. `/server/{admin_path}/web/security` now edits the report URL, optional email, expiry and keyservers through a CSRF-protected form and Bearer API with a generated-file preview. Contact/report workflows and broader security contracts remain open; PGP key lifecycle actions include reauthentication, reasoned audit records, transactional report re-encryption, staged recovery and scheduled keyserver retries.
- [ ] DNS overlay resolution: UDP/TCP, DoH and DoT transports route `.onion` through managed Tor DNSPort and `.i2p` through the local I2P SAM address book. Unknown names return NXDOMAIN, known I2P destinations return NOERROR/NODATA, and unavailable resolvers return SERVFAIL. Bare `.i2p` suffix queries now remain on the overlay path and return NXDOMAIN. Locally generated I2P NODATA responses now advertise the server EDNS payload size, with a focused regression test. DNS caching and full RFC conformance coverage remain unfinished.
- [x] I2P outbound proxying: AI.md PART 32.2 excludes I2P outbound/client proxying. HTTP and SOCKS reject `.i2p` destinations without falling back to Tor or direct egress. The I2P manager provides eepsite hosting and SAM address-book lookup only.
- [x] Tor scope: AI.md PART 32.1 excludes Tor relay and exit-node functionality. IDEA.md and SPEC.md now describe the managed hidden service and outbound Tor connectivity without requiring relay roles.
- [x] `server.mode`: admin updates persist the requested mode and mark it restart-required without changing the live server mode; a regression test checks the active health mode.
- [ ] Shared cap: Tor, I2P, DNS, HTTP proxy and SOCKS lack aggregate ingress/egress accounting and daily/weekly/monthly reset behavior required by SPEC.md.

## Pass 4: Documentation and Pages

- [ ] Operator documentation: DNS/DoT, proxy access, Tor connectivity, I2P, aggregate bandwidth status, and TLS guidance now appear across the operator docs. Cross-check every live setting and API against AI.md, and complete service-manager lifecycle, backup/restore operations, update behavior, notification operations, and remaining feature-specific guidance (AI.md PART 30 and feature parts).
- [ ] Page conformance: public and admin pages do not yet meet every AI.md PART 16–17 requirement for page actions, localization, theme coverage, responsiveness and accessibility.

## Pass 5: Spec Compliance

- [ ] Metrics (AI.md PART 21): endpoint and token controls plus basic HTTP/runtime/system/database-pool/auth metrics exist. Database query/error/busy/write-wait, cache, scheduler and business metrics, Loki delivery, complete Grafana panels and full contract coverage remain incomplete.
- [ ] Client (AI.md PART 33): `src/client` includes health, login/2FA exchange, logout, and blocklist administration commands; server password/TOTP/passkey API login routes are present. Full command coverage, required terminal interface, server-command parity, broader discovery/failover and self-update remain incomplete.
- [ ] Overall AI.md implementation: runtime configuration, API, notification, scheduler, GeoIP, backup, update, service, PWA, i18n/accessibility and security-report requirements remain open. No exhaustive line-by-line compliance pass has been completed.

## Pass 6: Code Flow Trace

- [x] DNS resolver wiring: ordinary names use the system resolver, `.onion` uses the managed Tor DNSPort, and `.i2p` uses SAM `NAMING LOOKUP`; unknown names return NXDOMAIN and unavailable overlay resolvers return SERVFAIL. Dedicated backend tests cover I2P NODATA, NXDOMAIN, SERVFAIL, and clearnet isolation. Full DNS RFC conformance tests and caching remain open.
- [ ] Client command flow: the client does not connect the full required server feature set.

## Completed

- The former claim that AI.md lines 5794 and 10280 contradict each other was incorrect. Current AI.md marks `server.mode` restart-required in PART 0 / PART 5 and says the maintenance CLI change takes effect at the next restart in PART 8. The implementation applying it live is a code/spec issue, tracked in TODO.AI.md.
- The app-level DNS-over-TLS listener integration test is present as `TestRunServesDNSOverTLSWithConfiguredCertificate` in `src/app/app_test.go`.
- Tor shutdown now sends `SIGNAL SHUTDOWN` through a dedicated command connection and closes retained command/event sockets directly, preventing the event reader from deadlocking the control response. `TestStopDoesNotBlockOnEventControlReader` covers the regression.
- The latest full `make test` gate passed with 61.2% coverage and completed the Docker application integration tier. Its first run exposed duplicate Tracking and Security Acknowledgments route registrations that panicked in the app and server tests; the duplicate registrations were removed and the full gate passed on rerun. The standalone E2E suite, focused DNS tests, and authenticated fixed-path server-page checks pass. In the latest image runtime check, managed Tor reached healthy status; I2P startup was still pending at the end of the short observation window.
- Invalid browser login attempts now return the server-rendered generic `401` page with a fresh CSRF cookie; a unit regression test and the JavaScript-disabled browser flow cover it. DNS routing treats the bare `i2p.` suffix as overlay traffic and returns NXDOMAIN without contacting the system resolver.
- Invalid or duplicate `update.*` values now emit one warning with the source file, line, and key while preserving the lower-layer setting; unknown `update.*` and top-level `geoip.*` keys are ignored with one source-aware warning. Dynamic GeoIP content-restriction and preset maps remain supported. `TestReadUpdateSettingsWarnsAndRetainsLowerLayerValue`, `TestMergeConfigInvalidUpdateDropInWarnsAndKeepsBaseValue`, and `TestMergeConfigUnknownGeoIPKeyWarnsAndKeepsDynamicMaps` cover these behaviors.
- The route exercise suite now authenticates a test administrator and checks every registered fixed-path `/server/` GET page for a successful HTML shell, language, title, and main landmark. Dynamic record pages and non-document actions are exercised separately.
- Server-rendered state-changing forms and handler parsing use the AI.md `csrf_token` field name. The shared cookie uses the signed double-submit format; login/logout rotate it, frontend validation follows the session/public-form rules, previous-secret values are accepted only until their stored grace deadline, and failures are logged without token values. `TestRegisteredFixedHTMLPagesRenderForAuthenticatedAdmin`, CSRF validation/logging tests, and the Docker login/preferences flow cover these paths. Password-change, account/privilege-change, and scheduled secret rotation remain incomplete.
- GeoIP country policy and preset controls now use the shared `.form-group` field wrapper, with a regression assertion for each field in `TestAdminGeoIPPageAndUpdateForm`.
- Latest local verification: `make test` passed with 61.2% coverage and the Docker application integration tier; it includes `go vet`, `staticcheck`, `govulncheck`, ShellCheck and `shfmt`. The direct `golangci-lint run` gate passed with 0 issues. Direct ShellCheck and `shfmt` passed for all project shell scripts. `make build` produced the server and CLI binaries for the host plus all eight configured OS/architecture targets. Strict MkDocs, workflow pin policy, Hadolint, and standard/development image contracts passed in prior verification. The AIO image builds and its bundled PostgreSQL/Valkey services start, but runtime verification found the application still creates SQLite databases while PostgreSQL has no application tables; this remains unfinished and is tracked in TODO.AI.md. Provider workflow execution remains pending.
- API password/TOTP/passkey login routes now exist. Browser passkey login now persists its authentication method as `passkey`; a storage regression test covers it. The administrator passkey setup page now performs WebAuthn registration and one-time recovery-key acknowledgment. Recovery-key regeneration now has password/TOTP/passkey reauthentication, bound one-time WebAuthn challenges, atomic replacement, and one-time disclosure. Passkey session management and the remaining enrollment/recovery actions are still incomplete.

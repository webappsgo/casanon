# Project Audit

Started: 2026-12-15

## Pass 1: Security

- [ ] TLS and HTTPS: certificate loading validates hostname, expiry and keypair; configured HTTPS and DNS-over-TLS on port 853 use the certificate loader. ACME issuance/renewal, live certificate refresh, dual HTTP/HTTPS ports and encrypted DNS credentials remain incomplete.
- [ ] Shared transfer cap: no shared accounting enforcement covers Tor, I2P, DNS, HTTP proxy and SOCKS traffic as required by IDEA.md and SPEC.md. This is a product requirement, not an AI.md defect.
- [x] Network source allowlists: DNS, HTTP proxy and SOCKS ranges are parsed and applied to their listeners; tests cover enforcement.

## Pass 2: Code Quality

- [ ] Admin route dispatch: `src/server/auth.go` routes `updates`, `network/geoip`, `security/firewall`, `email`, `notifications`, and `admins` to dedicated handlers; page/action coverage still needs verification. The declared `security/auth` section falls through to the generic unavailable-workflow page. Provider model validation exists, but AI.md PART 17's OIDC/LDAP/SAML configuration, protocol flows, pages, and actions are not wired. Verify every declared admin page and POST/redirect action against the page and action registries.
- [ ] Route conformance test: `src/server/route_exercise_test.go` only rejects panics and 404/405 responses. A 500 or generic unavailable page can pass; endpoint contract, authentication and page-action requirements are not verified.

## Pass 3: Logic

- [x] CORS preflight: `src/server/cors.go` derives methods from the matched route, includes OPTIONS, and returns 404 without CORS headers for an unmatched path. The route-specific and unmatched cases pass in `TestCORSOriginPolicyAndPreflight`.
- [x] Required `security.txt`: `/.well-known/security.txt` is generated per request with RFC 9116 contact, policy URL and one-year expiry; it supports an operator file on clearnet and omits clearnet identifiers from Tor responses. GET/HEAD, unsupported methods, Tor privacy, file override and previews are covered. Contact configuration, report pages, PGP and broader security workflows remain open.
- [ ] DNS overlay resolution: UDP/TCP, DoH and DoT transports route `.onion` through managed Tor DNSPort and `.i2p` through the local I2P SAM address book. Unknown names return NXDOMAIN, known I2P destinations return NOERROR/NODATA, and unavailable resolvers return SERVFAIL. DNS caching and full RFC conformance coverage remain unfinished.
- [x] I2P outbound proxying: AI.md PART 32.2 excludes I2P outbound/client proxying. HTTP and SOCKS reject `.i2p` destinations without falling back to Tor or direct egress. The I2P manager provides eepsite hosting and SAM address-book lookup only.
- [x] Tor scope: AI.md PART 32.1 excludes Tor relay and exit-node functionality. IDEA.md and SPEC.md now describe the managed hidden service and outbound Tor connectivity without requiring relay roles.
- [x] `server.mode`: admin updates persist the requested mode and mark it restart-required without changing the live server mode; a regression test checks the active health mode.
- [ ] Shared cap: Tor, I2P, DNS, HTTP proxy and SOCKS lack aggregate ingress/egress accounting and daily/weekly/monthly reset behavior required by SPEC.md.

## Pass 4: Documentation and Pages

- [ ] Operator documentation: complete guidance remains missing for DNS/DoT, proxy access, Tor connectivity, I2P, aggregate bandwidth, TLS, service lifecycle, backup/restore, updates and notifications (AI.md PART 30 and feature parts).
- [ ] Page conformance: public and admin pages do not yet meet every AI.md PART 16–17 requirement for page actions, localization, theme coverage, responsiveness and accessibility.

## Pass 5: Spec Compliance

- [ ] Metrics (AI.md PART 21): endpoint and token controls plus basic HTTP/runtime/system/database-pool/auth metrics exist. Database query/error/busy/write-wait, cache, scheduler and business metrics, Loki delivery, complete Grafana panels and full contract coverage remain incomplete.
- [ ] Client (AI.md PART 33): `src/client` now includes health, login/2FA exchange, logout, and blocklist administration commands, but the login API routes are absent server-side. Full command coverage, required terminal interface, server-command parity, broader discovery/failover and self-update remain incomplete.
- [ ] Overall AI.md implementation: runtime configuration, API, notification, scheduler, GeoIP, backup, update, service, PWA, i18n/accessibility and security-report requirements remain open. No exhaustive line-by-line compliance pass has been completed.

## Pass 6: Code Flow Trace

- [x] DNS resolver wiring: ordinary names use the system resolver, `.onion` uses the managed Tor DNSPort, and `.i2p` uses SAM `NAMING LOOKUP`; unknown names return NXDOMAIN and unavailable overlay resolvers return SERVFAIL. Dedicated backend tests cover I2P NODATA, NXDOMAIN, SERVFAIL, and clearnet isolation. Full DNS RFC conformance tests and caching remain open.
- [ ] Client command flow: the client does not connect the full required server feature set.

## Completed

- The former claim that AI.md lines 5794 and 10280 contradict each other was incorrect. Current AI.md marks `server.mode` restart-required in PART 0 / PART 5 and says the maintenance CLI change takes effect at the next restart in PART 8. The implementation applying it live is a code/spec issue, tracked in TODO.AI.md.
- The app-level DNS-over-TLS listener integration test is present as `TestRunServesDNSOverTLSWithConfiguredCertificate` in `src/app/app_test.go`.
- Tor shutdown now sends `SIGNAL SHUTDOWN` through a dedicated command connection and closes retained command/event sockets directly, preventing the event reader from deadlocking the control response. `TestStopDoesNotBlockOnEventControlReader` covers the regression.
- The current primary session verified the full `make test` gate after fixing the overlay health check values; it completed with no vulnerability findings and passed the Docker application integration tier.
- The current primary session verified `make test`, the eight-platform `make build` (18 server/client outputs), direct `golangci-lint run` (0 issues), and `mkdocs build --strict`. Provider CI, release builds, and standard/devel/AIO image contracts remain unverified here.

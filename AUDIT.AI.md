# Project Audit

Started: 2026-12-15

## Pass 1: Security

- [x] Network source allowlists: DNS, HTTP proxy, and SOCKS ranges are parsed and applied to their listeners; focused tests cover enforcement. Changes remain available through YAML where the current AI.md Network API inventory requires it.
- [ ] TLS and HTTPS: certificate loading now validates hostname, expiry and keypair; configured HTTPS and DNS-over-TLS on 853 use the same certificate, and the SSL page/API report its active source and expiry. ACME issuance/renewal, live certificate refresh, dual HTTP/HTTPS ports, encrypted DNS credentials and the app-level DoT listener integration test remain incomplete.
- [ ] Shared transfer cap: no shared accounting enforcement covers Tor, I2P, DNS, HTTP proxy, and SOCKS traffic as required by IDEA.md and SPEC.md. This is a product abuse-control gap, not an AI.md contradiction.

## Pass 2: Code Quality

- [ ] Admin route dispatch: `src/server/auth.go` still sends registered sections without dedicated handlers to a generic “workflow is not available” page. Current gaps include email, backup/restore, updates, GeoIP, firewall, notifications, and admin management; see AI.md PART 17 and feature PARTS 18–23. SSL settings and Metrics controls have dedicated pages and Bearer APIs, but their broader feature contracts remain incomplete.

## Pass 3: Logic

- [x] CORS preflight: `src/server/cors.go` now derives allowed methods from the matched route, includes OPTIONS, and returns 404 without CORS headers for an unmatched preflight path. Route-specific and unmatched-path cases pass in `TestCORSOriginPolicyAndPreflight` under the full `make test` gate.
- [x] Required `security.txt`: `/.well-known/security.txt` is generated per request with an RFC 9116 contact, policy URL and one-year expiry; it supports an operator file on clearnet, omits clearnet identifiers from Tor responses, and has authenticated metadata/preview APIs plus admin-page previews. GET/HEAD, unsupported methods, Tor privacy, unsafe Tor email, file override and API preview are covered by the full `make test` gate. Contact configuration, report pages, PGP and broader security workflows remain open.
- [ ] DNS transports and overlay resolution: UDP/TCP DNS, DoH and DoT on port 853 when certificate lookup succeeds are implemented; DNS transport and certificate-selection tests cover DoT. The app still has no `.onion` or `.i2p` resolver backend, and the app-level DoT listener integration test is missing. SPEC.md “DNS and proxy routing” requires the overlay DNS paths; AI.md PART 32 also defines the overlay requirements.
- [ ] I2P egress: the app injects an unavailable I2P dialer. HTTP proxy and SOCKS fail closed on `.i2p`, and no I2P provider/eepsite runtime exists. See AI.md PART 32.2 and SPEC.md “Tor roles and I2P” / “DNS and proxy routing.”
- [ ] Tor roles: runtime manages the Tor client/hidden-service behavior but has no independent bridge, relay, or exit-role configuration/runtime. IDEA.md “Product scope & non-goals” and SPEC.md “Tor roles and I2P” require four independent concurrent Tor roles. SPEC.md explicitly overrides conflicting AI.md restrictions, so this is not an AI.md defect.
- [ ] Shared cap: Tor, I2P, DNS, HTTP proxy, and SOCKS do not share aggregate ingress/egress accounting or daily/weekly/monthly reset behavior required by SPEC.md “Public access and bandwidth budget.”

## Pass 4: Documentation and Pages

- [ ] Operator documentation: current docs describe several unavailable features accurately, but the required complete operator guidance for DNS/DoT, proxy access, Tor roles, I2P, shared bandwidth accounting, TLS, service lifecycle, backup/restore, updates, and notifications remains incomplete. See AI.md PART 30 and the feature-specific parts.
- [ ] Page conformance: public and admin pages still include incomplete workflows and do not yet meet all AI.md PARTS 16–17 requirements for every required page, action, theme, responsive behavior, accessibility, and localization.

## Pass 5: Spec Compliance

- [ ] Metrics (AI.md PART 21, including “Admin Panel” and “Endpoints”): current routes expose Prometheus, Grafana, and a disabled Loki status response with per-service tokens and basic HTTP/runtime/system/DB-pool/auth metrics. The Metrics admin page shows endpoint/root-alias and token-presence status; its Bearer settings API persists endpoint/root-alias/authentication settings, collector selection, and Prometheus/Grafana/Loki status token rotation with one-time display. The Loki pull token remains separate from the outbound push credential. Other gaps include database query/error/busy/write-wait metrics, cache and scheduler metrics, Loki delivery, complete Grafana panels, and full contract tests/docs.
- [ ] Client (AI.md PART 33): `src/client/main.go` remains health-only. Login, full command coverage, required TUI/GUI behavior, server-command parity, discovery/failover, and self-update remain absent; the current CLI guide documents its limited scope.
- [ ] Endpoint and admin route integration coverage (AI.md PART 29): `src/server/route_exercise_test.go` only rejects 404/405 and panics, so a 500 response or the generic unavailable-workflow page can pass. It does not prove each endpoint's required status/body/auth behavior or each admin workflow.
- [ ] Broader AI.md implementation: many runtime, API, configuration, notification, scheduler, GeoIP, backup, update, service, PWA, i18n/accessibility, and security-report requirements remain unimplemented; TODO.AI.md is the current task index. No exhaustive line-by-line compliance pass is complete yet.

## Pass 6: Code Flow Trace

- [ ] DNS resolver wiring: `src/app/app.go` supplies only the system resolver; resolver overlay slots remain unpopulated, so `.onion` and `.i2p` lookups fail closed.
- [x] Metrics settings flow: the admin page and Bearer-token settings API persist and apply endpoint/authentication controls and token rotation; collector selection is applied after restart.
- [ ] Client command flow: the client dispatch does not connect the required server feature set because only health is implemented.

## Completed

- DNS, HTTP proxy, and SOCKS source-range filtering and current listener behavior were reviewed against the current specs.
- Current AI.md changes clarify the CORS preflight contract and token/passkey transport distinctions. The remaining `server.mode` live-reload conflict between AI.md lines 5794 and 10280 is recorded in the parent TODO.SERVER.md; the admin settings API applies mode changes live, while the maintenance CLI contract states they take effect at the next start.
- The primary session reports `make test` passed (including the basic Docker binary suite), the eight-platform `make build` and `make release` passed, strict MkDocs build passed with output outside the checkout, the workflow pin policy passed, and standard, devel, and AIO images passed the current image contract with healthy Tor status. The 100% endpoint/admin-workflow and browser/Incus tiers have not been demonstrated.
- The current Go lint gate passed with zero issues after fixing unchecked connection closes and two staticcheck findings. The latest strict MkDocs build and workflow pin policy check also passed; all 18 cross-platform server/client binaries were produced by `make build` outside the checkout.

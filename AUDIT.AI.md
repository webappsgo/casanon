# Project Audit

Started: 2026-12-15

## Pass 1: Security

- [x] Network source allowlists: DNS, HTTP proxy, and SOCKS ranges are parsed and applied to their listeners; focused tests cover enforcement. Changes remain available through YAML where the current AI.md Network API inventory requires it.
- [ ] TLS and HTTPS: `src/app/app.go` serves the public web handler with a plain TCP listener and does not configure TLS/ACME. This leaves AI.md PART 15 and SPEC.md's public HTTPS DoH contract unimplemented.
- [ ] Shared transfer cap: no shared accounting enforcement covers Tor, I2P, DNS, HTTP proxy, and SOCKS traffic as required by IDEA.md and SPEC.md. This is a product abuse-control gap, not an AI.md contradiction.

## Pass 2: Code Quality

- [ ] Admin route dispatch: `src/server/auth.go` sends registered sections without dedicated handlers to a generic “workflow is not available” page. Current gaps include SSL, email, backup/restore, updates, metrics settings, GeoIP, firewall, notifications, and admin management; see AI.md PART 17 and feature PARTS 18–23.

## Pass 3: Logic

- [ ] CORS preflight: `src/server/cors.go` always advertises the global `corsAllowMethods` list and answers every preflight with 204 without checking the matched route. Current AI.md PART 16, “CORS Headers,” requires methods registered for that route plus OPTIONS and requires 404/no CORS headers for an unmatched path. The prior template contradiction is resolved by the current AI.md; this is now code drift.
- [ ] DNS transports and overlay resolution: UDP/TCP DNS and DoH exist, but the app does not bind DoT, and its resolver has no live `.onion` or `.i2p` backend. SPEC.md “DNS and proxy routing” requires DoT on 853 and overlay DNS paths; AI.md PART 32 also defines the overlay requirements.
- [ ] I2P egress: the app injects an unavailable I2P dialer. HTTP proxy and SOCKS fail closed on `.i2p`, and no I2P provider/eepsite runtime exists. See AI.md PART 32.2 and SPEC.md “Tor roles and I2P” / “DNS and proxy routing.”
- [ ] Tor roles: runtime manages the Tor client/hidden-service behavior but has no independent bridge, relay, or exit-role configuration/runtime. IDEA.md “Product scope & non-goals” and SPEC.md “Tor roles and I2P” require four independent concurrent Tor roles. SPEC.md explicitly overrides conflicting AI.md restrictions, so this is not an AI.md defect.
- [ ] Shared cap: Tor, I2P, DNS, HTTP proxy, and SOCKS do not share aggregate ingress/egress accounting or daily/weekly/monthly reset behavior required by SPEC.md “Public access and bandwidth budget.”

## Pass 4: Documentation and Pages

- [ ] Operator documentation: current docs describe several unavailable features accurately, but the required complete operator guidance for DNS/DoT, proxy access, Tor roles, I2P, shared bandwidth accounting, TLS, service lifecycle, backup/restore, updates, and notifications remains incomplete. See AI.md PART 30 and the feature-specific parts.
- [ ] Page conformance: public and admin pages still include incomplete workflows and do not yet meet all AI.md PARTS 16–17 requirements for every required page, action, theme, responsive behavior, accessibility, and localization.

## Pass 5: Spec Compliance

- [ ] Metrics (AI.md PART 21, including “Admin Panel” and “Endpoints”): current routes expose Prometheus, Grafana, and a disabled Loki status response with per-service tokens and basic HTTP/runtime/system/DB-pool/auth metrics. Missing work includes database query/error/busy/write-wait metrics, cache and scheduler metrics, Loki delivery, complete Grafana panels, metrics admin settings/API/token rotation, and full contract tests/docs.
- [ ] Client (AI.md PART 33): `src/client/main.go` remains health-only. Login, full command coverage, required TUI/GUI behavior, server-command parity, discovery/failover, and self-update remain absent; the current CLI guide documents its limited scope.
- [ ] Endpoint and admin route integration coverage (AI.md PART 29): `src/server/route_exercise_test.go` only rejects 404/405 and panics, so a 500 response or the generic unavailable-workflow page can pass. It does not prove each endpoint's required status/body/auth behavior or each admin workflow.
- [ ] Broader AI.md implementation: many runtime, API, configuration, notification, scheduler, GeoIP, backup, update, service, PWA, i18n/accessibility, and security-report requirements remain unimplemented; TODO.AI.md is the current task index. No exhaustive line-by-line compliance pass is complete yet.

## Pass 6: Code Flow Trace

- [ ] DNS resolver wiring: `src/app/app.go` supplies only the system resolver; resolver overlay slots remain unpopulated, so `.onion` and `.i2p` lookups fail closed.
- [ ] Metrics settings flow: settings keys are loadable, but there is no admin metrics settings workflow to persist/apply the PART 21 controls live.
- [ ] Client command flow: the client dispatch does not connect the required server feature set because only health is implemented.

## Completed

- DNS, HTTP proxy, and SOCKS source-range filtering and current listener behavior were reviewed against the current specs.
- Current AI.md changes clarify the CORS preflight contract and token/passkey transport distinctions. No internal AI.md contradiction was confirmed during this audit pass; do not add these resolved contract edits to the parent TODO.SERVER.md.
- The primary session reports `make test` passed (including the basic Docker binary suite), the eight-platform `make build` passed, strict MkDocs build passed with output outside the checkout, the workflow pin policy passed, and `make docker` plus its standard-image contract passed with healthy Tor status. The 100% endpoint/admin-workflow and browser/Incus tiers have not been demonstrated.

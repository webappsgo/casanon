# Project Audit

Started: 2026-12-15

## Pass 1: Security
- [x] DNS, HTTP proxy, and SOCKS source-range restrictions load from their respective server YAML keys and apply to each live listener. These settings remain operator-configured in YAML to follow AI.md's exhaustive Network API contract; focused tests cover source enforcement.
- [ ] The shared aggregate bandwidth cap remains absent. IDEA.md lines 37-43 and SPEC.md “Public access and bandwidth budget” require one hard cap shared across Tor, I2P, DNS, HTTP proxy, and SOCKS traffic.

## Pass 2: Code Quality
- [ ] The admin route dispatch in `src/server/auth.go` routes several registered sections to a generic unavailable-workflow page. The registered SSL, email, backup, updates, metrics, GeoIP, firewall, notifications, and admin pages do not implement their named workflows.

## Pass 3: Logic
- [ ] DNS UDP/TCP and DoH exist, but DoT and overlay resolvers do not. `runWithStore` binds UDP/TCP, creates a resolver with only a clearnet backend, and serves those transports; `.onion` and `.i2p` queries therefore fail closed. IDEA.md lines 30-33 and SPEC.md “DNS and proxy routing” require all three DNS transports and the corresponding overlay paths.
- [ ] HTTP proxy and SOCKS5 listeners are wired on ports 3128 and 9050 by default, are independently configurable, enforce source ranges, and report runtime status. Clearnet/onion egress uses managed Tor without direct fallback; `.i2p` fails closed pending I2P egress. IDEA.md lines 34-36 and SPEC.md “DNS and proxy routing” still require I2P routing for both proxy services.
- [ ] The Tor manager runs only the hidden-service/client role and disables relay ports; no independent bridge, relay, or exit-role config/runtime exists in `src/config`, `src/app`, or `src/tor`. IDEA.md lines 24-28 requires four independent concurrent roles. SPEC.md explicitly overrides AI.md's conflicting app-only Tor rules, so this is a product implementation gap, not an AI.md contradiction.
- [ ] I2P connectivity and eepsite runtime are absent. There is no I2P provider/process implementation under `src/`; health structs in `src/server/server.go` only expose disabled/unavailable fields. IDEA.md line 29 and AI.md PART 32.2 require the provider and eepsite behavior.
- [ ] Built-in HTTPS/Let's Encrypt is absent. `src/app/app.go` creates one plain `net.Listener` with `net.Listen("tcp", address)` and serves it with `srv.Serve`; there is no TLS listener, ACME client, certificate manager, or SSL configuration in `src/config`. AI.md PART 15 requires HTTP-01, TLS-ALPN-01, and DNS-01 support.

## Pass 4: Documentation and Pages
- [x] The homepage advertised unavailable services as directly usable and omitted the live proxy listeners. `src/server/page.go` now identifies the available DNS, HTTP proxy, and SOCKS behavior and labels DoT, Tor roles, bandwidth limits, and source-range controls by their current status; `TestHomepageMatchesIDEASectionsAndLinks` asserts the status text.
- [ ] The ReadTheDocs set does not explain the complete enabled product surface. `docs/installation.md:34-46`, `docs/admin.md:3-6`, and `docs/api.md:132-139` identify gateway, TLS, I2P, metrics, and administration features as unfinished; there are no operator guides for the required DNS/proxy listeners, Tor roles, I2P provider, bandwidth limits, or service lifecycle. AI.md PART 30 requires the docs to cover each enabled public protocol and every operator-facing feature.

## Pass 5: Spec Compliance
- [ ] AI.md PART 21 is only partially implemented. Prometheus, Grafana, and Loki routes, per-service tokens, application/HTTP/runtime/system/database-pool/authentication metrics and configured HTTP histograms exist. Database query/error, cache and scheduler metrics; Loki delivery; full Grafana category coverage; metrics admin settings; and complete tests/docs remain unfinished.
- [ ] AI.md PART 33 client requirements are not implemented. `src/client/main.go` accepts only `health`; config profiles, credential-source handling, permission checks, and invalidation after 401 are groundwork, while login, required server commands, cluster discovery/failover, self-update, and the interactive TUI/GUI are absent. `docs/cli.md` describes the current limited scope.
- [ ] The authenticated admin test does not prove each workflow is implemented. `route_exercise_test.go` only rejects 404/405 and panics, so it passes for unavailable-workflow placeholders and does not meet AI.md PART 29's 100% behavior coverage for every endpoint and admin route.

## Pass 6: Code Flow Trace
- [ ] `runWithStore` wires a clearnet DNS backend only, while the resolver has explicit onion/I2P backend slots. No runtime provider supplies those slots, so overlay queries reach SERVFAIL as documented by `src/server/page.go`.
- [ ] The client dispatch is a single health request; config-file token handling exists, but login, complete command routing, and cluster failover do not connect it to required server features.

## Completed
- Rechecked current AI.md, IDEA.md, SPEC.md, source, tests, docs, and the current TODO.AI.md. The earlier audit claim that no public DNS UDP/TCP listener existed was removed: `runWithStore` starts both listeners.
- Corrected the homepage, Help, admin Network page, README, and operator docs to describe the live DNS, HTTP proxy, and SOCKS listeners and their current routing limits. The HTTP proxy access middleware writes to the configured access log.
- The checkout remains on `main`. Wrapped focused tests for the affected proxy, config, server, storage, and app packages pass, including listener startup/shutdown, source filtering, fail-closed routing, metrics authentication/histograms, and metrics configuration. Full project gates have not yet run.

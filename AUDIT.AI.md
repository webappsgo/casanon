# Project Audit

Started: 2026-12-15

## Pass 1: Security
- [ ] DNS source-range restrictions now load from `dns.allowed_sources` and apply to UDP/TCP and DoH; their settings are operator-configured in server YAML in keeping with AI.md's exhaustive Network API contract. HTTP proxy and SOCKS source-range restrictions and the shared aggregate bandwidth cap remain absent. IDEA.md lines 37-43 and SPEC.md “Public access and bandwidth budget” require all three source controls and an aggregate hard cap.

## Pass 2: Code Quality
- [ ] `src/server/auth.go:622-691` routes several registered admin sections to a generic unavailable-workflow page. The registered SSL, email, backup, updates, metrics, GeoIP, firewall, notifications, and admin pages do not implement their named workflows.

## Pass 3: Logic
- [ ] DNS UDP/TCP and DoH exist, but DoT and overlay resolvers do not. `src/app/app.go:208-223,229-237` binds only UDP/TCP and injects only a clearnet backend; `.onion` and `.i2p` queries therefore fail closed. IDEA.md lines 30-33 and SPEC.md “DNS and proxy routing” require all three DNS transports and the corresponding overlay paths.
- [ ] HTTP proxy and SOCKS have protocol-core code but no public runtime listeners. `src/app/app.go:208-223,320-337` wires DNS and web only; `src/proxy/` is not connected to a listener. IDEA.md lines 34-36 and SPEC.md “DNS and proxy routing” require ports 3128 and 9050 and destination-based egress.
- [ ] The Tor manager runs only the hidden-service/client role. `src/tor/manager.go:294-300` explicitly sets `ExitRelay 0`, `ORPort 0`, and `DirPort 0`; no independent bridge, relay, or exit-role config/runtime exists in `src/config`, `src/app`, or `src/tor`. IDEA.md lines 24-28 requires four independent concurrent roles. SPEC.md explicitly overrides AI.md's conflicting app-only Tor rules, so this is a product implementation gap, not an AI.md contradiction.
- [ ] I2P connectivity and eepsite runtime are absent. There is no I2P provider/process implementation under `src/`; health structs in `src/server/server.go` only expose disabled/unavailable fields. IDEA.md line 29 and AI.md PART 32.2 require the provider and eepsite behavior.
- [ ] Built-in HTTPS/Let's Encrypt is absent. `src/app/app.go` creates one plain `net.Listener` with `net.Listen("tcp", address)` and serves it with `srv.Serve`; there is no TLS listener, ACME client, certificate manager, or SSL configuration in `src/config`. AI.md PART 15 requires HTTP-01, TLS-ALPN-01, and DNS-01 support.

## Pass 4: Documentation and Pages
- [x] The homepage advertised unavailable services as directly usable. `src/server/page.go` now labels DoT, HTTP proxy, SOCKS, Tor roles, bandwidth limits, and source-range controls by their current availability; `TestHomepageMatchesIDEASectionsAndLinks` asserts the current service status.
- [ ] The ReadTheDocs set does not explain the complete enabled product surface. `docs/installation.md:34-46`, `docs/admin.md:3-6`, and `docs/api.md:132-139` identify gateway, TLS, I2P, metrics, and administration features as unfinished; there are no operator guides for the required DNS/proxy listeners, Tor roles, I2P provider, bandwidth limits, or service lifecycle. AI.md PART 30 requires the docs to cover each enabled public protocol and every operator-facing feature.

## Pass 5: Spec Compliance
- [ ] AI.md PART 21 metrics are not implemented (AI.md lines 41043-41084). `src/server/server.go:413-505` registers no metrics endpoint, and `rg` found no Prometheus, Grafana, or Loki implementation under `src/`. A synthetic route in `src/server/route_registry_test.go` does not mount a product endpoint.
- [ ] AI.md PART 33 client requirements are not implemented. `src/client/main.go:116-123` accepts only `health`; persistent `cli.yml` configuration, login, the required server commands, and the interactive TUI are absent. `docs/cli.md:3-7,28-38` confirms the current health-only scope.
- [ ] The authenticated admin test does not prove each workflow is implemented. `src/server/server_test.go:2503-2515` accepts any admin page with the shared shell, and `src/server/route_exercise_test.go:13-49` only rejects 404/405 and panics. These checks pass for the unavailable-workflow placeholder and do not meet AI.md PART 29's 100% behavior coverage for every endpoint and admin route.

## Pass 6: Code Flow Trace
- [ ] The runtime wires a clearnet DNS backend only (`src/app/app.go:229-237`), while the resolver has explicit onion/I2P backend slots. No runtime provider supplies those slots, so overlay queries reach SERVFAIL as documented by `src/server/page.go:784`.
- [ ] The client dispatch is a single health request (`src/client/main.go:116-123`); no persisted server credentials or command routing connect it to the required server features.

## Completed
- Rechecked current AI.md, IDEA.md, SPEC.md, source, tests, docs, and the current TODO.AI.md. The earlier audit claim that no public DNS UDP/TCP listener existed was removed: current `src/app/app.go:208-223,325-337` does start those listeners.
- Corrected the homepage service descriptions and tested them against current runtime availability. DNS UDP/TCP and the DoH handler are live; DoT, proxy listeners, overlay resolution, Tor relay roles, source-range controls, and aggregate bandwidth enforcement remain unavailable.
- Current checkout is on `main`; existing work was preserved. No build, test, lint, format, or commit commands were run by this audit.

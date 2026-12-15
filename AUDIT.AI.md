# Project Audit

Started: 2026-12-15

## Pass 1: Security
- [ ] Only DNS UDP/TCP listeners now exist. The required HTTP proxy, SOCKS and other gateway listeners are still absent, along with per-service source-range controls and shared bandwidth enforcement.

## Pass 2: Code Quality
- [ ] Several registered administrator sections fall through to a hard-coded unavailable-workflow page in `src/server/auth.go` instead of implementing their workflows.

## Pass 3: Logic
- [ ] `src/app/app.go` starts the DNS UDP/TCP listeners, but DNS-over-TLS, HTTP proxy, and SOCKS listeners are absent. The resolver and proxy handlers therefore still do not deliver the complete configured public services. Required in IDEA.md lines 22–36 and SPEC.md “DNS and proxy routing.”
- [ ] The Tor runtime starts one hidden-service/client process only. IDEA.md lines 24–28 requires four independent concurrent Tor roles; there is no bridge/relay/exit-role runtime or configuration in the inspected `src/tor`, `src/app`, or `src/config` files.
- [ ] I2P connectivity and eepsite runtime are absent. IDEA.md line 29 requires them. No I2P manager/provider is present in `src/`; the health model merely has I2P fields.

## Pass 4: Documentation
- [ ] Documentation is incomplete against PART 30: current `docs/` contains only a subset of the required operational material; e.g. no dedicated service, backup/restore, notification, metrics, GeoIP, or Tor/I2P role operation guides were found. Existing README/docs describe known unavailable behavior but do not complete the required guides.

## Pass 5: Spec Compliance
- [ ] PART 21 metrics contracts are not implemented (AI.md lines 40965–40984). `src/server/route_registry.go` contains a route-pattern helper and tests construct a synthetic metrics route, but `src/server/server.go` registers no metrics handlers and no Prometheus/Grafana/Loki implementation exists. Required token-protected service endpoints and root aliases are absent.
- [ ] PART 33 companion client is only a health command (AI.md lines 61170–61188). `src/client/main.go` help lists `health` alone and `runWithOptions` rejects every other command; persistent `cli.yml` credentials and the required interactive TUI are absent.
- [ ] The registered admin pages for SSL/TLS, email, backup, updates, metrics, GeoIP, notifications, firewall and admin management render the generic unavailable-workflow placeholder in `src/server/auth.go` instead of satisfying PART 17 (AI.md line 35686 onward) and the related feature PARTs.
- [ ] The core product contract remains unimplemented: IDEA.md lines 22–43 require Tor/I2P/DNS/HTTP/SOCKS services, public source-range controls and an aggregate cap. Current `src/app/app.go` starts only the web listener and the optional Tor hidden-service backend; `src/proxy/` has protocol cores but no runtime listener wiring, and no shared accounting/source-range implementation was found. The service and cap details are specified in SPEC.md “Public access and bandwidth budget.”

## Pass 6: Code Flow Trace
- [ ] The DNS resolver is reachable over DoH and UDP/TCP; DoT remains unavailable. Overlay queries have no resolver backends and fail closed.
- [ ] Client command flow ends at a single `health` request; no command dispatcher or persistent client configuration feeds other server APIs.

## Completed
- Current checkout is on `main`; existing staged/unstaged work was preserved. No builds, tests, linters, formatters, or commit commands were run by this audit.

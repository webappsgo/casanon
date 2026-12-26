# Development

## Prerequisites

- Docker
- Make
- Git

Go tools run inside the maintained `casjaysdev/go:latest` toolchain container.
Do not run project binaries or Go commands directly on the host.

## Build and verify

```bash
make build
make test
```

Build products and caches are written outside the checkout under the
project-scoped temporary directory. `make test` runs the Go analysis and unit
suite, then builds and exercises the real server and CLI binaries in Docker.
The Go suite also checks the shipped read-only remote data and service URLs
with `HEAD` and a one-byte ranged `GET` fallback. It fails when the real
request method returns `404` or `410`; transient network/provider failures,
missing credentials, unsupported methods, and state-changing endpoints are
reported as explicit skips.
The binary tier covers selected public pages and health/API routes, first-run
setup, administrator login, the listed admin-page smoke routes, the scheduler
API, and the administrator appearance-preferences form and Bearer-token API,
including persistence and validation failures.

`tests/run_tests.sh` runs this Docker binary tier. Set `CASANON_TEST_IMAGE` to
check a standard image contract, or `CASANON_TEST_IMAGE_AIO` to check an AIO
image contract. Set both to check both image types.
The Docker runner accepts `DOCKER_TIMEOUT` (default `3600` seconds),
`DOCKER_MEM` (default `8g`), `DOCKER_CPUS` (default `2`), and
`DOCKER_CPU_SHARES` (default `256`). `PROJECT_TMP_DIR`, `GO_CACHE`, and
`GO_BUILD` override the project-scoped temporary root and Go caches.
The disposable application container bind-mounts `$PROJECT_TMP_DIR/runs/` at
`/tmp/{project_org}/{internal_name}/runs/` so the service account can traverse
the path after startup drops privileges. On success, the test trap removes the
run directory. On failure, it keeps the directory and server logs under the
project temporary root and prints the retained path.

Project CSS is split into the shared `common.css` and `components.css`, the
public `public.css`, and the admin `admin.css`. The server generates
`runtime.css` from the configured accent and toast durations. Its query stamp
includes those settings; generated stylesheets are network-first in the
service worker and are not precached. The toast API is a JavaScript enhancement
on both shells, with a five-item visible limit and server-configured success,
info, and warning timers.

Run the full operating-system service tier separately with Incus:

```bash
tests/incus.sh all
```

The script tests Debian with systemd and Alpine with OpenRC sequentially. Each
instance is named for this project, bounded by operation and run timeouts, and
removed when the script exits. The instances use a per-run isolated Incus
bridge that is also removed during cleanup. A disposable drop-in sets the
server listener to port `8080` and DNS to port `5353`, avoiding conflicts with
the container's existing listeners. Incus system containers use the ordinary
privileged Linux service paths, including
`/etc/webappsgo/casanon/` for configuration. Test drop-ins are created under
that service config directory at `server.d/`, not in a separate container
test path. OpenRC, SysVinit and rc.d use a supervisor PID file separate from
the server PID file. OpenRC allows 60 seconds for graceful termination and 10
seconds after a forced kill; Incus operations are bounded to 120 seconds.
Service and health readiness checks have fixed time bounds, and
overlay waits re-query the health endpoint on each poll so they observe current
Tor and I2P status. I2P polling ends when it becomes healthy or reports
`unavailable`. An unavailable or timed-out bootstrap is reported as `SKIP` by
default; set `REQUIRE_OVERLAY=1` to make it fail unless the overlays become
healthy. Missing-provider cases override `tor.binary` or `i2p.binary` with a
nonexistent configured path, leaving the installed provider packages intact.
The Incus runner accepts `systemd`, `openrc`, or `all` as its optional first
argument. `ALPINE_STABLE`, `INCUS_CPUS`, `INCUS_MEM`, `INCUS_CPU_PRIORITY`,
`INCUS_OP_TIMEOUT`, `INCUS_INSTALL_TIMEOUT`, `INCUS_RUN_TIMEOUT`, and
`DOCKER_TIMEOUT` tune its image, resources, and timeouts. `PROJECT_TMP_DIR`,
`GO_CACHE`, `GO_BUILD`, and `BINDIR` select its temporary paths and binary
output directory.
The Docker basic tier and Alpine/OpenRC Incus tier each retry Alpine package
installation three times to tolerate transient mirror DNS failures; a
persistent package or network failure still fails the test.
Health assertions treat an omitted `enabled` boolean as `false`.

Run the browser-based E2E suite separately. It is an on-demand check and is not
part of `make test`:

```bash
tests/e2e.sh
```

The runner warms the Go module cache in Docker before creating an internal
Docker network for the Chromium sidecar and Go test container. It exercises
server-rendered responses, no-JavaScript login workflows, authenticated admin
navigation, full-browser route and theme behavior, responsive page layouts,
the component gallery across theme and direction variants, service-worker
cleanup and updates, offline recovery, and an installed-app update prompt. The
test server uses an ephemeral HTTPS certificate so Chromium exposes
service-worker APIs; certificate checks are ignored only in the isolated
browser sidecar. Go module/build caches and per-run artifacts stay under the
project-scoped temporary directory. The runner removes its sidecar, test
container, and network on exit. Failure screenshots and page HTML are retained
for diagnosis; successful run artifacts are removed. Feature-by-feature
coverage for every product workflow and shared-profile PWA behavior remain
unfinished.
The E2E runner uses the same `PROJECT_TMP_DIR`, `GO_CACHE`, `GO_BUILD`,
`DOCKER_TIMEOUT`, `DOCKER_MEM`, and `DOCKER_CPUS` overrides. Its browser test timeout defaults to 1800 seconds and can be overridden with
`CASANON_E2E_TIMEOUT` in seconds. When Docker's default address pools are
exhausted, set `E2E_NETWORK_SUBNET` to an unused private CIDR (for example,
`10.251.0.0/24`) for the internal test network.

## Product specifications

`AI.md` defines the implementation baseline, `IDEA.md` defines product scope,
and `SPEC.md` records project-specific technical contracts. Update the
implementation and operator documentation together when behavior changes.

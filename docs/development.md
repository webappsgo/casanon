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
The binary tier covers public pages and health/API routes, first-run setup,
administrator login, every currently routed admin section, the scheduler
API, and the administrator appearance-preferences form and Bearer-token API,
including persistence and validation failures.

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
Alpine package installation retries three times to tolerate transient mirror
DNS failures; a persistent package or network failure still fails the test.
Health assertions treat an omitted `enabled` boolean as `false`.

## Product specifications

`AI.md` defines the implementation baseline, `IDEA.md` defines product scope,
and `SPEC.md` records project-specific technical contracts. Update the
implementation and operator documentation together when behavior changes.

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

## Product specifications

`AI.md` defines the implementation baseline, `IDEA.md` defines product scope,
and `SPEC.md` records project-specific technical contracts. Update the
implementation and operator documentation together when behavior changes.

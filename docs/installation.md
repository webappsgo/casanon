# Installation

## Build locally

Docker and Make are required. The Go toolchain runs in the maintained
`casjaysdev/go:latest` container; the project binaries are not run on the host.

```bash
make build
```

Debug binaries for the supported platforms are written outside the checkout to
the project-scoped temporary directory selected by the Makefile. This build is
not a production release.

## Container images

`docker/Dockerfile` builds the standard image and `docker/Dockerfile.dev`
builds the development image. `make docker` builds the standard image for the
host platform. Compose definitions are in `docker/docker-compose.yml` and
`docker/docker-compose.dev.yml`.

The `docker/Dockerfile.aio` image bundles PostgreSQL and Valkey alongside the
application, with its Compose definition in `docker/all-in-one.yml`. The image
stores database credentials under `./volumes/data/db/postgres/` with
owner-only permissions. Standard and all-in-one image health checks require
the application health command to report healthy before they become healthy.
`make docker` and CI run `tests/image_contract.sh` after an image build. It
checks for `bash`, `curl`, `tor`, `i2pd`, and `tini`, then waits up to 180
seconds for Tor health. If the runner has no outbound network, it accepts
`starting` or `unavailable`; set `REQUIRE_OVERLAY=1` when a Tor bootstrap is
required.

The managed Tor hidden service starts when enabled and its executable is
available. Clearnet DNS-over-HTTPS and UDP/TCP forwarding use the host's system
resolver; serve `/dns-query` over HTTPS through a trusted TLS-terminating
reverse proxy. HTTPS supports configured certificates, and DNS-over-TLS uses
port 853 when a valid certificate is available. ACME issuance and renewal,
overlay DNS, and I2P runtime services remain unfinished. The HTTP proxy listens on port 3128 and SOCKS5 on
port 9050. Both route clearnet and onion traffic through managed Tor when it is
available; I2P destinations fail closed. DNS, HTTP proxy, and SOCKS clients
can be restricted with `dns.allowed_sources`, `http_proxy.allowed_sources`,
and `socks.allowed_sources` in `server.yml` or a drop-in; empty lists permit
all clients. Do not expose these images as a
complete public gateway. PostgreSQL and Valkey
integration is also not yet implemented by the application, so the all-in-one
image is not ready for production deployment.

## Operating-system services

Systemd and OpenRC installation is not implemented yet. The server's
`--service` option currently provides command help only; it does not install or
control an operating-system service.

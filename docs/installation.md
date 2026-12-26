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

## Release binaries

Versioned GitHub releases publish statically linked server and client binaries
for Linux, macOS, Windows, and FreeBSD. Select the asset matching the target
operating system and architecture from the [Casanon releases page](https://github.com/webappsgo/casanon/releases).
Server assets are named `casanon-{os}-{arch}` and client assets are named
`casanon-cli-{os}-{arch}`; Windows assets end in `.exe`. Each versioned
release includes `sha256.txt` and `sha512.txt` checksums covering its assets.
Verify downloaded binaries against the matching checksums before installing.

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
seconds for Tor health. For the standard image, it also verifies that
`server.db` and `users.db` were created under `/data/db/sqlite` with mode
`0600` and that the directory has mode `0700`. If the runner has no outbound
network, it accepts `starting` or `unavailable`; set `REQUIRE_OVERLAY=1` when
a Tor bootstrap is required.

The managed Tor hidden service starts when enabled and its executable is
available. Clearnet DNS-over-HTTPS and UDP/TCP forwarding use the host's system
resolver; serve `/dns-query` over HTTPS through a trusted TLS-terminating
reverse proxy. HTTPS supports configured certificates and Let's Encrypt
issuance and scheduled renewal with HTTP-01, TLS-ALPN-01, or DNS-01 challenges.
DNS-over-TLS uses port 853 when a valid certificate is available. Full RFC
conformance coverage and aggregate bandwidth accounting remain unfinished.
DNS responses are not cached. `.onion` DNS uses the managed Tor
DNSPort and `.i2p` DNS uses the local SAM address book. A successful I2P
address-book lookup confirms the destination name but supplies no IP address;
A and AAAA queries therefore return NOERROR with an empty answer section
(NODATA). Unknown overlay names return NXDOMAIN, and an unavailable overlay
resolver returns SERVFAIL. The HTTP
proxy listens on port 3128 and SOCKS5 on port 9050. Both route clearnet and
onion traffic through managed Tor. Outbound `.i2p` destinations fail closed;
I2P is used for eepsite hosting and local address-book DNS lookups. DNS, HTTP proxy, and SOCKS clients
can be restricted with `dns.allowed_sources`, `http_proxy.allowed_sources`,
and `socks.allowed_sources` in `server.yml` or a drop-in; empty lists permit
all clients. The Compose file publishes the DNS, DoT, HTTP proxy, and SOCKS
ports on all host interfaces. That default is appropriate only when public
gateway access is intended; otherwise restrict sources in Casanon and the
host firewall before exposing those ports. The all-in-one image provisions
PostgreSQL and Valkey, and the application can use PostgreSQL through its
database settings. Casanon can connect to Valkey or Redis for shared
rate-limit counters; configure the cache with first-run `CACHE_URL` or the
`cache.*` settings described in [configuration](configuration.md). Cluster
orchestration and full remote database schema conformance remain unfinished.

## Operating-system services

The server can install and manage a service through `--service`. It detects
systemd, OpenRC, runit, s6, or SysVinit on Linux; launchd on macOS; rc.d on
FreeBSD, OpenBSD, and NetBSD; and the Windows Service Control Manager on
Windows. Linux services use the configured project identity and application
paths. A user-level service is supported for systemd, launchd, and Windows
scheduled tasks; the other managers require a system service.

```bash
casanon --service --install
casanon --service
casanon --service stop
casanon --service restart
casanon --service reload
casanon --service --disable
```

Service installation stores the effective `DATABASE_DIR` in its generated
definition or launcher so it is present after reboot or user login. Reinstall
the service after changing this value. The application creates and secures the
database directory before dropping service privileges.

Installation may require elevated privileges to create the service account,
install the binary, and register a system service. `--service --uninstall`
requires interactive confirmation and removes service data directories;
it stops remaining processes running under a server-created service account
before removing that account. Back up any data you need before using it.
`--service --disable` stops and disables the service while retaining its data.

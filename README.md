# Casanon

[![CI](https://github.com/webappsgo/casanon/actions/workflows/ci.yml/badge.svg)](https://github.com/webappsgo/casanon/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/webappsgo/casanon)](https://github.com/webappsgo/casanon/releases)
[![License](https://img.shields.io/github/license/webappsgo/casanon)](LICENSE.md)
[![Docs](https://img.shields.io/badge/docs-repository-blue)](https://github.com/webappsgo/casanon/tree/main/docs)

## About

Casanon is a self-hosted anonymity gateway in active development. It provides
public DNS, HTTP proxy, and SOCKS services for Tor and clearnet destinations,
I2P eepsite hosting, and managed Tor connectivity. Tor relay and exit-node
functionality are outside the project scope.

This repository contains the Casanon server and companion command-line client,
along with the product and implementation specifications. Casanon is under
active implementation. The public pages, health endpoints, initial
administrator setup, DNS, HTTP proxy, and SOCKS listeners are available.
Ordinary DNS queries use the system resolver; `.onion` queries use Tor
DNSPort and `.i2p` queries use the local I2P SAM address book. Unknown overlay
names return NXDOMAIN and unavailable overlay resolvers return SERVFAIL. A
successful I2P address-book lookup confirms a destination name but cannot
provide an IP address; A and AAAA queries return NOERROR with an empty answer
section (NODATA).
Aggregate bandwidth enforcement remains unfinished. The authenticated admin
console manages server, network, email, backup, metrics, scheduler, logs, and
web settings. Email delivery is disabled unless an SMTP relay passes its
connection check. DNS is available
over UDP and TCP on port 53, over DoT on port 853 when a valid certificate is
available, and at the DoH endpoint `/dns-query`. HTTPS can use a configured
certificate; otherwise serve DoH through a trusted TLS-terminating reverse
proxy. The SOCKS5 listener uses port 9050 and the HTTP proxy listens on port
3128. Both apply their configured source ranges and route clearnet and `.onion`
destinations through managed Tor. Outbound `.i2p` destinations fail closed;
I2P is used for eepsite hosting and local address-book DNS lookups.

## Features

- Public DNS, HTTP proxy, and SOCKS gateway services with configurable source
  address restrictions.
- Tor hidden-service and outbound routing, plus I2P eepsite hosting. Outbound
  I2P proxying and Tor relay or exit-node functionality are outside the scope
  defined by AI.md.
- A shared aggregate bandwidth cap with configurable accounting periods;
  aggregate accounting is required by the product but is not implemented yet.
- A public web interface with an authenticated administration area.
- Administrator password recovery by verified email, with single-use reset
  links and maintenance setup retained for operator recovery.

Aggregate bandwidth accounting remains unfinished, so the gateway is not
ready for production public operation. The UDP/TCP listener defaults to
`53` and can be changed with
`dns.port` or the `DNS_PORT` environment variable. `HTTP_PROXY_PORT` and
`SOCKS_PORT` override their configured listener ports. Set
`http_proxy.enabled: false` or `socks.enabled: false` to disable either proxy.
DNS, HTTP proxy, and SOCKS clients can be restricted by IP address or CIDR
through `dns.allowed_sources`, `http_proxy.allowed_sources`, and
`socks.allowed_sources` in `server.yml` or a drop-in; empty lists allow all
sources. Restrictions take effect after
restart.
See [IDEA.md](IDEA.md) for product scope and [SPEC.md](SPEC.md) for the
project-specific technical contracts. [AI.md](AI.md) defines the required
implementation behavior.

## Production

Builds use the Docker-only Go toolchain in `casjaysdev/go:latest`. Run
`make build` for local-platform and cross-platform debug binaries. Build output
and caches are stored under the project-scoped temporary directory described
by the Makefile.

The repository includes standard, development, and all-in-one Docker image
definitions under `docker/`. The DNS, HTTP proxy, and SOCKS listeners and the
SQLite, libSQL, PostgreSQL, MySQL/MariaDB, and Microsoft SQL Server storage
adapters are implemented. The cache supports memory, Valkey, and Redis, and
remote cache deployments share rate-limit counters across processes. Cluster
orchestration and aggregate bandwidth enforcement remain incomplete. See
[installation](docs/installation.md) for deployment status and listener
exposure defaults.

### Docker Compose

```bash
docker compose -f docker/docker-compose.yml up -d
```

The default Compose file publishes gateway listeners on host interfaces. Apply
source restrictions and firewall policy appropriate to the deployment.

### Binary

Download server and client assets for the target operating system and
architecture from the [versioned releases](https://github.com/webappsgo/casanon/releases).
Asset names and checksum instructions are in the
[installation guide](docs/installation.md).

### systemd

```bash
sudo ./casanon --service --install
sudo systemctl enable --now casanon
```

## Client

The companion command-line client is built as `casanon-cli` from
`src/client`. It supports health checks, username/password login with a 2FA
exchange, local logout, and blocklist administration commands. An interactive
setup flow and initial terminal menu are available; full AI.md PART 33 command
parity and self-update remain unfinished.

### Install

Download the `casanon-cli-{os}-{arch}` asset for the target platform from the
[versioned releases](https://github.com/webappsgo/casanon/releases). See the
[CLI guide](docs/cli.md) for configuration and token handling.

### Configure

Set `server.primary` in the client configuration or pass a URL with `--server`:

```bash
casanon-cli --server https://YOUR_SERVER health
```

### Usage

```bash
casanon-cli --help
casanon-cli --server https://YOUR_SERVER health
```

## Configuration

The product's configuration behavior follows [AI.md](AI.md), with the Tor,
I2P, DNS, proxy, routing, and bandwidth contracts in [SPEC.md](SPEC.md).
The server creates `server.yml` on first start and reads sorted drop-ins from
`server.d/`; credentials and generated tokens are stored in `secrets.yml`.
See the [configuration reference](docs/configuration.md) for platform paths,
supported overrides, gateway listener settings, and current implementation
gaps.

## Documentation

The source documentation is in [`docs/`](docs/index.md). Read the
[installation](docs/installation.md), [configuration](docs/configuration.md),
[API](docs/api.md), [administration](docs/admin.md),
[security](docs/security.md), [integrations](docs/integrations.md),
[privacy and consent](docs/privacy-consent.md), [development](docs/development.md),
and [translation guide](docs/translating.md) before operating or contributing
to the project. The canonical documentation link points to the repository
docs tree while no hosted documentation site answers.

## Languages

The server embeds six locale catalogs: English (`en`), Spanish (`es`), French
(`fr`), German (`de`), Italian (`it`), and Arabic (`ar`). Choose a language on
`/server/preferences`; Automatic follows the request's detected language.
Translation coverage for some administrator pages, account and error messages,
API responses, and CLI output is still incomplete. See the
[translation guide](docs/translating.md) for current coverage and contribution
instructions.

## API

The project-defined DNS-over-HTTPS endpoint is `GET` and `POST /dns-query`, as
specified by RFC 8484. Clearnet queries are forwarded to system-configured DNS
servers; `.onion` queries use the managed Tor DNSPort and `.i2p` queries use
the local I2P SAM address book. Successful I2P lookups return NOERROR/NODATA
for A and AAAA queries because I2P destinations are not IP addresses. Unknown
overlay names return NXDOMAIN and unavailable overlay resolvers return
SERVFAIL. UDP and TCP are also available on port 53. DoT uses
port 853 when a valid certificate is available. The broader API inventory is maintained in [IDEA.md](IDEA.md);
implementation behavior follows [AI.md](AI.md).

| Endpoint | Description |
| --- | --- |
| `GET /server/healthz` | Public health response. |
| `GET`, `POST /dns-query` | DNS-over-HTTPS wire-format queries. |
| `GET /api/v1/server/auth/check` | Validate a Bearer token without returning it. |

```bash
curl -H 'Accept: application/json' https://YOUR_SERVER/server/healthz
```

## Other

### Troubleshooting

- Check container output with
  `docker compose -f docker/docker-compose.yml logs casanon`.
- Check service health with `casanon --status` or the health endpoint above.
- Review [Installation](docs/installation.md) and
  [Configuration](docs/configuration.md) for listener and resolver setup.

## Development

The server and client are Go applications under `src/`. Use `make test` for
the Docker-isolated test and lint gate. `tests/incus.sh` runs the systemd and
OpenRC integration checks in Incus containers attached to a per-run isolated
bridge, which it removes during cleanup. The test uses DNS port `5353` through
a disposable drop-in in the service's ordinary Linux config directory, and
sets the test server listener to port `8080`. The integration checks use
bounded readiness waits and poll the latest health response while waiting for
Tor and I2P bootstrap. I2P polling ends when it becomes healthy or reports
`unavailable`; `REQUIRE_OVERLAY=1` makes unavailable or timed-out bootstrap a
failure, while the default permits a skip. Missing-provider checks use
nonexistent configured binary paths without moving installed packages. Run
`tests/e2e.sh` for the on-demand, Docker-isolated browser suite. It covers
server-rendered and no-JavaScript workflows, authenticated admin navigation,
responsive page layouts, the component gallery, service-worker cleanup and
updates, offline recovery, and an installed-app update prompt. This suite is
not part of `make test`; feature-by-feature browser coverage for every product
workflow remains unfinished. See
[development documentation](docs/development.md) for runner isolation and
artifact behavior.
Review [IDEA.md](IDEA.md) for the product definition, [SPEC.md](SPEC.md) for
project-specific technical contracts, and [AI.md](AI.md) for the required
implementation behavior.

## Disclaimer

This software is provided "as is" without warranty of any kind. Use at your own risk.

- **No Warranty**: The authors are not responsible for damages, data loss, or
  other issues arising from use of this project.
- **Not Professional Advice**: This project does not constitute legal,
  financial, medical, or other professional advice.
- **Third-Party Services**: External services and networks are subject to
  their own terms and availability.
- **Security**: No software or specification can guarantee that an eventual
  implementation will be free of vulnerabilities.
- **Production Use**: Evaluate an implementation thoroughly before deploying
  it in production.

## License

Source code is licensed under the [MIT License](LICENSE.md). Built binaries and
container images are licensed under GPL-3.0-or-later; see the license details
and bundled dataset attributions in [LICENSE.md](LICENSE.md).

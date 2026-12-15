# Casanon

[![License](https://img.shields.io/github/license/webappsgo/casanon)](LICENSE.md)

## About

Casanon is a self-hosted anonymity gateway in active development. Its product
specification defines public DNS, HTTP proxy, and SOCKS services for Tor, I2P,
and clearnet destinations, along with independently configurable Tor client,
bridge, relay, and exit-relay roles.

This repository contains the Casanon server and companion command-line client,
along with the product and implementation specifications. Casanon is under
active implementation. The public pages, health endpoints, and initial
administrator setup are available; network gateway features are not ready for
public operation.

## Product scope

- Public DNS, HTTP proxy, and SOCKS gateway services with configurable source
  address restrictions.
- Tor and I2P routing, including Tor bridge, relay, and exit-relay operation.
- A shared aggregate bandwidth cap with configurable accounting periods.
- A public web interface with an authenticated administration area.

The network services listed above are not yet available for public operation.
See [IDEA.md](IDEA.md) for product scope and [SPEC.md](SPEC.md) for the
project-specific technical contracts. [AI.md](AI.md) defines the required
implementation behavior.

## Production

Builds use the Docker-only Go toolchain in `casjaysdev/go:latest`. Run
`make build` for local-platform and cross-platform debug binaries. Build output
and caches are stored under the project-scoped temporary directory described
by the Makefile.

The repository includes standard, development, and all-in-one Docker image
definitions under `docker/`. Gateway listeners and PostgreSQL/Valkey
application integration remain incomplete, so these images are not ready to
operate as a public gateway. See [installation](docs/installation.md) for the
current deployment status.

## Client

The companion command-line client is built as `casanon-cli` from
`src/client`. It currently provides health checks; persistent client
configuration and the complete command set are not implemented yet.

## Configuration

The product's configuration behavior follows [AI.md](AI.md), with the Tor,
I2P, DNS, proxy, routing, and bandwidth contracts in [SPEC.md](SPEC.md).

## API

The project-defined DNS-over-HTTPS endpoint is `GET` and `POST /dns-query`, as
specified by RFC 8484. The wire-format handler and overlay-aware resolver core
are implemented, but runtime resolver backends are not connected yet, so the
endpoint currently returns `503 Service Unavailable`. The broader API
inventory is maintained in [IDEA.md](IDEA.md); implementation behavior
follows [AI.md](AI.md).

## Development

The server and client are Go applications under `src/`. Use `make test` for
the Docker-isolated test and lint gate. Review [IDEA.md](IDEA.md) for the
product definition, [SPEC.md](SPEC.md) for project-specific technical
contracts, and [AI.md](AI.md) for the required implementation behavior.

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

Licensed under the [MIT License](LICENSE.md).

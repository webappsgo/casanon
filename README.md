# Casanon

[![License: WTFPL](https://img.shields.io/badge/license-WTFPL-blue.svg)](LICENSE.md)

## About

Casanon is a project specification for a self-hosted anonymity gateway. It
defines public DNS, HTTP proxy, and SOCKS services for Tor, I2P, and clearnet
destinations, along with independently configurable Tor client, bridge, relay,
and exit-relay roles.

This repository contains the product and implementation specifications. It
does not currently contain a runnable server, client, or deployment artifacts.

## Features

- Public DNS, HTTP proxy, and SOCKS gateway services with configurable source
  address restrictions.
- Tor and I2P routing, including Tor bridge, relay, and exit-relay operation.
- A shared aggregate bandwidth cap with configurable accounting periods.
- A public web interface with an authenticated administration area.

See [IDEA.md](IDEA.md) for product scope and [SPEC.md](SPEC.md) for the
project-specific technical contracts. [AI.md](AI.md) defines the implementation
baseline for a future implementation.

## Production

There is no runnable release or deployment artifact in this repository yet.
Production installation instructions will be added when the server is
implemented and packaged.

## Client

A companion command-line client is in the product scope, but no client binary
or installation package is currently provided here.

## Configuration

The product's configuration behavior follows [AI.md](AI.md), with the Tor,
I2P, DNS, proxy, routing, and bandwidth contracts in [SPEC.md](SPEC.md).

## API

The project-defined DNS-over-HTTPS endpoint is `GET` and `POST /dns-query`, as
specified by RFC 8484. The broader API inventory is maintained in
[IDEA.md](IDEA.md); implementation behavior follows [AI.md](AI.md).

## Development

This repository is a documentation and specification set, not an executable
codebase. Review [IDEA.md](IDEA.md) for the product definition and [SPEC.md](SPEC.md)
for project-specific technical contracts before implementing the project.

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

Licensed under the [WTFPL](LICENSE.md).

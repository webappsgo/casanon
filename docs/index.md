# Casanon

Casanon is a self-hosted gateway for Tor and clearnet destinations, with I2P
eepsite hosting. The server includes server-rendered public and administration
pages, health endpoints, OpenAPI discovery, administrator setup, a command-line
client, a managed Tor hidden service, DNS forwarding, and HTTP and SOCKS
proxies. Ordinary DNS names use the operating system's configured resolvers;
`.onion` names use Tor's managed DNSPort, and `.i2p` names use the local I2P
address book. DNS responses are not cached. Aggregate bandwidth enforcement
and several administration workflows remain unfinished. The HTTP forward proxy
and SOCKS listener route clearnet and onion destinations through Tor. Outbound
`.i2p` proxy destinations fail closed; I2P supports eepsite hosting and local
address-book lookups.

## Quick start

Review the published ports and decide whether the public DNS, HTTP proxy, and
SOCKS listeners should accept every source. Then start the Compose deployment:

```bash
docker compose -f docker/docker-compose.yml up -d
```

The web interface is bound to `172.17.0.1:64580` by default. The protocol
listeners are published on their configured ports; empty source allowlists
permit all clients. See [Installation](installation.md) and
[Configuration](configuration.md) before exposing the host to an untrusted
network.

## Features

- DNS forwarding through the system resolver, managed Tor DNSPort, and local
  I2P address book.
- HTTP and SOCKS proxy access to clearnet and `.onion` destinations through
  Tor, with `.i2p` egress rejected.
- Tor hidden-service hosting and optional I2P eepsite hosting.
- Server-rendered public pages, administrator controls, health and metrics
  endpoints, and the `casanon-cli` client.

## Documentation

- [Installation](installation.md)
- [Configuration](configuration.md)
- [API](api.md)
- [CLI](cli.md)
- [Administration](admin.md)
- [Security](security.md)
- [Privacy and consent](privacy-consent.md)
- [Integrations](integrations.md)
- [Development](development.md)
- [Translating](translating.md)

## Links

- [Source repository](https://github.com/webappsgo/casanon)
- [MIT License](https://github.com/webappsgo/casanon/blob/main/LICENSE.md)
- API routes: `/server/docs/swagger` and `/server/docs/graphql` (available on a
  running Casanon server)

## Runtime pages

When running locally, public pages are `/`, `/server/about`, `/server/privacy`,
`/server/terms`, `/server/help`, and `/server/preferences`. Guest preference
export and import are available at `/server/preferences/sync`; consent is not
included in portable preference links. Health is available at
`/server/healthz`, and API documentation is at `/server/docs/swagger` and
`/server/docs/graphql`. `/robots.txt` and `/sitemap.xml` expose generated
crawler metadata for public pages. AI discovery is available at
`/.well-known/llms.txt` and `/llms.txt`; authenticated API tools are available
through the MCP endpoint at `/mcp`. The RFC 9116 security contact file is
available at `/.well-known/security.txt`.

The homepage sections follow the product facts in `IDEA.md`. The public About,
Privacy, Terms, and Help pages describe the product and current web behavior.
The managed Tor hidden service starts when `tor.enabled` is true and a Tor
binary is available. Clearnet DNS-over-HTTPS uses the host's configured DNS
servers; UDP/TCP listeners use port 53 by default, and DoT uses port 853 when a
valid certificate is available. HTTPS can use a configured certificate or
Let's Encrypt with HTTP-01, TLS-ALPN-01, or DNS-01 challenges and scheduled
renewal. If TLS terminates at a trusted reverse proxy, serve `/dns-query`
through that proxy. Ordinary DNS queries use the
operating system's configured DNS servers, with no separate application
upstream setting. `.onion` lookups use the managed Tor DNSPort and `.i2p`
lookups use the local I2P SAM address book. Unknown overlay names return
NXDOMAIN and unavailable overlay resolvers return SERVFAIL. A successful I2P
address-book lookup confirms the destination name, but DNS has no IP address
to return, so A and AAAA queries return NOERROR with an empty answer section
(NODATA). The HTTP proxy on
port 3128 and SOCKS5 listener on port 9050 route clearnet and onion
destinations through Tor. Outbound `.i2p` destinations fail closed because
I2P does not provide outbound proxying.
The Privacy page displays operator-configured retention, sharing, sale, and
third-party service statements. Review [Privacy and consent](privacy-consent.md)
for the controls available and the limits of those statements.

## License

Casanon is distributed under the [MIT License](https://github.com/webappsgo/casanon/blob/main/LICENSE.md).

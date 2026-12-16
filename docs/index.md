# Casanon

Casanon is a self-hosted gateway for Tor and clearnet destinations, with I2P
eepsite hosting. The current server includes server-rendered home, about,
privacy, terms, help, and
preferences pages, health endpoints, OpenAPI discovery, initial administrator
setup, a command-line health client, an optional managed Tor hidden service, and
clearnet DNS forwarding through the system resolver over UDP, TCP, DNS-over-TLS
when a valid certificate is available, and the `/dns-query` DoH endpoint.
Overlay DNS now uses managed Tor DNSPort and the I2P SAM address book; DNS
cache and full RFC conformance coverage remain unfinished. Aggregate bandwidth
enforcement and many administration workflows remain unfinished. The HTTP
forward proxy and SOCKS listeners route clearnet and onion destinations
through Tor. Outbound `.i2p` proxy destinations are unsupported and fail
closed; I2P supports eepsite hosting and local address-book DNS lookups.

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
valid certificate is available. HTTPS can use a configured certificate; ACME
issuance and renewal remain unfinished. If TLS terminates at a trusted reverse
proxy, serve `/dns-query` through that proxy. Ordinary DNS queries use the
operating system's configured DNS servers, with no separate application
upstream setting. `.onion` lookups use the managed Tor DNSPort and `.i2p`
lookups use the local I2P SAM address book. Unknown overlay names return
NXDOMAIN and unavailable overlay resolvers return SERVFAIL; known I2P
destinations do not produce synthetic A or AAAA records. The HTTP proxy on
port 3128 and SOCKS5 listener on port 9050 route clearnet and onion
destinations through Tor. Outbound `.i2p` destinations fail closed because
I2P does not provide outbound proxying.
The Privacy page displays operator-configured retention, sharing, sale, and
third-party service statements. Review [Privacy and consent](privacy-consent.md)
for the controls available and the limits of those statements.

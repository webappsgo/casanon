# Casanon

Casanon is a self-hosted gateway for Tor, I2P, and clearnet destinations. The
current server includes server-rendered home, about, privacy, terms, help, and
preferences pages, health endpoints, OpenAPI discovery, initial administrator
setup, a command-line health client, and an optional managed Tor hidden
service. Public DNS, HTTP proxy, SOCKS, I2P, and the remaining administration
workflows described in the product specification are not yet available for
production use.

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
through the MCP endpoint at `/mcp`.

The homepage sections follow the product facts in `IDEA.md`. The public About,
Privacy, Terms, and Help pages describe the product and current web behavior.
The managed Tor hidden service starts when `tor.enabled` is true and a Tor
binary is available. DNS, HTTP proxy, SOCKS, and I2P runtime services are not
available in this build. The Privacy page does not yet load deployment-specific retention,
sharing, or sale settings, so it is not a complete instance privacy notice.

# Integrations

The current implementation exposes health, OpenAPI, GraphQL prototype, and
autodiscovery routes. Autodiscovery currently returns the project name and
version; overlay URLs are empty because Tor and I2P runtime managers are not
implemented.

External identity, webhooks, agents, federation, native-app associations, and
the `/.well-known/` namespace are not implemented. The DNS-over-HTTPS route is
also not implemented yet.

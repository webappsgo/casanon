## Project description

Casanon is a publicly reachable, self-hosted anonymity gateway. It gives
clients DNS, HTTP proxy, and SOCKS access to Tor, I2P, and clearnet destinations,
with clearnet traffic routed through Tor. Operators can run Tor client,
bridge, relay, and exit-relay roles concurrently and set one shared bandwidth
cap across the gateway's services. The public web UI includes an authenticated
administration area for configuring and monitoring the server.

## Project variables

project_name: casanon
project_org: webappsgo
internal_name: casanon
internal_org: webappsgo
app_name: Casanon

## Business logic

### Product scope & non-goals

The public gateway includes these services:

- A general Tor client role that connects to Tor and provides SOCKS access.
- Independent Tor bridge, relay, and exit-relay roles. All four Tor roles can
  operate concurrently. Each role has its own configuration and persistent
  identity/state, can be enabled or disabled independently, and has distinct
  ports and a role-specific bandwidth setting.
- I2P connectivity for I2P destinations and an I2P eepsite when enabled.
- A built-in DNS resolver available over UDP/TCP on port 53, DNS-over-TLS on
  port 853, and DNS-over-HTTPS through the public HTTPS web endpoint. It
  resolves ordinary names and routes `.onion` and `.i2p` lookups to their
  corresponding overlay networks.
- An HTTP forward proxy on port 3128 and a SOCKS5 proxy on port 9050 for
  client traffic. Both can route to Tor and I2P; clearnet destinations go
  through Tor rather than directly from the server.
- A single aggregate bandwidth cap shared by Tor roles, I2P, DNS, HTTP proxy,
  and SOCKS traffic. The cap counts combined incoming and outgoing transfer;
  per-role limits apply within that shared capacity, and no service bypasses
  the aggregate cap.
- A publicly reachable web UI, including a protected administration area, and
  a companion command-line client.
- Operator tools for health, metrics, backups, notifications, and updates.

The product's primary user is an operator providing an anonymity gateway and
the people connecting to its public services. Each Tor role is independent, so
the operator can combine client access, bridge operation, relaying, and exit
relaying on one server while controlling their shared transfer budget.

The product does not provide a general-purpose I2P router relay. Freenet/
Hyphanet, authoritative DNS hosting, WireGuard VPN service, and user website
hosting appeared in an older project specification but are not included in the
current product scope.

### Client routing

The HTTP proxy and SOCKS service select the egress network by destination:

- `.onion` destinations use Tor.
- `.i2p` destinations use I2P directly.
- Clearnet destinations use Tor, never a direct clearnet connection from the
  server.

Ingress and egress are independent. For example, a request received over I2P
for a clearnet destination leaves through Tor; a request received over Tor for
an `.i2p` destination leaves through I2P. Using the proxy hides the client's
network address from the destination, but a client connecting directly to the
public gateway is still visible to the gateway operator.

DNS resolves names but does not itself proxy application traffic. Clients that
need Tor-routed clearnet access or I2P access must send that traffic through
the HTTP proxy or SOCKS service.

The product's primary user is the server operator. Regular end-user accounts,
organizations, and user-owned custom domains are optional capabilities and are
not active unless the project explicitly activates their AI.md parts in
SPEC.md. No such activation is currently recorded.

### Roles & permissions

- **Public client:** Can reach the public web UI and, by default, the DNS,
  HTTP proxy, SOCKS, and enabled Tor/I2P service listeners from any IPv4 or
  IPv6 source address. The operator can restrict source address ranges for
  DNS, HTTP proxy, and SOCKS access.
- **Unauthenticated web visitor:** Can use public pages and health information.
  The admin area is also network-reachable, but its functions require the
  authentication defined by AI.md.
- **Primary Admin:** The first server administrator created during setup. This
  account administers the application and cannot be deleted, preventing loss
  of administrative access.
- **Additional Server Admin:** An administrator who can manage the application
  according to the admin permissions defined by AI.md. Server Admins are
  application administrators, not privileged operating-system users.
- **Agent:** An optional remote management or monitoring process, using its
  own scoped credentials if the project selects the agent capability.
- **Regular User:** Not part of the active product scope unless PART 34 is
  explicitly activated in SPEC.md. Organizations and custom domains likewise
  require their respective SPEC.md activations.

### Data model & sensitivity

Casanon handles administrator accounts and setup credentials, application
settings, audit events, and credentials used by the companion client and
optional agent. It also handles separate configuration and persistent identity
material for each Tor role, I2P identity and service state, DNS lookup and
cache data, proxy and DNS access-control ranges, aggregate bandwidth counters,
backups, update metadata, health, and metrics data.

Administrator credentials, one-time setup credentials, client and agent
tokens, Tor and I2P private identity material, and backups containing these
values are highly sensitive. Proxy and DNS source addresses, lookup data,
bandwidth counters, logs, and metrics may reveal client activity or operational
details. Public health and service responses must not disclose secrets or
private administration data.

### Trust boundaries & external services

- The server operator controls the host, decides which integrations to enable,
  and is trusted to administer the instance.
- Server Admins are trusted to change application settings and manage the
  instance. The Primary Admin has the additional invariant that the account
  cannot be deleted.
- Unauthenticated web visitors and API callers are untrusted, including
  visitors arriving over Tor or I2P.
- Public DNS, HTTP proxy, and SOCKS clients are untrusted by default. Their
  requests can target hostile, abusive, or resource-intensive destinations.
- Tor and I2P peers and networks are external and untrusted. They can be
  unavailable, slow, or carry hostile traffic. Tor bridge, relay, and exit
  peers are outside the operator's control.
- Tor, I2P, DNS upstreams, and any configured reverse proxy are external
  dependencies outside the application's trust boundary. An unavailable
  overlay provider makes destinations on that overlay unavailable; it must not
  cause traffic to fall back to direct clearnet routing.
- Optional remote agents are separate clients with scoped access and may
  operate on remote machines. They are not trusted with broader permissions
  than their issued credentials allow.

### Threat model & abuse cases

Primary assets are administrator access, setup credentials, client and agent
tokens, Tor role identities and configuration, I2P identity, DNS and proxy
service integrity, the shared bandwidth budget, backups, and operational
information that could expose the host or its clients.

Untrusted inputs include login and setup attempts, public DNS queries, HTTP and
SOCKS proxy requests, client-supplied values, requests arriving through
overlay networks, and data from external providers. The operator and the
server's administrative boundary are trusted; public clients, overlay peers,
and external services are not.

Relevant attacker goals and abuse cases include:

- Stealing or guessing credentials, abusing setup access, or taking over an
  administrator or client session.
- Using a client or agent token beyond its intended scope, or gaining server
  administration through an authorization error.
- Abusing a public HTTP or SOCKS proxy, DNS resolver, Tor exit, or relay to
  attack third parties, reach prohibited destinations, or exhaust bandwidth
  and server resources.
- Using crafted DNS requests or proxy destinations for spoofing, DNS abuse,
  SSRF, private-network access, or traffic leaks that expose the client's
  destination requests to clearnet resolvers or direct connections.
- Exhausting the shared bandwidth cap through any combination of Tor, I2P,
  DNS, HTTP proxy, and SOCKS traffic, or bypassing the cap through a fallback
  route.
- Exploiting requests delivered through a public or overlay web endpoint to
  access private services, disclose data, or exhaust server resources.
- Discovering server details, overlay identities, credentials, or operational
  activity through health responses, metrics, logs, or backups.
- Replacing or intercepting update artifacts, or abusing an external provider
  to compromise availability or disclose information.
- Overloading the server or optional overlay provider with excessive requests
  or resource use.

AI.md defines the required implementation defenses for authentication,
authorization, token handling, request validation, logging, networking, and
updates. Product behavior must preserve the boundaries above and must not treat
Tor or I2P connectivity as a trust signal for the caller.

### Security decisions & exceptions

Tor hidden-service support is part of the server's access model when the Tor
provider is available. Publishing its address through discovery is an explicit
operator choice. I2P eepsite activation follows AI.md's runtime policy, and
publishing its address is also an explicit operator choice. These integrations
serve Casanon itself; they do not turn the server into a general-purpose
proxy, relay, or exit node.

No product-specific exception to AI.md's security requirements is recorded.
The data-plane services are intentionally public by default so clients can use
the gateway without prior enrollment. Operators can restrict DNS, HTTP proxy,
and SOCKS clients by source address range. Public reachability does not remove
the admin authentication requirements in AI.md; the admin UI is reachable on
the public listener but administrative functions remain protected. The public
access model serves clients without prior enrollment while giving operators
source-range controls for the DNS and proxy services.

### API routes

No project-defined HTTP API routes beyond the routes defined by AI.md. The
public DNS, DoH, DoT, HTTP proxy, and SOCKS interfaces are protocol services,
not additional HTTP API routes.

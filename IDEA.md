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
  the aggregate cap. The accounting period can be daily, weekly, or monthly;
  monthly is the default and resets on the first day of the month. Operators
  can configure the reset hour and, for weekly or monthly periods, the reset
  weekday or day of the month.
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
current product scope. An optional remote agent capability for management or
monitoring is retained, but is not currently activated. Enabling it requires
the project-specific agent contract described by AI.md.

### Homepage

- **Title:** Gateway access.
- **Description:** A public anonymity gateway for Tor, I2P, and clearnet access.
- **Actions:** None.
- **Sections:**
  - **`gateway-services` — Gateway services:**
    - **`dns` — DNS resolution:** Resolve clearnet names and route `.onion`
      and `.i2p` lookups to their respective networks over UDP/TCP port 53,
      DoT port 853, or DoH at `/dns-query` on public HTTPS.
    - **`http-proxy` — HTTP proxy:** Use port 3128 to route `.onion` through
      Tor, `.i2p` through I2P, and clearnet destinations through Tor.
    - **`socks` — SOCKS5:** Use port 9050 to route `.onion` through Tor,
      `.i2p` through I2P, and clearnet destinations through Tor.
  - **`tor-roles` — Tor roles:**
    - **`tor-client` — Tor client:** Provides the Tor path for the gateway's
      HTTP proxy and SOCKS services.
    - **`bridge` — Bridge:** An independently configurable Tor bridge that
      can operate alongside the other Tor roles.
    - **`relay` — Relay:** An independently configurable Tor relay that can
      operate alongside the other Tor roles.
    - **`exit-relay` — Exit relay:** An independently configurable Tor exit
      relay that can operate alongside the other Tor roles.
  - **`operator-controls` — Operator controls:**
    - **`bandwidth-budget` — Shared bandwidth cap:** Set one aggregate
      transfer cap across Tor, I2P, DNS, HTTP proxy, and SOCKS traffic, with
      daily, weekly, or monthly accounting periods.
    - **`source-ranges` — Client access:** Restrict DNS, HTTP proxy, and SOCKS
      access by source address range; all three are public by default.
  - **`learn-more` — Learn about Casanon:** One linked item, **`about` — About
    the gateway**, with the description “Read about the gateway and how to use
    it,” linking to `/server/about`.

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
- **Agent:** An optional remote management or monitoring process with scoped
  credentials. It is not currently activated; if enabled, its purpose,
  communication direction, listeners, privileges, and placement must be
  defined in this specification as required by AI.md.
- **Regular User:** Not part of the active product scope unless PART 34 is
  explicitly activated in SPEC.md. Organizations and custom domains likewise
  require their respective SPEC.md activations.

### Data model & sensitivity

Casanon handles administrator accounts and setup credentials, application
settings, audit events, and credentials used by the companion client. It also
handles separate configuration and persistent identity material for each Tor
role, I2P identity and service state, DNS lookup and cache data, proxy and DNS
access-control ranges, aggregate bandwidth counters, backups, update
metadata, health, metrics data, and (if the optional agent capability is
activated) scoped agent credentials and reports.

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
- If activated, remote agents are separate clients with scoped access and may
  operate on remote machines. They are not trusted with broader permissions
  than their issued credentials allow.

### Threat model & abuse cases

Primary assets are administrator access, setup credentials, client tokens, Tor
role identities and configuration, I2P identity, DNS and proxy service
integrity, the shared bandwidth budget, backups, and operational information
that could expose the host or its clients. If activated, scoped agent tokens
and reports are also protected assets.

Untrusted inputs include login and setup attempts, public DNS queries, HTTP and
SOCKS proxy requests, client-supplied values, requests arriving through
overlay networks, and data from external providers. The operator and the
server's administrative boundary are trusted; public clients, overlay peers,
and external services are not.

Relevant attacker goals and abuse cases include:

- Stealing or guessing credentials, abusing setup access, or taking over an
  administrator or client session.
- Using a client or (if activated) agent token beyond its intended scope, or
  gaining server administration through an authorization error.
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

The Tor hidden service and I2P eepsite provide overlay access to Casanon's web
application under the activation and publication rules in AI.md PART 32. The
separate gateway services intentionally provide public DNS, HTTP/SOCKS proxy,
Tor bridge, relay, and exit-relay access so clients can use them without prior
enrollment. Operators may restrict DNS and proxy clients by source address
range. Public proxy access hides a directly connected client's address from
the destination, but not from the Casanon operator. Admin routes remain
publicly reachable and require the authentication defined by AI.md PART 17.

### API routes

| Method | Path | Auth | Purpose | Request / response |
|--------|------|------|---------|--------------------|
| GET, POST | `/dns-query` | No user authentication; DNS source-range restrictions apply when configured | Resolve DNS questions over HTTPS using RFC 8484 | GET accepts an encoded DNS message in the `dns` query parameter; POST accepts a DNS message body. Both return a DNS message response. |

Other HTTP API routes are defined by AI.md.

### Page routes

| Method | Path | Page or action | Auth | Purpose | Form fields / paired API route |
|--------|------|---------------|------|---------|--------------------------------|
| GET | `/server/about` | About the gateway | None | Explain the gateway and its privacy model | N/A |
| POST | `/server/administration/security/locked-accounts/{kind}/{id}/unlock` | Unlock a locked administrator account | Administrator session and CSRF token | Release the selected soft, hard, or permanent administrator lock and record the security audit event | `csrf`, `kind`, `id`; no separate public API route |

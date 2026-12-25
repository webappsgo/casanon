## Project description

Casanon is a self-hosted application with a Tor hidden service and an optional
I2P eepsite for inbound access. It also provides DNS, HTTP proxy, and SOCKS
gateway services. Tor relay and exit node functionality are outside its
scope. The public web UI includes an authenticated administration area for
configuring and monitoring the server.

## Project variables

project_name: casanon
project_org: webappsgo
internal_name: casanon
internal_org: webappsgo
app_name: Casanon

## Business logic

### Product scope & non-goals

The public gateway includes these services:

- A managed Tor process for the hidden service and Tor-routed outbound
  connections required by the gateway. It does not run as a Tor relay or exit
  node.
- I2P eepsite hosting and local address-book DNS lookup when enabled.
- A built-in DNS resolver available over UDP/TCP on port 53, DNS-over-TLS on
  port 853, and DNS-over-HTTPS through the public HTTPS web endpoint. It
  resolves ordinary names through the system resolver and routes `.onion` and
  `.i2p` lookups only to their corresponding overlay resolvers. Unknown
  overlay names return NXDOMAIN; an unavailable overlay resolver returns
  SERVFAIL. A known I2P destination returns NOERROR with no address records,
  because an I2P destination is not an IP address. DNS wire behavior follows
  RFC 1034, RFC 1035, RFC 2181 and RFC 6891; DNS-over-TLS follows RFC 7858,
  DNS-over-HTTPS follows RFC 8484, and `.onion` handling follows RFC 7686.
- An HTTP forward proxy on port 3128 and a SOCKS5 proxy on port 9050 for
  client traffic. Both route `.onion` and clearnet destinations through Tor;
  outbound `.i2p` destinations fail closed.
- A single aggregate bandwidth cap shared by Tor, I2P, DNS, HTTP proxy, and
  SOCKS traffic. The cap counts combined incoming and outgoing transfer, and no service bypasses
  the aggregate cap. The accounting period can be daily, weekly, or monthly;
  monthly is the default. The cap defaults to 1 TB per month and resets on the
  first day of the month at 00:00 server time. Operators can configure the
  amount, the period, the reset hour and, for weekly or monthly periods, the
  reset weekday or day of the month:

  | Key | Default | Values |
  |-----|---------|--------|
  | `bandwidth.limit` | `1t` | A whole number with an optional unit: `m` or `mb`, `g` or `gb`, `t` or `tb`, in either case (`100m`, `2g`, `1t`). No unit means GB. 1 GB is 1024³ bytes. `0` means no cap |
  | `bandwidth.period` | `monthly` | `daily`, `weekly` or `monthly` |
  | `bandwidth.reset_hour` | `0` | 0 to 23, server time |
  | `bandwidth.reset_weekday` | `monday` | A weekday name, short or long, in either case; used by `weekly` |
  | `bandwidth.reset_day` | `1` | 1 to 31; used by `monthly`; a day the month does not have means its last day |
- A publicly reachable web UI, including a protected administration area, and
  a companion command-line client.
- Operator tools for health, metrics, backups, notifications, and updates.

The product's primary user is an operator running the application and the
people connecting to its public services. Operators can configure the
application's gateway services and shared transfer budget.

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
    - **`http-proxy` — HTTP proxy:** Use port 3128 to route `.onion` and
      clearnet destinations through Tor; `.i2p` destinations fail closed.
    - **`socks` — SOCKS5:** Use port 9050 to route `.onion` and clearnet
      destinations through Tor; `.i2p` destinations fail closed.
  - **`tor` — Tor connectivity:** Provides the hidden service and Tor-routed
    outbound connections required by the gateway.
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
- `.i2p` destinations fail closed; I2P is not an outbound client route.
- Clearnet destinations use Tor, never a direct clearnet connection from the
  server.

The I2P eepsite serves inbound requests to Casanon. It does not turn the
gateway into an outbound I2P proxy. Using the proxy hides the client's network
address from the destination, but a client connecting directly to the public
gateway is still visible to the gateway operator.

DNS resolves names but does not itself proxy application traffic. Clients that
need Tor-routed clearnet access must send that traffic through the HTTP proxy
or SOCKS service. I2P DNS lookup does not provide I2P application egress.

### Gateway listener configuration

The public gateway listeners are enabled by default and bind all interfaces.
An empty source-range list permits every source; the operator may restrict
each service independently.

| Key | Default | Meaning |
|-----|---------|---------|
| `dns.enabled` | `true` | Enable UDP/TCP DNS on the DNS listener. |
| `dns.address` | `[::]` | Bind address for DNS transports. |
| `dns.port` | `53` | UDP/TCP DNS port. |
| `dns.allowed_sources` | `[]` | Source IPs and CIDRs allowed to use DNS, including DoT and DoH. |
| `http_proxy.enabled` | `true` | Enable the HTTP forward proxy. |
| `http_proxy.address` | `[::]` | Bind address for the HTTP forward proxy. |
| `http_proxy.port` | `3128` | HTTP forward-proxy port. |
| `http_proxy.allowed_sources` | `[]` | Source IPs and CIDRs allowed to use the HTTP proxy. |
| `socks.enabled` | `true` | Enable the SOCKS5 service. |
| `socks.address` | `[::]` | Bind address for SOCKS5. |
| `socks.port` | `9050` | SOCKS5 port. |
| `socks.allowed_sources` | `[]` | Source IPs and CIDRs allowed to use SOCKS5. |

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
  unavailable, slow, or carry hostile traffic.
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
separate gateway services provide public DNS and HTTP/SOCKS proxy access
so clients can use them without prior enrollment. Operators may restrict DNS
and proxy clients by source address range. Public proxy access hides a directly connected client's address from
the destination, but not from the Casanon operator. Admin routes remain
publicly reachable and require the authentication defined by AI.md PART 17.

### API routes

| Method | Path | Auth | Purpose | Request / response |
|--------|------|------|---------|--------------------|
| GET, POST | `/dns-query` | No user authentication; DNS source-range restrictions apply when configured | Resolve DNS questions over HTTPS using RFC 8484 | GET accepts an encoded DNS message in the `dns` query parameter; POST accepts a DNS message body. Both return a DNS message response. |

Other HTTP API routes are defined by AI.md.

### SAML implementation dependency

The SAML 2.0 service-provider adapter uses `github.com/russellhaering/gosaml2`
v0.12.0 from the maintained upstream repository at
https://github.com/russellhaering/gosaml2. The official v0.12.0 release
provides service-provider metadata, authentication requests, ACS response
validation, XML signature verification, and SLO primitives. Its module graph
uses `github.com/russellhaering/goxmldsig` v1.6.1 and contains no
`github.com/crewjam/saml` dependency. This avoids GO-2026-6909, the
crewjam/saml nil-pointer and namespace-blind NameID advisory. The official OSV
query returned no entries for gosaml2 v0.12.0 or goxmldsig v1.6.1 at review
time; the repository's `govulncheck` gate must still confirm the full selected
dependency tree is clean.

### Page routes

| Method | Path | Page or action | Auth | Purpose | Form fields / paired API route |
|--------|------|---------------|------|---------|--------------------------------|
| GET | `/assets/{asset}` | Branding image asset | None | Serve a validated branding image from the data assets directory | N/A |
| GET | `/server/about` | About the gateway | None | Explain the gateway and its privacy model | N/A |
| GET | `/server/administration/branding` | Branding and SEO settings | Administrator session | Edit display name, tagline, metadata, logos, theme and search/social metadata | N/A |
| POST | `/server/administration/branding` | Branding and SEO settings | Administrator session and CSRF protection | Partially save branding and SEO values; optional image uploads are stored in the data assets directory | Branding form fields and optional `logo_file`, `favicon_file`, `og_image_file` parts; paired API route in AI.md PART 17 |
| GET | `/server/administration/pages` | Content pages index | Administrator session | Link to the five standard public-page editors without changing content | N/A |
| GET | `/server/administration/seo` | SEO verification | Administrator session | Manage Google, Bing, Yandex and custom site verification tags | N/A |
| POST | `/server/administration/seo` | SEO verification | Administrator session and CSRF protection | Validate and save the site's verification metadata | `csrf_token`, `verification.google`, `verification.bing`, `verification.yandex`, `verification.custom`; paired API route in AI.md PART 17 Branding |
| POST | `/server/announcements/dismiss` | Dismiss a public announcement | Sessionless, same-origin and CSRF protected | Hide a dismissible announcement for this browser while its configured ID stays unchanged | `csrf_token`, `id`, optional `return_to`; no API route |
| GET | `/server/administration/{admin_username}/profile/security` | Account security | Administrator session | Show the signed-in admin's TOTP, passkey and recovery-key status | N/A |
| GET | `/server/administration/{admin_username}/profile/security/passkey/setup` | Passkey setup | Administrator session | Show the browser passkey enrollment form | N/A |
| POST | `/server/administration/{admin_username}/profile/security/passkey/setup` | Account security | Administrator session and CSRF protection | Reauthenticate and start a five-minute WebAuthn registration challenge | JSON `current_password`; response includes `challenge_id` and WebAuthn creation options |
| POST | `/server/administration/{admin_username}/profile/security/passkey/register` | Account security | Administrator session and CSRF protection | Consume the registration challenge, save the passkey pending recovery-key acknowledgment, and return recovery keys once | JSON `challenge_id`, `credential`, and optional `name` |
| GET | `/server/administration/security/policy` | Disclosure policy | Administrator session | Edit the public disclosure policy Markdown | N/A |
| POST | `/server/administration/security/policy` | Disclosure policy | Administrator session and CSRF protection | Save validated policy Markdown and audit its byte length | `csrf_token`, `policy`; paired API route in AI.md PART 11 |
| POST | `/server/administration/security/policy/reset` | Disclosure policy | Administrator session and CSRF protection | Clear the saved policy and restore the built-in default | `csrf_token`; paired API route in AI.md PART 11 |
| POST | `/server/administration/{admin_username}/profile/password` | Administrator profile | Administrator session and CSRF protection | Change the signed-in admin's password under the active password policy, retain configured history, revoke other sessions, and send the security notification | `csrf_token`, `current_password`, `new_password`, `confirm_password`; paired API route in AI.md PART 17 |
| GET | `/server/administration/{admin_username}/profile/security/totp/setup` | TOTP setup | Administrator session | Start the authenticator enrollment flow | N/A |
| POST | `/server/administration/{admin_username}/profile/security/totp/setup` | TOTP setup | Administrator session and CSRF protection | Verify the current password and show the one-time secret, QR code and verification form | `csrf_token`, `current_password`; paired API route in AI.md PART 17 |
| POST | `/server/administration/{admin_username}/profile/security/totp/verify` | TOTP setup | Administrator session and CSRF protection | Verify the authenticator code and display recovery keys once | `csrf_token`, `code`; paired API route in AI.md PART 17 |
| POST | `/server/administration/{admin_username}/profile/security/recovery-keys/ack` | TOTP setup | Administrator session and CSRF protection | Acknowledge saving the one-time recovery keys and activate TOTP | `csrf_token`, `acknowledgement_id`, `acknowledged`; paired API route in AI.md PART 17 |
| POST | `/server/administration/{admin_username}/profile/security/totp/disable` | Account security | Administrator session and CSRF protection | Disable TOTP after current-password and second-factor verification | `csrf_token`, `current_password`, exactly one of `totp_code` or `recovery_key`; paired API route in AI.md PART 17 |
| POST | `/server/administration/{admin_username}/profile/security/passkey/{id}/rename` | Account security | Administrator session and CSRF protection | Rename one of the signed-in admin's passkeys | `csrf_token`, `name`; paired API route in AI.md PART 17 |
| POST | `/server/administration/{admin_username}/profile/security/passkey/{id}/delete` | Account security | Administrator session and CSRF protection | Revoke one of the signed-in admin's passkeys after current-password verification | `csrf_token`, `current_password`; paired API route in AI.md PART 17 |
| POST | `/server/administration/security/locked-accounts/{kind}/{id}/unlock` | Unlock a locked administrator account | Administrator session and CSRF token | Release the selected soft, hard, or permanent administrator lock and record the security audit event | `csrf_token`, `kind`, `id`; no separate public API route |

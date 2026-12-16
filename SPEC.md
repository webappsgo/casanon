## AI.md exceptions

This project adopts the gateway features below subject to AI.md. Public
Tor relay and exit-node functionality are excluded by AI.md PART 32. I2P is
used for eepsite hosting and local address-book DNS only, as AI.md PART 32.2
requires. The shared transfer ceiling is an operator-set infrastructure
budget, not a paid plan, monetization quota, or per-user feature limit.

## Tor and I2P

- The managed Tor process provides the hidden service and outbound Tor
  connections required by the gateway; it does not run as a relay or exit
  node, as required by AI.md PART 32.1.
- Casanon is not an I2P router relay, and outbound I2P client proxying is not
  supported.
- The public SOCKS listener on port 9050 is Casanon's unified client service,
  not a Tor daemon listener. AI.md's managed Tor process must retain its
  app-scoped listener isolation in accordance with AI.md.

## DNS and proxy routing

- DNS is available on UDP and TCP port 53, DNS-over-TLS on port 853, and
  DNS-over-HTTPS at `/dns-query` on the public HTTPS web endpoint, following
  RFC 8484, including its GET and POST methods and `application/dns-message`
  wire format. GET carries the encoded DNS message in the `dns` query
  parameter; POST carries it in the request body. Successful responses use
  `application/dns-message`. If a trusted reverse proxy terminates TLS, TLS
  and forwarded-header handling follow AI.md.
- The HTTP forward proxy listens on port 3128. The unified SOCKS5 service
  listens on port 9050. Both services route `.onion` and clearnet destinations
  through Tor. `.i2p` destinations fail closed because outbound I2P client
  proxying is not supported. There is no direct-clearnet fallback.
- DNS forwards ordinary clearnet queries to the system-configured resolver.
  `.onion` queries go only to the managed Tor DNSPort, as required by RFC 7686;
  unknown names return NXDOMAIN and an unavailable Tor resolver returns
  SERVFAIL. `.i2p` queries use the local I2P address book through SAM `NAMING
  LOOKUP`, never the system resolver. An unknown I2P name returns NXDOMAIN;
  a known name with no DNS address record returns NOERROR with an empty
  answer; an unavailable SAM/address-book resolver returns SERVFAIL. I2P
  destinations are not IP addresses, so the server does not synthesize A/AAAA
  records. DNS resolution alone does not proxy subsequent application traffic.
- Ingress network and destination egress are independent. Requests received
  over the I2P eepsite are served by Casanon; the server does not proxy those
  requests onward through I2P.
- The public web UI and admin routes use the listener defaults in AI.md.
  Admin routes remain subject to AI.md PART 17 authentication and isolation
  rules; public network reachability does not make admin functions anonymous.

## Public access and bandwidth budget

- Service listeners are public by default on IPv4 and IPv6. By default, DNS,
  HTTP proxy, and SOCKS accept clients from all source address ranges. The
  operator can restrict each of those three services by source address/range.
- A single hard bandwidth cap applies to aggregate incoming and outgoing
  transfer carried by the application’s Tor, I2P, DNS, HTTP proxy, and SOCKS
  services. Traffic must never bypass the
  shared cap by falling back to a direct route. When the cap is exhausted,
  covered traffic is stopped until the next configured accounting period;
  administrative access remains available. The accounting period supports
  daily, weekly, and monthly intervals, with monthly as the default. The
  default monthly reset is on day 1 at 00:00. Operators can configure the
  reset hour (0–23) for any period; weekly periods also have a configurable
  reset weekday, and monthly periods have a configurable reset day of the
  month (1–31). Weekday names may be entered in short or long form,
  case-insensitively. A monthly reset day that does not exist in a given month
  occurs on that month's final day.
- Admin and setup access are publicly reachable according to AI.md's server
  listener behavior, while authentication and setup-token requirements remain
  unchanged.

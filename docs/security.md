# Security

The current server applies bounded HTTP timeouts, a 10 MiB request-body cap,
a CPU-scaled concurrency limit, baseline browser security headers, URL
canonicalization, path traversal rejection, and UUID request IDs. The initial
setup and administrator login use one-time setup credentials, password
hashing, CSRF checks, session cookies, and login throttling. The full
authorization, audit, rate-limit, proxy-isolation, and secret-management
controls required by AI.md are not implemented yet.

Health output is public and contains component states, version/build
information, runtime mode, and aggregate counters. It does not expose client
addresses or filesystem paths. Do not add secrets or diagnostic error details
to public responses.

## Security reporting

The `/.well-known/security.txt` endpoint and coordinated disclosure policy are
not implemented yet. Unknown well-known paths return 404.

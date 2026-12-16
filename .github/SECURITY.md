# Security policy

## Supported versions

Until the first stable release, security fixes are made on `main`. After a
stable release, only the latest stable release receives security fixes.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting as the primary reporting channel:

https://github.com/webappsgo/casanon/security/advisories/new

Do not report vulnerabilities in public issues, discussions, or pull
requests. Mirrors should direct reports to the GitHub origin above.

The canonical `/.well-known/security.txt` endpoint on a running instance
publishes this reporting URL and the instance's disclosure policy URL.

Maintainers will acknowledge a report within 48 hours, assess its impact, and
coordinate a fix and disclosure timeline with the reporter. The target is to
release a critical fix within 14 days when a safe fix can be prepared in that
time. The reporter will be kept informed if investigation or remediation
requires longer.

The application serves `/.well-known/security.txt` with this GitHub private
reporting URL, a request-specific disclosure policy URL, and a renewable
expiry. The instance-specific security pages, contact form, and coordinated
report workflow are not implemented yet.

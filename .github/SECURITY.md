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
coordinate a fix and disclosure timeline with the reporter. Coordinated
disclosure allows up to 90 days from the private report, ending earlier when
a fix is released, as described by the instance security policy. The reporter
will be kept informed if investigation or remediation requires longer.

The application serves `/.well-known/security.txt` with this GitHub private
reporting URL, the instance policy at `/server/security/policy`, the report
form at `/server/contact?security_id=...`, and a renewable expiry. The public
security overview is at `/server/security`.

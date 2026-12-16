# Casanon implementation backlog

## Dependency order

1. Finish configuration, persistence, security, logging, cache and service behavior (AI.md PARTS 2–12 and 24–25).
2. Finish public and administrative pages, authentication, APIs and route contracts (PARTS 13–17, 29, 31).
3. Complete notifications, scheduler, GeoIP, metrics, backup/restore and updates (PARTS 18–23).
4. Complete the Tor roles, I2P, DNS overlays, proxy routing and shared bandwidth enforcement (PART 32 and SPEC.md).
5. Complete the client and activated agent behavior (PART 33).
6. Finish container images and all provider workflows (PARTS 27–28).
7. Complete test tiers, localization, accessibility and operator documentation (PARTS 29–31).
8. Reconcile all requirements and pages, pass final gates, commit, push and verify GitHub CI.

## Remaining work

- Finish AI.md PARTS 2–12 and 24–25: complete the configuration surface and runtime path behavior; database schemas, migrations and cluster behavior; security controls; all required log writers, rotation and retention; cache; verify service lifecycle on every supported manager and platform; and graceful reload. Continue auditing restart-required settings and configuration reload behavior.
- Finish AI.md PARTS 13–17: complete remaining health/version/API contracts and the required admin page/action registry. Overlay health maps enabled Tor/I2P lifecycle states to `ok`/`degraded` checks and omits disabled checks. The `updates`, `network/geoip`, `security/auth`, and `security/firewall` sections still reach generic unavailable-workflow pages. Administrators now has its own page, invite lifecycle, account management actions and API; Notifications edits global email policy, but delivery history and per-admin preferences remain unfinished; Backup has a dedicated page and API. Complete remaining branding, URL, privacy, security, account, content-page and profile workflows, API route coverage, and the required interactive documentation/text-browser fallbacks.
- Finish AI.md PARTS 18–23: wire notification delivery and preferences, failure alerts, remaining scheduled handlers and history pruning, GeoIP datasets and policy controls, complete metrics and Loki delivery/dashboard, and full backup/restore and update operations.
- Finish AI.md PART 32 and SPEC.md: complete remaining I2P lifecycle edge cases; overlay DNS resolver adapters and cache; independent Tor client, bridge, relay and exit roles; runtime config reload and identity operations; verify outbound routing across all gateway services; and aggregate ingress/egress bandwidth accounting with the specified reset periods. Preserve fail-closed routing with no direct-clearnet fallback. Ordinary DNS queries use the system resolver. The HTTP and SOCKS proxies now route `.i2p` destinations through the active SAM session as required by SPEC.md.
- Finish AI.md PART 33: `src/client/main.go` currently implements only the `health` command, with basic CLI config, server/token resolution, `table`/`json`/`plain` output and shell completion generation. Add the required full command coverage, interactive login and credential lifecycle, terminal interface, server-command parity, discovery/failover, and self-update. Complete the output/color/emoji rules across every binary.
- Finish AI.md PARTS 27–28: verify all-in-one PostgreSQL/Valkey integration and readiness health checks; complete and validate GitHub, Gitea, Forgejo, GitLab and Jenkins workflows, release gates, image behavior and security policy. Provider execution and standard/devel/AIO image contracts still need final verification.
- Finish AI.md PART 29: add the three-way route/page contract check against AI.md, IDEA.md and registrations; assert endpoint status/body/auth and page actions rather than only avoiding 404/405; complete overlay and workflow integration coverage and required Incus/browser tiers. Run the final test and cross-platform build gates after remaining implementation.
- Finish AI.md PARTS 30–31: complete and verify operational documentation for actual configuration keys, precedence, empty values, cluster behavior, upgrades and all API endpoints; complete localization, translation parity, localized server pages and CLI output, theme coverage, accessibility, responsiveness and page-level verification. Keep docs current as implementation changes.
- Complete the exhaustive current-spec review and final checkpoint. Remove task-generated temporary artifacts, update records to contain only unfinished work, commit and push from `main` through `gitcommit`, then inspect and resolve GitHub CI.

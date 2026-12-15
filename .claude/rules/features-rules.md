# Feature Rules (PART 18–23)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never replace the built-in scheduler with cron or an external scheduler.
- Never omit required backup, update, notification, GeoIP, or metrics behavior.
- Never expose credentials or sensitive operational data through these features.

## CRITICAL - ALWAYS DO

- Implement each feature and its settings, APIs, pages, tests, and docs as specified.
- For complete details, see AI.md PART 18–23.

## Key Rules

- Keep cluster-aware scheduling and observability semantics consistent across nodes.

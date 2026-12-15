# Configuration Rules (PART 5, 6, 12)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never commit generated runtime configuration or credentials.
- Never invent configuration keys or change their specified names and semantics.
- Never expose secret values in logs, API responses, or rendered pages.

## CRITICAL - ALWAYS DO

- Use the specified YAML configuration and secret-file behavior.
- Validate all configuration and report invalid values as AI.md specifies.
- Apply the required application modes and live-reload/restart rules.

## Key Rules

- For complete details, see AI.md PART 5, 6, 12.

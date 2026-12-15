# API Rules (PART 13, 14, 15)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never invent or retain non-canonical API routes or compatibility aliases.
- Never expose protected or machine-only endpoints without their required auth.
- Never bypass the specified TLS and certificate validation behavior.

## CRITICAL - ALWAYS DO

- Register routes from the authoritative registry and keep route inventories current.
- Implement health, versioning, response, and TLS contracts as specified.
- For complete details, see AI.md PART 13, 14, 15.

## Key Rules

- Keep API documentation generated from the same route definitions as the router.

# Backend Rules (PART 9, 10, 11, 32)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never store new passwords in plaintext or use bcrypt for new password hashes.
- Never bypass database, audit, token, or authorization contracts.
- Never permit proxied clearnet traffic to fall back to a direct route.

## CRITICAL - ALWAYS DO

- Use approved libraries, parameterized queries, and the exact schema contracts.
- Apply the specified security, logging, and error-handling rules.
- Implement Tor and I2P requirements together with the project exceptions in SPEC.md.

## Key Rules

- For complete details, see AI.md PART 9, 10, 11, 32.

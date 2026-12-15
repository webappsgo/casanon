# Makefile Rules (PART 26)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never run project toolchains on the host or invoke Makefile targets from CI.
- Never write generated build, test, or coverage output into the checkout.

## CRITICAL - ALWAYS DO

- Provide the required targets and Docker invocation patterns.
- Reuse the project-scoped Go caches and temp paths.
- For complete details, see AI.md PART 26.

## Key Rules

- Use absolute project paths and preserve required multi-platform targets.

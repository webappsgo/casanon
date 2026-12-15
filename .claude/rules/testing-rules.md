# Testing Rules (PART 29, 30, 31)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never build, test, lint, or run a Go binary directly on the host.
- Never write test output, coverage, or runtime data into the repository.
- Never leave server pages or documentation untranslated/inaccessible where required.

## CRITICAL - ALWAYS DO

- Test every behavior in the prescribed toolchain container and integration environment.
- Maintain the ReadTheDocs content, localization, and accessibility requirements.
- For complete details, see AI.md PART 29, 30, 31.

## Key Rules

- Run the complete required verification matrix before completion.

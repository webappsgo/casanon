# CI/CD Rules (PART 28)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never install toolchains inline in workflow steps or use unpinned actions.
- Never use Makefile targets in CI or Dependabot.
- Never leave a pushed CI failure unresolved.

## CRITICAL - ALWAYS DO

- Provide the required provider workflows and security, build, test, and release gates.
- Verify the actual provider run after every push.
- For complete details, see AI.md PART 28.

## Key Rules

- The project remote is GitHub; use GitHub-specific conventions where applicable.

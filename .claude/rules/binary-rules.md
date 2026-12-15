# Binary Rules (PART 7, 8, 33)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never enable CGO or run built binaries directly on the host.
- Never omit the required companion client binary.
- Never implement CLI behavior that conflicts with the specified exit codes or output.

## CRITICAL - ALWAYS DO

- Build the server and client for every required target platform in Docker.
- Implement the complete server CLI and required client command surface.
- For complete details, see AI.md PART 7, 8, 33.

## Key Rules

- The server binary is `casanon`; the client binary is `casanon-cli`.

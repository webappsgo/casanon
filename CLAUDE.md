# Project SPEC

Project: casanon
Role: Efficient loader for AI.md

⚠️ **THIS FILE IS AUTO-LOADED EVERY CONVERSATION. FOLLOW IT EXACTLY.** ⚠️

## First Turn

- Read the `.claude/rules/*.md` files relevant to the current task.
- `AI.md` is the read-only source of implementation requirements.
- `IDEA.md` defines product behavior; `SPEC.md` contains project exceptions.
- Read the applicable AI.md PART and follow every cross-reference before editing.
- Check `TODO.AI.md` for unfinished implementation work.
- Never guess about product behavior; ask when the authoritative files are silent or conflict.
- Keep server-rendered pages, APIs, CLI behavior, tests, and documentation aligned.
- Use `TODO.AI.md` for unfinished Casanon work and the parent `TODO.SERVER.md` only for AI.md defects.
- The required server binary is `casanon`; the companion client is `casanon-cli`.
- Source belongs in `src/`; Docker files belong in `docker/`.
- Build, test, and run Go binaries only in Docker or the specified VM/container environment.
- Use `gitcommit --dir /root/Projects/github/webappsgo/casanon all` for the required commit and push workflow.

## Full References

- AI behavior and project structure: `AI.md` PARTS 0–4.
- Configuration, binaries, APIs, pages, services, and product behavior: the applicable PARTs in `AI.md`.
- Product behavior and variables: `IDEA.md`.
- Project-specific exceptions: `SPEC.md`.

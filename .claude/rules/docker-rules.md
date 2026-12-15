# Docker Rules (PART 27)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never place Dockerfiles at the repository root.
- Never include secrets or generated runtime data in images.
- Never run the service as root when the spec requires an unprivileged runtime.

## CRITICAL - ALWAYS DO

- Provide the required standard, development, and all-in-one images and Compose files.
- Follow image, label, entrypoint, healthcheck, and rootfs overlay rules.
- For complete details, see AI.md PART 27.

## Key Rules

- Keep image build and runtime responsibilities separate.

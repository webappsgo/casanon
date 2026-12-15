# Frontend Rules (PART 16, 17)

⚠️ **These rules are NON-NEGOTIABLE. Violations are bugs.** ⚠️

## CRITICAL - NEVER DO

- Never replace server-rendered Go templates with a client-side application.
- Never add JavaScript for behavior native HTML or CSS can provide.
- Never publish admin data or actions without the prescribed authentication and CSRF protection.

## CRITICAL - ALWAYS DO

- Build every required server page, paired route, and admin control.
- Support responsive layouts, accessibility, themes, and no-JavaScript operation.
- Keep page content and navigation in sync with the APIs and documentation.
- For complete details, see AI.md PART 16, 17.

## Key Rules

- Use shared design tokens and the page/route registries.

# Privacy and cookie consent

Casanon displays a server-rendered consent banner on public pages until a
visitor chooses **I Agree** or **Decline**. The choice is submitted with a
same-origin POST protected by a short-lived CSRF token. The server accepts
only the local public page paths as redirect targets.

The `cookie_consent` cookie contains URL-escaped JSON and lasts one year.
Both choices retain the essential category. **I Agree** also enables the
preferences and analytics categories; **Decline** leaves those categories
unaccepted. The preferences page exposes preference and analytics category
toggles. The privacy page provides the same no-JavaScript consent save
fallback used by its banner link. Theme and English language preferences are
stored only after preference consent. Saving the preferences form writes the
selected categories, and Reset expires theme, language, consent, CCPA, and
build-stamp cookies and clears local storage.

The sync page at `/server/preferences/sync` exports the current theme and
language as a link and a short code. It accepts a pasted link, query string, or
short code. Consent, CCPA state, build stamps, and credentials are excluded;
each device must independently accept preference cookies before an import can
write them. The corresponding guest API routes are documented in [API](api.md).

The banner currently uses built-in English text and fixed policy links. Only
English is supported. Configurable banner settings, deployment facts, the
consent API mirror, and analytics integration described by AI.md are not
implemented yet. The privacy page gives general information about data handled
by the product, but does not load this instance's configured retention,
sharing, or sale settings. Operators should not present this build as a
complete instance privacy notice.

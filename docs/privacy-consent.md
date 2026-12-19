# Privacy and cookie consent

Casanon displays a server-rendered consent banner on public pages until a
visitor chooses **I Agree** or **Decline**. The choice is submitted with a
same-origin POST protected by a signed `csrf_token` cookie/form pair. The
server accepts only the local public page paths as redirect targets.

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

The consent banner uses the configured policy text, policy URL, policy
version, button labels, banner messages, and preference controls. Operators
can edit those values on `/server/administration/privacy`; the Bearer-token
API is `GET` and `PATCH /api/v1/server/administration/privacy`. Public fixed-page
copy, shared shells, preference screens, and selected administration pages use
the six embedded locales. Other server-rendered administration pages and some
consent, account, and error text remain English.

Analytics is optional and disabled until configured on
`/server/administration/tracking`. Supported providers include Google
Analytics, Matomo/Piwik, Open Web Analytics, Fathom, Plausible, Umami, Simple
Analytics, and Cloudflare Web Analytics. Provider scripts and the Simple
Analytics no-JavaScript pixel are rendered only when the visitor has granted
analytics consent under the current policy version. They are omitted for Tor
and I2P requests. When enabled, the visitor's browser contacts the selected
provider directly, which can receive the visitor's IP address and analytics
events; operators should list configured providers and data sharing in their
privacy policy. Self-hosted provider URLs must use HTTPS, and the admin
connection check blocks private or local network destinations and redirects.

The privacy page reads the configured sale/sharing flag, sharing conditions,
retention text, export/deletion availability, and third-party service list.
Those entries describe operator-supplied policy; the page does not implement
account export or deletion workflows. The admin page also manages retention
and third-party policy text. The setting `privacy.data.sold` defaults to
`false`; when enabled, the privacy page and preference form expose a **Do Not
Sell My Personal Information** control. Its opt-out is stored in the
`ccpa_opt_out` browser cookie. A request carrying `Sec-GPC: 1` is treated as
an opt-out and limits optional preference and analytics cookie consent on
that device. The opt-out form posts to `/server/ccpa` with CSRF protection.

The privacy page reports configured facts, but it cannot verify that the
operator's description matches the deployment's actual data handling. The
operator remains responsible for reviewing the text and keeping it accurate.

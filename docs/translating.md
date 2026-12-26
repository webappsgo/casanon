# Translating Casanon

## Current status

The server embeds English, Spanish, French, German, Italian, and Arabic locale
catalogs. The `src/common/i18n` registry is the source for codes, names,
directions, and CLDR plural categories; tests require its entries, locale
metadata, embedded files, and default enabled set to agree. Keys and
placeholders are also checked for parity. The
catalogs localize shared public and administrator shells, public fixed-page
copy, preferences, login and consent copy, the MCP and GraphQL guides, and
selected admin pages including Firewall, I2P, metrics, logs, profile, and API
tokens. Other admin pages, some account/error copy, API messages, and CLI output
remain English. The language preference form lists all six shipped locales by
native name and includes an Automatic option showing the detected language. Every
registered fixed server page is checked in all six locales for its negotiated
`lang`, text direction, labelled controls, CSRF fields, and accessible card
structure. Text direction comes from locale metadata, so Arabic pages render
with right-to-left direction.
The translation contract below describes the required complete coverage; the
implementation does not yet satisfy it.

## Workflow

English strings in `src/common/i18n/locales/en.json` are the source.
Translators never edit that file. Update an existing language by editing only
its locale file at `src/common/i18n/locales/{lang}.json`. To add a language,
submit its locale file together with its registry entry (native name, text
direction, and CLDR plural categories) and documentation update. The
`i18n.available_languages` default is derived from that registry; configured
lists retain all six required languages. Open a pull
request or send the file to the maintainer.

An AI assistant drafts translations for languages it can translate reliably;
human translators refine the wording at any time. Low-resource languages wait
for a reliable human translation instead of shipping guesses. Human
translators may add their name or handle to that locale's
`meta.translators`. At merge, the maintainer updates the credits below and the
README language list. There are no AI credits in locale files or documentation.

Keep UTF-8 JSON structure and key order identical to English, with two-space
indentation, no comments, and no trailing commas. Never translate or rename
keys. Translate complete phrases rather than joining fragments. Preserve
every `{placeholder}` exactly, including braces and spelling; its position
may change to fit the language. Provide all CLDR plural categories required
for the language. Locale validation runs in the Docker Go test suite and
checks key parity, placeholders, empty values, and plural categories.

The required baseline languages are English (`en`), Spanish (`es`), French
(`fr`), Arabic (`ar`), German (`de`), and Italian (`it`). English uses `one`
and `other`; Spanish and German use `one` and `other`; French uses `one` and
`other` (including zero); Arabic uses `zero`, `one`, `two`, `few`, `many`, and
`other`; Italian uses `one`, `many`, and `other`. A language is supported only
when its complete locale file is embedded and registered. The README language
list and count must match the shipped files; never claim a language that is
not included in the binary.

Use a consistent, formal register and concise, neutral wording. Preserve
product and brand names, protocol names, code, file names, configuration keys,
URLs, and literal values operators type (such as `dark` and `auto`). Keep
the headings and instructions in `llms.txt` in English; its resolved branding
strings can follow the request language. Also keep the required attribution
text, last-resort error page, and first-use service-worker fallback in English.
The service-worker fallback is replaced after the first translated page load.
Follow the language's punctuation and typography rules, including French
nonbreaking spaces before `: ; ! ?`. Locale-aware number, percentage, and
currency formatting comes from the application; date and time layouts are
defined by each locale.

Before requesting review, check the translation against this guide and the
glossary below. Reviewers run the test suite, check placeholder and plural
parity, and inspect the UI at 320, 768, and 1280 pixels. Confirm that long
labels do not clip or overflow. For right-to-left languages, also verify that
the layout is mirrored and directional icons are correct. Native-speaker
review is welcome but is not required to merge.

Arabic uses right-to-left layout. Languages whose scripts may not be covered
by the system font stack (such as CJK, Devanagari, or Thai) need an appropriate
font-stack entry and a check that unspaced long text wraps without overflow.
When English text is a fragment that cannot be translated as a complete
phrase, report the source-string issue instead of working around it in the
translation. When an English key changes, update every locale in the same
change when a reliable translation can be produced; otherwise wait for a
human translator instead of shipping a guess. A human correction takes
precedence in later updates. A language is retired only at its maintainer's
request.

## Glossary

Use these meanings consistently. Choose a natural local equivalent and keep
the same equivalent throughout the interface.

| English term | Meaning |
| --- | --- |
| account | A named administrator identity |
| administrator | A Casanon operator account with protected management access |
| API token | A secret credential for programmatic access; never translate the token value |
| backup | An archive used to restore server data or configuration |
| bandwidth cap | The configured maximum aggregate transfer |
| client | A person or program connecting to Casanon's public gateway |
| clearnet | The ordinary public internet outside Tor and I2P |
| consent | A visitor's recorded choice about optional browser storage |
| credential | A secret used to authenticate or connect to another service |
| dashboard | The administrator's main status page |
| failover | Switching to another configured server after a connection failure |
| hidden service | A Tor service reachable through an `.onion` address |
| invite | A time-limited or use-limited link for creating an administrator account |
| operator | The person responsible for configuring and running the server |
| paste | Insert copied text into a field; do not confuse with an adhesive paste |
| revoke | Make a token, session, or invitation unusable before its normal expiry |
| rotate | Replace a credential or key while invalidating the previous value |
| session | A server-managed authenticated browser state |
| shared bandwidth cap | One transfer limit shared across the configured gateway services |
| token | An opaque authentication credential; never translate its value or prefix |

## Credits

No human translators or reviewers are currently credited. Contributors may
opt to be listed by name or handle when their translations are merged.

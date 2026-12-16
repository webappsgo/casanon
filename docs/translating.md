# Translating

## Current status

Casanon currently ships English-only pages. It does not yet have locale
catalogs, a language registry, translated server-rendered pages, or a
translation test suite. The CLI's `--lang` option sets the request's
`Accept-Language` header; it does not translate CLI output or server responses.
There is no locale file to edit and no translation contribution workflow to
follow yet.

Do not add a locale file by itself: without the matching registry, server and
CLI integration, and consistency tests, it would not become a supported
language. Localization work must implement those pieces together and update
the README language list and this guide with the supported languages and
credits.

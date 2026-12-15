# Command-line client

The client is named `casanon-cli`. It supports `--help`, `--version`,
`--server`, `--token`, `--output`, `--debug`, `--color`, `--lang`, shell
completions, and the `health` command.

### Local development

The following commands use the local host port from the development Compose
file:

```bash
casanon-cli --server http://127.0.0.1:64580 health
casanon-cli --server http://127.0.0.1:64580 --output json health
casanon-cli --server http://127.0.0.1:64580 --lang en health
```

The current health endpoint reports unavailable components with HTTP `503`,
which makes the client exit with an error until those services are implemented
and running.

`--server` is required for `health`; `CASANON_SERVER` can supply the server
URL. `--token` or `CASANON_TOKEN` adds a bearer token. The health endpoint is
public. The `--lang` flag is sent as `Accept-Language`; without it, the client
uses a valid locale from `LANG`. The current server UI supports English only.
`--debug` writes request details to stderr.

Color is automatic on a TTY. `--color off` disables ANSI color, while
`--color on` enables it on a TTY, including when `TERM=dumb`. A non-empty
`NO_COLOR` always disables color, and redirected output never includes ANSI
codes. Persistent client configuration and login are not implemented yet.

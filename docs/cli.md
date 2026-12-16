# Command-line client

`casanon-cli` currently supports the `health` command. It can print the health
response as a table, JSON, or plain text. The health endpoint is public; the
client accepts an optional Bearer token for protected operations as those
commands are implemented.

## Connection and credentials

Set the server with `--server`, `CASANON_SERVER_PRIMARY`, `DOMAIN` and `PORT`,
or `server.primary` in the client configuration. The default configuration is
`~/.config/webappsgo/casanon/cli.yml` on Unix and
`%APPDATA%\\webappsgo\\casanon\\cli.yml` on Windows. `--config` accepts a
profile name or a file path.

Credentials can be supplied with `--token`, `--token-file`,
`CASANON_TOKEN`, `TOKEN`, `auth.token`, or `auth.token_file`; a `token` file in
the configuration directory is the final fallback. Relative token-file paths
are resolved from the configuration file's directory. On Unix, the client
refuses configuration or token files accessible to group or other users.
Rejected cached credentials are removed before the client exits with status
77. Interactive login and credential enrollment are not implemented yet.

## Usage

```bash
casanon-cli --server http://127.0.0.1:64580 health
casanon-cli --server http://127.0.0.1:64580 --format json health
casanon-cli --server http://127.0.0.1:64580 --format plain health
```

`--version` prints the binary name, version, commit, build date, Go runtime,
and target OS/architecture. `--lang` sets `Accept-Language`; otherwise the
client uses a valid locale from `LANG`. `--debug` prints request details to
stderr. `--color` accepts `auto`, `on`, or `off`; a non-empty `NO_COLOR` always
disables ANSI, and redirected output is never colored.

For health requests, the client tries `server.primary` first and then each
valid URL in `server.cluster` after a connection failure or server-side 5xx
response. It does not fail over for authentication or other 4xx responses.
Successful health responses refresh `server.cluster` from `cluster.nodes`
without changing `server.primary`. The config file is atomically replaced with
mode `0600` when discovered nodes are saved.

`--shell completions SHELL` and `--shell init SHELL` provide shell integration
for bash, zsh, fish, and PowerShell. The complete Cobra/Viper command tree,
interactive TUI/GUI, server login flow, server address autodiscovery, primary
promotion, self-update, and command parity remain unfinished.

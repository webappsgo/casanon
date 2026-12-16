# Command-line client

`casanon-cli` currently supports the `health` command. It can print the health
response as a table, JSON, or plain text. Before a command, it validates the
selected server through `/api/autodiscover`, checks the Casanon identity, and
uses the API version advertised by that server. A major-version mismatch is
reported on stderr. The health endpoint is public; the client accepts an
optional Bearer token for protected operations as those commands are
implemented.

The `--admin` interface currently supports Server Admin blocklist reads and
updates: `list`, `stats`, `check IP`, and `update [SOURCE]`. It requires an
`adm_` token and uses `server.admin_path` from the profile. Other admin
resource groups are not implemented yet.

`login` prompts for a username/email and hidden password, completes a
two-factor challenge when requested, then saves the returned `adm_` or `usr_`
token atomically in the selected client config. `logout` removes the local
token. The current server source does not yet register the documented API
login or 2FA routes, so these client flows need those routes before they work
against this server.

## Connection and credentials

Set the server with `--server`, `CASANON_SERVER_PRIMARY`, `DOMAIN` and `PORT`,
or `server.primary` in the client configuration, in that order. The default configuration is
`~/.config/webappsgo/casanon/cli.yml` on Unix and
`%APPDATA%\\webappsgo\\casanon\\cli.yml` on Windows. `--config` accepts a
profile name or a file path. A missing profile inside the client config
directory is created with private permissions. A selected file outside that
directory must already exist and is treated as read-only.

Credentials can be supplied with `--token`, `--token-file`,
`CASANON_TOKEN`, `TOKEN`, `auth.token`, or `auth.token_file`; a `token` file in
the configuration directory is the final fallback. Relative token-file paths
are resolved from the configuration file's directory. On Unix, the client
refuses configuration or token files accessible to group or other users. The
client creates its per-user config, data, cache, and log directories on
startup. Rejected credentials cached in the default config directory are
removed before the client exits with status 77. Interactive login and
credential enrollment are not implemented yet.

## Usage

```bash
casanon-cli --server http://127.0.0.1:64580 health
casanon-cli --server http://127.0.0.1:64580 --format json health
casanon-cli --server http://127.0.0.1:64580 --format plain health
casanon-cli --server https://example.test --token adm_xxx --admin server blocklist list
casanon-cli --server https://example.test --token adm_xxx --admin server blocklist check 192.0.2.1
```

`--version` prints the binary name, version, commit, build date, Go runtime,
and target OS/architecture. `--lang` sets `Accept-Language`; otherwise the
client uses a valid locale from `LANG`, then `defaults.lang`. `server.timeout`
sets the request timeout from 1 second through 10 minutes;
`CASANON_SERVER_TIMEOUT` overrides it. `CASANON_OUTPUT_FORMAT`,
`CASANON_OUTPUT_COLOR`, and `CASANON_DEBUG` override their config values.
`--debug` prints request details to stderr. `--color` accepts `auto`, `on`, or
`off`; a non-empty `NO_COLOR` always disables ANSI, and redirected output is
never colored.

For health requests, the client tries `server.primary` first and then each
valid URL in `server.cluster` after a connection failure or server-side 5xx
response. It does not fail over for authentication or other 4xx responses.
Successful health responses refresh `server.cluster` from `cluster.nodes`
without changing `server.primary`. The config file is atomically replaced with
mode `0600` when discovered nodes are saved.

`--shell completions SHELL` and `--shell init SHELL` provide shell integration
for bash, zsh, fish, and PowerShell. `SHELL` may be omitted to use the shell
named by the `SHELL` environment variable; `pwsh` is accepted as a PowerShell
alias. The complete Cobra/Viper command tree,
interactive TUI/GUI, remaining admin command groups, candidate address discovery/failover,
primary promotion, self-update, and command parity remain unfinished.

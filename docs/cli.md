# Command-line client

`casanon-cli` supports health checks, sign-in/sign-out, and the Server Admin
blocklist commands described below. With no arguments, it starts an
interactive setup flow when no server is configured, then opens the terminal
interface when the terminal supports it. In a non-interactive environment,
provide `--server` or configure `server.primary` and run a command explicitly.

The `health` command prints a table, JSON, or plain-text response. Before a
command, the client validates the selected server through `/api/autodiscover`,
checks the Casanon identity, and uses the API version advertised by that
server. A major-version mismatch is reported on stderr. The client tries
configured server candidates in order and persists discovered cluster nodes.
The health endpoint is public; protected operations use a Bearer token. This
build has no official-site URL configured, so it does not add an official-site
candidate.

The `--admin` interface currently supports Server Admin blocklist reads and
updates: `list`, `stats`, `check IP`, and `update [SOURCE]`. It requires an
`adm_` token and uses `server.admin_path` from the profile. Other admin
resource groups are not implemented yet.

`login` prompts for a username/email and hidden password, completes a
two-factor challenge when requested, then saves the returned `adm_` or `usr_`
token atomically in the selected client config. `logout` removes the local
token. The server issues a distinct 24-hour `adm_` login token after successful
password/TOTP/recovery-key login; this client saves and uses that token as
`auth.token`. It is distinct from the administrator's named `profile` token
and expires after 24 hours. Casanon is a SERVER project, so API/HYBRID
`own_` owner tokens do not apply.
Passkey assertion login is available through the server API but is not yet
available through this client. Passkey enrollment and reauthentication are also
not available through this client.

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
from `auth.token_file` are resolved from the default client configuration
directory, even when a profile or external configuration file is selected.
The standalone `token` fallback is also read from that default directory.
Relative `--token-file` paths are resolved from the selected configuration
file's directory. A validated `--token` is saved to `auth.token` only when
that setting is empty or its cached token is rejected; an existing valid
cached token is preserved. Token-file and environment credentials are never
saved. On Unix, the client
refuses configuration or token files accessible to group or other users. The
client creates its per-user config, data, cache, and log directories on
startup. On Windows, configuration and token files are refused if their DACL
grants access beyond the current user, SYSTEM, and BUILTIN Administrators.
Rejected cached credentials are removed before the client exits with status
77. The setup wizard verifies the server discovery response
and an optional token before saving them. The token is entered through a
hidden prompt; configuration files are written with owner-only permissions.

## Usage

```bash
casanon-cli help
casanon-cli --server http://127.0.0.1:64580 health
casanon-cli --server http://127.0.0.1:64580 --format json health
casanon-cli --server http://127.0.0.1:64580 --format plain health
casanon-cli --server https://example.test --token "$CASANON_TOKEN" --admin server blocklist list
casanon-cli --server https://example.test --token "$CASANON_TOKEN" --admin server blocklist check 192.0.2.1
```

Both `casanon-cli help` and `casanon-cli --help` print the same command and
flag reference. The server binary accepts the same `help` and `--help` forms.

`--version` prints the binary name, version, commit, build date, Go runtime,
and target OS/architecture. `--lang` sets `Accept-Language`; otherwise the
client uses a valid locale from `LANG`, then `defaults.lang`. `server.timeout`
sets the request timeout from 1 second through 10 minutes;
`CASANON_SERVER_TIMEOUT` overrides it. `CASANON_OUTPUT_FORMAT`,
`CASANON_OUTPUT_COLOR`, and `CASANON_DEBUG` override their config values.
`--debug` prints request details to stderr. `--color` accepts `auto`, `on`, or
`off`; a non-empty `NO_COLOR` always disables ANSI, and redirected output is
never colored.

For requests, the client tries the configured primary and then configured
cluster candidates after a connection failure or server-side 5xx response. It
does not fail over for authentication or other 4xx responses. Successful
health responses refresh `server.cluster` from
`cluster.nodes` without changing `server.primary`. The config file is
atomically replaced with mode `0600` when discovered nodes are saved.

`--shell completions SHELL` and `--shell init SHELL` provide shell integration
for bash, zsh, fish, and PowerShell. `SHELL` may be omitted to use the shell
named by the `SHELL` environment variable; `pwsh` is accepted as a PowerShell
alias. Remaining admin resource groups, primary promotion, self-update, and
full server-command parity remain unfinished.

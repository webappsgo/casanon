#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
##@Version           :  202612180936-git
# @@License          :  MIT
# @@ReadME           :  docs/installation.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Thursday, December 17, 2026 12:43 EST
# @@File             :  entrypoint.sh
# @@Description      :  Initialize bundled services and start the Casanon gateway.
# @@Changelog        :  Align entrypoint metadata with project script conventions.
# @@TODO             :  None
# @@Other            :  AIO container entrypoint; not a product CLI.
# @@Resource         :  None
# @@Terminal App     :  no
# @@sudo/root        :  yes
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2034
APPNAME="${0##*/}"
VERSION="202612180936-git"
# shellcheck disable=SC2034
RUN_USER="${SUDO_USER:-${USER:-root}}"
# shellcheck disable=SC2034
SET_UID="${UID:-$(id -u)}"
# shellcheck disable=SC2034
SCRIPT_SRC_DIR="${BASH_SOURCE[0]%/*}"

set -eo pipefail

__log() {
  printf '[entrypoint] %s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$*"
}

__fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

__validate_identifier() {
  [[ "$1" =~ ^[a-zA-Z_][a-zA-Z0-9_]{0,62}$ ]]
}

if [[ -n "${TZ:-}" ]]; then
  [[ -f "/usr/share/zoneinfo/${TZ}" ]] || __fail "unknown timezone"
  ln -snf "/usr/share/zoneinfo/${TZ}" /etc/localtime
  printf '%s\n' "$TZ" >/etc/timezone
fi

DB_NAME="${DB_NAME:-casanon}"
DB_USER="${DB_USER:-casanon}"
__validate_identifier "$DB_NAME" || __fail "DB_NAME must be a valid PostgreSQL identifier"
__validate_identifier "$DB_USER" || __fail "DB_USER must be a valid PostgreSQL identifier"

mkdir -p /config/casanon /data/casanon /data/log/casanon /data/backups/casanon \
  /data/db/postgres /data/db/valkey /data/log/postgres /data/log/valkey /run/postgresql /run/valkey
chown -R postgres:postgres /data/db/postgres /data/log/postgres /run/postgresql
chmod 0700 /data/db/postgres
chmod 0755 /run/postgresql /run/valkey

PG_BIN=/usr/local/lib/postgresql-bin
if [[ ! -f /data/db/postgres/PG_VERSION ]]; then
  __log "Initializing PostgreSQL"
  su -s /bin/sh postgres -c "$PG_BIN/initdb --auth-local=trust -D /data/db/postgres"
  cp /usr/share/casanon/postgres/postgresql.conf /data/db/postgres/postgresql.conf
  su -s /bin/sh postgres -c "$PG_BIN/pg_ctl -D /data/db/postgres -l /data/log/postgres/init.log start"
  for _ in {1..30}; do
    "$PG_BIN/pg_isready" -h /run/postgresql -q && break
    sleep 1
  done
  "$PG_BIN/pg_isready" -h /run/postgresql -q || __fail "PostgreSQL did not become ready"

  DB_PASSWORD="${DB_PASSWORD:-$(openssl rand -hex 24)}"
  (
    umask 077
    printf '%s' "$DB_PASSWORD" >/data/db/postgres/app-password
  )
  escaped_password="${DB_PASSWORD//\'/\'\'}"
  {
    printf 'CREATE ROLE "%s" LOGIN PASSWORD '\''%s'\'';\n' "$DB_USER" "$escaped_password"
    printf 'CREATE DATABASE "%s" OWNER "%s";\n' "$DB_NAME" "$DB_USER"
  } | su -s /bin/sh postgres -c "PGHOST=/run/postgresql $PG_BIN/psql -v ON_ERROR_STOP=1 postgres"
  sed -i 's/^local[[:space:]]\+all[[:space:]]\+all[[:space:]]\+.*/local   all   all   scram-sha-256/' /data/db/postgres/pg_hba.conf
  su -s /bin/sh postgres -c "$PG_BIN/pg_ctl -D /data/db/postgres stop"
fi

[[ -f /data/db/postgres/app-password ]] || __fail "PostgreSQL credential file is missing"
DB_PASSWORD="$(</data/db/postgres/app-password)"
export DB_TYPE=postgres DB_HOST=unix:///run/postgresql DB_NAME DB_USER DB_PASSWORD
export CACHE_URL="${CACHE_URL:-unix:///run/valkey/valkey.sock}"

__log "Starting PostgreSQL, Valkey, and Casanon (entrypoint ${VERSION})"
exec /usr/bin/supervisord -c /etc/supervisor/supervisord.conf

# ex: ts=2 sw=2 et filetype=sh

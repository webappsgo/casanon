#!/usr/bin/env sh
# shellcheck shell=sh
# - - - - - - - - - - - - - - - - - - - - - - - - -
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
##@Version           :  202612180936-git
# @@License          :  MIT
# @@ReadME           :  docs/installation.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Thursday, December 17, 2026 12:43 EST
# @@File             :  image_contract.sh
# @@Description      :  Check a built image's required runtime packages and Tor health.
# @@Changelog        :  Record standard script metadata and runtime version.
# @@TODO             :  None
# @@Other            :  Test harness only; does not expose a product CLI.
# @@Resource         :  None
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/sh
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2034
APPNAME="${0##*/}"
VERSION="202612180936-git"
# shellcheck disable=SC2034
RUN_USER="${USER:-root}"
# shellcheck disable=SC2034
SET_UID="$(id -u)"
# shellcheck disable=SC2034
SCRIPT_SRC_DIR="${0%/*}"

set -e

__fail() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

CASANON_IMAGE_CONTRACT_AIO=0
if [ "${1:-}" = --aio ]; then
  CASANON_IMAGE_CONTRACT_AIO=1
  shift
fi

if [ "$#" -ne 1 ]; then
  printf 'Usage: %s [--aio] <image>\n' "${0##*/}" >&2
  exit 2
fi

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'ERROR: Docker is required to check an image' >&2
  exit 69
fi

CASANON_IMAGE_CONTRACT_IMAGE=$1
CASANON_IMAGE_CONTRACT_NAME="casanon-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
CASANON_IMAGE_CONTRACT_COMMAND="casanon-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
CASANON_IMAGE_CONTRACT_CONTAINER_CREATED=0

__cleanup() {
  CASANON_IMAGE_CONTRACT_EXIT_STATUS=$?
  trap - EXIT INT TERM
  if [ "$CASANON_IMAGE_CONTRACT_CONTAINER_CREATED" -eq 1 ] &&
    docker inspect "$CASANON_IMAGE_CONTRACT_NAME" >/dev/null 2>&1; then
    docker stop --timeout 10 "$CASANON_IMAGE_CONTRACT_NAME" >/dev/null 2>&1 || true
    docker rm -v "$CASANON_IMAGE_CONTRACT_NAME" >/dev/null 2>&1 || true
  fi
  exit "$CASANON_IMAGE_CONTRACT_EXIT_STATUS"
}

trap __cleanup EXIT INT TERM

printf 'Checking image %s with checker %s\n' "$CASANON_IMAGE_CONTRACT_IMAGE" "$VERSION"

docker run --rm --name "$CASANON_IMAGE_CONTRACT_COMMAND" --entrypoint sh "$CASANON_IMAGE_CONTRACT_IMAGE" -c \
  'for c in bash curl tor i2pd tini; do command -v "$c" || exit 1; done' ||
  __fail "image $CASANON_IMAGE_CONTRACT_IMAGE is missing a required runtime command"

docker run --detach --name "$CASANON_IMAGE_CONTRACT_NAME" \
  "$CASANON_IMAGE_CONTRACT_IMAGE" >/dev/null ||
  __fail "image $CASANON_IMAGE_CONTRACT_IMAGE did not start"
CASANON_IMAGE_CONTRACT_CONTAINER_CREATED=1

CASANON_IMAGE_CONTRACT_STATUS=
CASANON_IMAGE_CONTRACT_ATTEMPT=0
while [ "$CASANON_IMAGE_CONTRACT_ATTEMPT" -lt 180 ]; do
  CASANON_IMAGE_CONTRACT_RUNNING=$(docker inspect --format '{{.State.Running}}' \
    "$CASANON_IMAGE_CONTRACT_NAME") || __fail "could not inspect the image container"
  [ "$CASANON_IMAGE_CONTRACT_RUNNING" = true ] ||
    __fail 'image container exited before Tor became healthy'

  CASANON_IMAGE_CONTRACT_JSON=$(docker exec "$CASANON_IMAGE_CONTRACT_NAME" \
    curl --silent --show-error --max-time 3 \
    http://127.0.0.1/api/v1/server/healthz 2>/dev/null || true)
  CASANON_IMAGE_CONTRACT_STATUS=$(printf '%s\n' "$CASANON_IMAGE_CONTRACT_JSON" |
    sed -n 's/.*"tor":{[^}]*"status":"\([^"]*\)".*/\1/p')

  if [ "$CASANON_IMAGE_CONTRACT_STATUS" = healthy ]; then
    if [ "$CASANON_IMAGE_CONTRACT_AIO" -eq 1 ]; then
      docker exec "$CASANON_IMAGE_CONTRACT_NAME" sh -c \
        'test -x /usr/local/lib/postgresql-bin/psql && test -f /data/db/postgres/PG_VERSION && test -f /data/db/postgres/app-password && test "$(stat -c %a /data/db/postgres/app-password)" = 600' ||
        __fail "AIO image $CASANON_IMAGE_CONTRACT_IMAGE did not initialize private PostgreSQL state"
      docker exec "$CASANON_IMAGE_CONTRACT_NAME" bash -c \
        'export PGPASSWORD="$(</data/db/postgres/app-password)"; /usr/local/lib/postgresql-bin/psql -h /run/postgresql -U "$DB_USER" -d "$DB_NAME" -Atqc "SELECT count(*) FROM information_schema.tables WHERE table_schema = '\''public'\'' AND table_name IN ('\''srv_app_secrets'\'', '\''usr_admins'\'')" | grep -qx 2' ||
        __fail "AIO image $CASANON_IMAGE_CONTRACT_IMAGE did not create the required PostgreSQL server and user tables"
      CASANON_IMAGE_CONTRACT_COUNTS=$(docker exec "$CASANON_IMAGE_CONTRACT_NAME" bash -c \
        'export PGPASSWORD="$(</data/db/postgres/app-password)"; /usr/local/lib/postgresql-bin/psql -h /run/postgresql -U "$DB_USER" -d "$DB_NAME" -Atqc "SELECT (SELECT count(*) FROM srv_app_secrets), (SELECT count(*) FROM usr_admins)"') ||
        __fail "could not read AIO PostgreSQL row counts"
      CASANON_IMAGE_CONTRACT_MARKER=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
      docker exec -e "CASANON_MARKER=$CASANON_IMAGE_CONTRACT_MARKER" \
        "$CASANON_IMAGE_CONTRACT_NAME" bash -c \
        'export PGPASSWORD="$(</data/db/postgres/app-password)"; /usr/local/lib/postgresql-bin/psql -h /run/postgresql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1 -c "CREATE TABLE casanon_image_contract_marker (marker text PRIMARY KEY)" && printf "INSERT INTO casanon_image_contract_marker VALUES ('\''%s'\'');\n" "$CASANON_MARKER" | /usr/local/lib/postgresql-bin/psql -h /run/postgresql -U "$DB_USER" -d "$DB_NAME" -v ON_ERROR_STOP=1' ||
        __fail "could not store the AIO restart persistence marker"
      docker restart --time 10 "$CASANON_IMAGE_CONTRACT_NAME" >/dev/null ||
        __fail "AIO image $CASANON_IMAGE_CONTRACT_IMAGE did not restart"
      CASANON_IMAGE_CONTRACT_RESTART_ATTEMPT=0
      CASANON_IMAGE_CONTRACT_RESTART_STATUS=
      while [ "$CASANON_IMAGE_CONTRACT_RESTART_ATTEMPT" -lt 180 ]; do
        CASANON_IMAGE_CONTRACT_RUNNING=$(docker inspect --format '{{.State.Running}}' \
          "$CASANON_IMAGE_CONTRACT_NAME") || __fail "could not inspect the restarted AIO container"
        [ "$CASANON_IMAGE_CONTRACT_RUNNING" = true ] ||
          __fail 'AIO container exited during restart persistence check'
        CASANON_IMAGE_CONTRACT_JSON=$(docker exec "$CASANON_IMAGE_CONTRACT_NAME" \
          curl --silent --show-error --max-time 3 \
          http://127.0.0.1/api/v1/server/healthz 2>/dev/null || true)
        CASANON_IMAGE_CONTRACT_RESTART_STATUS=$(printf '%s\n' "$CASANON_IMAGE_CONTRACT_JSON" |
          sed -n 's/.*"tor":{[^}]*"status":"\([^"]*\)".*/\1/p')
        [ "$CASANON_IMAGE_CONTRACT_RESTART_STATUS" = healthy ] && break
        sleep 1
        CASANON_IMAGE_CONTRACT_RESTART_ATTEMPT=$(expr "$CASANON_IMAGE_CONTRACT_RESTART_ATTEMPT" + 1)
      done
      [ "$CASANON_IMAGE_CONTRACT_RESTART_STATUS" = healthy ] ||
        __fail "AIO application did not become healthy after restart (last Tor status: ${CASANON_IMAGE_CONTRACT_RESTART_STATUS:-unavailable})"
      docker exec "$CASANON_IMAGE_CONTRACT_NAME" bash -c \
        'export PGPASSWORD="$(</data/db/postgres/app-password)"; /usr/local/lib/postgresql-bin/psql -h /run/postgresql -U "$DB_USER" -d "$DB_NAME" -Atqc "SELECT count(*) FROM information_schema.tables WHERE table_schema = '\''public'\'' AND table_name IN ('\''srv_app_secrets'\'', '\''usr_admins'\'')" | grep -qx 2' ||
        __fail "AIO PostgreSQL tables did not persist across restart"
      CASANON_IMAGE_CONTRACT_RESTART_COUNTS=$(docker exec "$CASANON_IMAGE_CONTRACT_NAME" bash -c \
        'export PGPASSWORD="$(</data/db/postgres/app-password)"; /usr/local/lib/postgresql-bin/psql -h /run/postgresql -U "$DB_USER" -d "$DB_NAME" -Atqc "SELECT (SELECT count(*) FROM srv_app_secrets), (SELECT count(*) FROM usr_admins)"') ||
        __fail "could not read restarted AIO PostgreSQL row counts"
      [ "$CASANON_IMAGE_CONTRACT_RESTART_COUNTS" = "$CASANON_IMAGE_CONTRACT_COUNTS" ] ||
        __fail "AIO PostgreSQL row counts changed across restart"
      CASANON_IMAGE_CONTRACT_RESTART_MARKER=$(docker exec "$CASANON_IMAGE_CONTRACT_NAME" bash -c \
        'export PGPASSWORD="$(</data/db/postgres/app-password)"; /usr/local/lib/postgresql-bin/psql -h /run/postgresql -U "$DB_USER" -d "$DB_NAME" -Atqc "SELECT marker FROM casanon_image_contract_marker"') ||
        __fail "could not read the AIO restart persistence marker"
      [ "$CASANON_IMAGE_CONTRACT_RESTART_MARKER" = "$CASANON_IMAGE_CONTRACT_MARKER" ] ||
        __fail "AIO PostgreSQL marker did not persist across restart"
      printf 'PASS: %s has healthy Tor and PostgreSQL tables and rows persist across restart\n' \
        "$CASANON_IMAGE_CONTRACT_IMAGE"
      exit 0
    fi
    docker exec "$CASANON_IMAGE_CONTRACT_NAME" sh -c \
      'test -d /data/db/sqlite && test -f /data/db/sqlite/server.db && test -f /data/db/sqlite/users.db' ||
      __fail "image $CASANON_IMAGE_CONTRACT_IMAGE did not create both SQLite files under DATABASE_DIR"
    for CASANON_IMAGE_CONTRACT_ENTRY in \
      /data/db/sqlite:700 \
      /data/db/sqlite/server.db:600 \
      /data/db/sqlite/users.db:600; do
      CASANON_IMAGE_CONTRACT_PATH=${CASANON_IMAGE_CONTRACT_ENTRY%:*}
      CASANON_IMAGE_CONTRACT_EXPECTED_MODE=${CASANON_IMAGE_CONTRACT_ENTRY##*:}
      CASANON_IMAGE_CONTRACT_MODE=$(docker exec "$CASANON_IMAGE_CONTRACT_NAME" \
        stat -c '%a' "$CASANON_IMAGE_CONTRACT_PATH") ||
        __fail "could not inspect database permissions for $CASANON_IMAGE_CONTRACT_PATH"
      [ "$CASANON_IMAGE_CONTRACT_MODE" = "$CASANON_IMAGE_CONTRACT_EXPECTED_MODE" ] ||
        __fail "database path $CASANON_IMAGE_CONTRACT_PATH has mode $CASANON_IMAGE_CONTRACT_MODE, expected $CASANON_IMAGE_CONTRACT_EXPECTED_MODE"
    done
    printf 'PASS: %s has healthy Tor and private SQLite files under DATABASE_DIR\n' \
      "$CASANON_IMAGE_CONTRACT_IMAGE"
    exit 0
  fi
  case "$CASANON_IMAGE_CONTRACT_STATUS" in
    '' | starting | unavailable) ;;
    *) __fail "unexpected Tor status: $CASANON_IMAGE_CONTRACT_STATUS" ;;
  esac

  sleep 1
  CASANON_IMAGE_CONTRACT_ATTEMPT=$(expr "$CASANON_IMAGE_CONTRACT_ATTEMPT" + 1)
done

if docker exec "$CASANON_IMAGE_CONTRACT_NAME" curl --fail --silent --show-error \
  --max-time 5 https://example.com/ >/dev/null 2>&1; then
  __fail "Tor did not become healthy within 180 seconds (last status: ${CASANON_IMAGE_CONTRACT_STATUS:-unavailable})"
fi

if [ "${REQUIRE_OVERLAY:-0}" = 1 ]; then
  __fail 'Tor did not become healthy within 180 seconds and REQUIRE_OVERLAY=1'
fi

case "$CASANON_IMAGE_CONTRACT_STATUS" in
  starting | unavailable)
    printf 'SKIP: no outbound network; Tor status is %s\n' \
      "$CASANON_IMAGE_CONTRACT_STATUS" >&2
    ;;
  *)
    __fail "expected Tor status starting or unavailable without outbound network, got ${CASANON_IMAGE_CONTRACT_STATUS:-empty}"
    ;;
esac

# ex: ts=2 sw=2 et filetype=sh

#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
##@Version           :  202612221850-git
# @@License          :  MIT
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Thursday, December 17, 2026 12:43 EST
# @@File             :  docker.sh
# @@Description      :  Build and exercise Casanon in isolated Docker containers.
# @@Changelog        :  Verify binaries, setup, admin login and HTTP routes.
# @@TODO             :  None
# @@Other            :  Test harness only; does not expose a product CLI.
# @@Resource         :  None
# @@Terminal App     :  yes
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2016
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
# shellcheck disable=SC2034
VERSION="202612221850-git"
# shellcheck disable=SC2034
RUN_USER="${SUDO_USER:-${USER:-root}}"
# shellcheck disable=SC2034
SET_UID="${UID:-$(id -u)}"
# shellcheck disable=SC2034
SCRIPT_SRC_DIR="${BASH_SOURCE[0]%/*}"

set -eo pipefail

project_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
project_name=$(awk -F: '$1 == "project_name" { gsub(/[[:space:]]/, "", $2); print $2; exit }' "${project_dir}/IDEA.md")
project_org=$(awk -F: '$1 == "project_org" { gsub(/[[:space:]]/, "", $2); print $2; exit }' "${project_dir}/IDEA.md")
internal_name=$(awk -F: '$1 == "internal_name" { gsub(/[[:space:]]/, "", $2); print $2; exit }' "${project_dir}/IDEA.md")
tmp_root=${TMPDIR:-${HOME}/.local/tmp}
project_tmp_dir=${PROJECT_TMP_DIR:-${tmp_root}/${project_org}/${internal_name}}
go_cache=${GO_CACHE:-${project_tmp_dir}/go/mod}
go_build=${GO_BUILD:-${project_tmp_dir}/go/build}
binary_dir=${project_tmp_dir}/go/bin
test_run_root=${project_tmp_dir}/runs
container_name="${project_name}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"

if ! command -v docker >/dev/null 2>&1; then
  printf '%s: Docker is required for the binary test.\n' "${APPNAME}" >&2
  exit 69
fi

mkdir -p -- "${go_cache}" "${go_build}" "${binary_dir}" "${test_run_root}"
chmod 755 -- "${test_run_root}"
# The quoted command body expands variables inside the toolchain container.
# shellcheck disable=SC2016
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck \
  --name "${container_name}" \
  --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" \
  --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  -v "${project_dir}:/app" -v "${project_tmp_dir}:${project_tmp_dir}" \
  -v "${go_cache}:/usr/local/share/go/pkg/mod" \
  -v "${go_build}:/usr/local/share/go/cache" -w /app \
  -e BINARY_DIR="${binary_dir}" -e PROJECT_NAME="${project_name}" \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod \
  -e GOCACHE=/usr/local/share/go/cache -e CGO_ENABLED=0 \
  -e GOFLAGS=-buildvcs=false casjaysdev/go:latest sh -c \
  '
set -e
go mod download
go build -buildvcs=false -gcflags "all=-N -l" -o "$BINARY_DIR/$PROJECT_NAME" ./src
go build -buildvcs=false -gcflags "all=-N -l" -o "$BINARY_DIR/$PROJECT_NAME-cli" ./src/client
'

# The quoted command body expands variables inside the test container.
# shellcheck disable=SC2016
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck \
  --name "${project_name}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')" \
  --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" \
  --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  -v "${binary_dir}:/artifacts:ro" -e PROJECT_NAME="${project_name}" \
  -e PROJECT_ORG="${project_org}" -e INTERNAL_NAME="${internal_name}" \
  alpine:latest sh -c '
set -e
apk add --no-cache curl >/dev/null
"/artifacts/$PROJECT_NAME" --help >/dev/null
"/artifacts/$PROJECT_NAME" --version >/dev/null
"/artifacts/$PROJECT_NAME-cli" --help >/dev/null
"/artifacts/$PROJECT_NAME-cli" --version >/dev/null
'

# The application runs only inside the disposable test container. Its config,
# database, and response bodies live below the project-scoped temp root.
# shellcheck disable=SC2016
timeout -k 30 "${DOCKER_TIMEOUT:-3600}" docker run --rm --no-healthcheck \
  --name "${project_name}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')" \
  --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" \
  --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  -v "${binary_dir}:/artifacts:ro" \
  -v "${test_run_root}:/tmp/${project_org}/${internal_name}/runs" \
  -e PROJECT_NAME="${project_name}" \
  -e PROJECT_ORG="${project_org}" -e INTERNAL_NAME="${internal_name}" \
  -e I2P_WAIT="${I2P_WAIT:-600}" -e TOR_WAIT="${TOR_WAIT:-300}" \
  -e REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" -e TMPDIR=/tmp \
  alpine:latest sh -c '
set -e
apk add --no-cache curl jq tor i2pd >/dev/null
RUN_ROOT="${TMPDIR:-/tmp}/$PROJECT_ORG/$INTERNAL_NAME/runs"
mkdir -p "$RUN_ROOT"
RUN_DIR=$(mktemp -d "$RUN_ROOT/casanon-XXXXXX")
chmod 711 "$RUN_DIR"
mkdir -m 700 "$RUN_DIR/config"
cat > "$RUN_DIR/config/server.yml" <<EOF
tor:
  enabled: true
  expose: true
i2p:
  enabled: true
  expose: true
security:
  allowlist:
    - cidr: 127.0.0.1/32
      description: Local integration test traffic
EOF
setup_token=$(od -An -N16 -tx1 /dev/urandom | tr -d " \n")
setup_token_hash=$(printf "%s" "$setup_token" | sha256sum | cut -d" " -f1)
printf "%s\n" "$setup_token_hash" > "$RUN_DIR/config/setup_token.txt"
chmod 600 "$RUN_DIR/config/setup_token.txt"
admin_password="Test-$(od -An -N16 -tx1 /dev/urandom | tr -d " \n")"
server_pid=
shutdown_marker="$RUN_DIR/server-shutdown-timeout"
__casanon_docker_stop_server() {
  local watchdog_pid server_status
  if [ -z "$server_pid" ]; then
    return 0
  fi
  (
    sleep 20
    if kill -0 "$server_pid" 2>/dev/null; then
      : > "$shutdown_marker"
      kill -KILL "$server_pid" 2>/dev/null || true
    fi
  ) &
  watchdog_pid=$!
  kill -TERM "$server_pid" 2>/dev/null || true
  server_status=0
  wait "$server_pid" || server_status=$?
  server_pid=
  kill "$watchdog_pid" 2>/dev/null || true
  wait "$watchdog_pid" 2>/dev/null || true
  if [ -e "$shutdown_marker" ]; then
    printf "server did not finish graceful shutdown within 20 seconds\n" >&2
    return 1
  fi
  if [ "$server_status" -ne 0 ]; then
    printf "server exited with status %s during graceful shutdown\n" "$server_status" >&2
    return 1
  fi
}
__casanon_docker_cleanup() {
  local exit_status=$?
  if ! __casanon_docker_stop_server; then
    exit_status=1
  fi
  if [ "$exit_status" -eq 0 ]; then
    rm -r -- "$RUN_DIR"
  else
    printf "Integration test failed; server logs retained at %s\n" "$RUN_DIR" >&2
  fi
  return "$exit_status"
}
trap __casanon_docker_cleanup EXIT INT TERM

"/artifacts/$PROJECT_NAME" --config "$RUN_DIR/config" --data "$RUN_DIR/data" \
  --cache "$RUN_DIR/cache" --log "$RUN_DIR/log" --backup "$RUN_DIR/backup" \
  --address 127.0.0.1 --port 64580 >"$RUN_DIR/server.stdout" 2>"$RUN_DIR/server.log" &
server_pid=$!
attempt=0
until curl -fsS http://127.0.0.1:64580/ -o "$RUN_DIR/home.html" 2>/dev/null; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 50 ]; then
    cat "$RUN_DIR/server.log" >&2
    exit 1
  fi
  sleep 0.2
done

__casanon_docker_healthz() {
  curl -fsS --max-time 3 http://127.0.0.1:64580/api/v1/server/healthz
}
__casanon_docker_overlay_status() {
  __casanon_docker_healthz | jq -r ".features.$1.status"
}
for overlay in tor i2p; do
  case "$(__casanon_docker_overlay_status "$overlay")" in
    starting | healthy | unavailable) ;;
    *) printf "%s reported an invalid initial state\n" "$overlay" >&2; exit 1 ;;
  esac
done
for overlay in tor i2p; do
  wait_seconds=$TOR_WAIT
  if [ "$overlay" = i2p ]; then wait_seconds=$I2P_WAIT; fi
  attempt=0
  while [ "$attempt" -lt "$wait_seconds" ] && [ "$(__casanon_docker_overlay_status "$overlay")" != healthy ]; do
    attempt=$((attempt + 1))
    sleep 1
  done
  if [ "$(__casanon_docker_overlay_status "$overlay")" = healthy ]; then
    if [ "$(__casanon_docker_healthz | jq -r ".features.$overlay.running")" != true ]; then
      printf "%s reported healthy without running=true\n" "$overlay" >&2
      exit 1
    fi
  elif [ "$REQUIRE_OVERLAY" = 1 ]; then
    printf "%s did not become healthy within %ss\n" "$overlay" "$wait_seconds" >&2
    exit 1
  else
    case "$(__casanon_docker_overlay_status "$overlay")" in
      starting | unavailable)
        printf "SKIP: %s did not bootstrap within %ss (no outbound network?)\n" "$overlay" "$wait_seconds" >&2
        ;;
      *) printf "%s has unexpected status %s\n" "$overlay" "$(__casanon_docker_overlay_status "$overlay")" >&2; exit 1 ;;
    esac
  fi
done
if [ "$(__casanon_docker_healthz | jq -r ".features.i2p.enabled")" != true ] || \
  [ "$(__casanon_docker_healthz | jq -r ".features.i2p.provider")" != i2pd ]; then
  printf "I2P container defaults did not activate the bundled i2pd provider\n" >&2
  exit 1
fi
if [ "$(__casanon_docker_overlay_status i2p)" = healthy ]; then
  if [ "$(__casanon_docker_healthz | jq -r ".checks.i2p")" != ok ] || \
    ! grep -Eq -- "^[a-z2-7]{52}\\.b32\\.i2p$" "$RUN_DIR/data/i2p/site/hostname" || \
    [ ! -s "$RUN_DIR/data/i2p/site/site-keys.dat" ]; then
    printf "healthy I2P service has no valid hostname, key, or health check\n" >&2
    exit 1
  fi
fi

operator_token=$(sed -n "/^server:/,/^[^ ]/s/^[ ]*token: //p" "$RUN_DIR/config/secrets.yml")
token_disclosed=$(grep -Fc -- "token: $operator_token (shown once)" "$RUN_DIR/server.stdout" || true)
if [ "${#operator_token}" -ne 36 ] || [ "${token_disclosed}" != 1 ] ||
  grep -Fq -- "$operator_token" "$RUN_DIR/server.log"; then
  printf "first-run operator token disclosure did not match the startup contract\n" >&2
  exit 1
fi

for route in server/about server/privacy server/terms server/help server/preferences; do
  status=$(curl -sS -o "$RUN_DIR/page.html" -w "%{http_code}" "http://127.0.0.1:64580/$route")
  if [ "$status" != 200 ] || ! grep -q -- "<main id=\"main-content\" class=\"site-main" "$RUN_DIR/page.html" ||
    ! grep -q -- "tabindex=\"-1\"" "$RUN_DIR/page.html"; then
    grep -o -- "<main[^>]*>" "$RUN_DIR/page.html" >&2 || true
    printf "public page failed: /%s (HTTP %s)\n" "$route" "$status" >&2
    exit 1
  fi
done

status=$(curl -sS -H "Accept: application/json" -o "$RUN_DIR/health.json" \
  -w "%{http_code}" http://127.0.0.1:64580/api/v1/server/healthz)
health_status=$(jq -r ".status" "$RUN_DIR/health.json")
if [ "$status" != 200 ] ||
  { [ "$health_status" != "healthy" ] && [ "$health_status" != "degraded" ]; } ||
  ! jq -e "has(\"checks\") and has(\"status\")" "$RUN_DIR/health.json" >/dev/null; then
  printf "health endpoint returned unexpected response: HTTP %s\n" "$status" >&2
  exit 1
fi

for route in api/v1/server/swagger api/autodiscover; do
  status=$(curl -sS -o "$RUN_DIR/api.json" -w "%{http_code}" "http://127.0.0.1:64580/$route")
  if [ "$status" != 200 ]; then
    printf "API endpoint failed: /%s (HTTP %s)\n" "$route" "$status" >&2
    exit 1
  fi
done

status=$(curl -sS -o "$RUN_DIR/setup.html" -w "%{http_code}" \
  http://127.0.0.1:64580/server/administration)
if [ "$status" != 200 ] || ! grep -q -- "one-time setup token" "$RUN_DIR/setup.html"; then
  printf "first-run setup page failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -o "$RUN_DIR/account.html" -w "%{http_code}" \
  --data-urlencode "setup_token=$setup_token" \
  http://127.0.0.1:64580/server/administration/setup)
if [ "$status" != 200 ] || ! grep -q -- "Create primary administrator" "$RUN_DIR/account.html"; then
  printf "setup token was not accepted: HTTP %s\n" "$status" >&2
  exit 1
fi

setup_csrf_token=$(printf "casanon-setup-csrf:%s" "$setup_token" | sha256sum | cut -d" " -f1)
status=$(curl -sS -o "$RUN_DIR/token.html" -w "%{http_code}" \
  --data-urlencode "setup_token=$setup_token" \
  --data-urlencode "csrf_token=$setup_csrf_token" \
  --data-urlencode "username=steward" \
  --data-urlencode "email=steward@example.invalid" \
  --data-urlencode "password=$admin_password" \
  --data-urlencode "password_confirm=$admin_password" \
  http://127.0.0.1:64580/server/administration/setup)
if [ "$status" != 200 ]; then
  printf "primary administrator setup failed: HTTP %s\n" "$status" >&2
  exit 1
fi
api_token=$(sed -n "s@.*<output class=\"api-token\" aria-label=\"API token\"><code>\\([^<]*\\)</code></output>.*@\\1@p" "$RUN_DIR/token.html")
admin_id=$(sed -n "s@.*name=\"admin_id\" value=\"\\([0-9]*\\)\".*@\\1@p" "$RUN_DIR/token.html")
case "$api_token" in adm_*) ;; *) printf "setup did not issue an administrator token\n" >&2; exit 1 ;; esac
if [ -z "$admin_id" ]; then
  printf "setup response did not contain the administrator id\n" >&2
  exit 1
fi

status=$(curl -sS -o /dev/null -w "%{http_code}" \
  --data-urlencode "setup_token=$setup_token" \
  --data-urlencode "csrf_token=$setup_csrf_token" \
  --data-urlencode "admin_id=$admin_id" \
  --data-urlencode "username=steward" \
  --data-urlencode "token_acknowledged=yes" \
  http://127.0.0.1:64580/server/administration/setup/complete)
if [ "$status" != 303 ] || [ -e "$RUN_DIR/config/setup_token.txt" ]; then
  printf "setup completion failed: HTTP %s\n" "$status" >&2
  exit 1
fi

curl -fsS -c "$RUN_DIR/cookies" -b "$RUN_DIR/cookies" \
  http://127.0.0.1:64580/server/auth/login -o "$RUN_DIR/login.html"
login_csrf_token=$(awk "\$6 == \"csrf_token\" { print \$7 }" "$RUN_DIR/cookies")
csrf_nonce=${login_csrf_token%%.*}
csrf_mac=${login_csrf_token#*.}
invalid_csrf=0
if [ "${#csrf_nonce}" -ne 43 ] || [ "${#csrf_mac}" -ne 64 ] || [ "$csrf_nonce" = "$login_csrf_token" ] || [ "$csrf_mac" = "$login_csrf_token" ]; then
  invalid_csrf=1
fi
case "$csrf_nonce" in *[!A-Za-z0-9_-]*) invalid_csrf=1 ;; esac
case "$csrf_mac" in *[!0-9a-f]*) invalid_csrf=1 ;; esac
if [ "$invalid_csrf" -ne 0 ] || ! grep -Fq -- "name=\"csrf_token\" value=\"$login_csrf_token\"" "$RUN_DIR/login.html"; then
  printf "login CSRF form value is invalid or does not match the stored cookie (length %s)\n" "${#login_csrf_token}" >&2
  exit 1
fi
status=$(curl -sS -c "$RUN_DIR/cookies" -b "$RUN_DIR/cookies" \
  -o "$RUN_DIR/login-response" -w "%{http_code}" \
  -H "Origin: http://127.0.0.1:64580" \
  --data-urlencode "csrf_token=$login_csrf_token" \
  --data-urlencode "username=steward" \
  --data-urlencode "password=$admin_password" \
  http://127.0.0.1:64580/server/auth/login)
if [ "$status" != 303 ]; then
  printf "administrator login failed: HTTP %s\n" "$status" >&2
  sed -n '1,20p' "$RUN_DIR/login-response" >&2
  grep -- "csrf_token" "$RUN_DIR/cookies" | cut -f1-6 >&2 || true
  cat "$RUN_DIR/server.log" >&2
  exit 1
fi

curl -fsS -b "$RUN_DIR/cookies" http://127.0.0.1:64580/server/administration \
  -o "$RUN_DIR/dashboard.html"
if ! grep -q -- "Dashboard" "$RUN_DIR/dashboard.html"; then
  printf "authenticated dashboard did not render\n" >&2
  exit 1
fi

for route in settings ssl email scheduler logs logs/audit backup updates info metrics \
  security security/auth security/tokens security/firewall admins network \
  network/tor network/geoip notifications; do
  status=$(curl -sS -b "$RUN_DIR/cookies" -o "$RUN_DIR/admin-page.html" \
    -w "%{http_code}" "http://127.0.0.1:64580/server/administration/$route")
  if [ "$status" != 200 ] || ! grep -q -- "class=\"admin-page admin-shell" "$RUN_DIR/admin-page.html"; then
    printf "administrator page failed: /server/administration/%s (HTTP %s)\n" "$route" "$status" >&2
    exit 1
  fi
done

status=$(curl -sS -H "Authorization: Bearer $api_token" \
  -o "$RUN_DIR/server-settings.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/settings)
if [ "$status" != 200 ] || ! grep -q -- "\"mode\":\"production\"" "$RUN_DIR/server-settings.json" || \
  ! grep -q -- "command-line flag --port" "$RUN_DIR/server-settings.json"; then
  printf "server settings API GET failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -X PATCH -H "Authorization: Bearer $api_token" \
  -H "Content-Type: application/json" -d "{\"server\":{\"mode\":\"debug\"}}" \
  -o "$RUN_DIR/server-settings.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/settings)
if [ "$status" != 200 ] || ! grep -q -- "\"mode\":\"debug\"" "$RUN_DIR/server-settings.json" || \
  ! grep -q -- "\"restart_required\":true" "$RUN_DIR/server-settings.json" || \
  ! grep -q -- "mode: debug" "$RUN_DIR/config/server.yml"; then
  printf "server settings API PATCH failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -X PATCH -H "Authorization: Bearer $api_token" \
  -H "Content-Type: application/json" -d "{\"server\":{\"unknown\":\"value\"}}" \
  -o "$RUN_DIR/server-settings.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/settings)
if [ "$status" != 400 ]; then
  printf "server settings API accepted an unknown key: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -H "Authorization: Bearer $api_token" \
  -o "$RUN_DIR/scheduler.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/scheduler)
if [ "$status" != 200 ] || ! grep -q -- "database_check" "$RUN_DIR/scheduler.json"; then
  printf "scheduler API list failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -H "Authorization: Bearer $api_token" \
  -o "$RUN_DIR/scheduler.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/scheduler/database_check)
if [ "$status" != 200 ] || ! grep -q -- "@every 1m" "$RUN_DIR/scheduler.json"; then
  printf "scheduler API detail failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -H "Authorization: Bearer $api_token" \
  -o "$RUN_DIR/scheduler.json" -w "%{http_code}" \
  "http://127.0.0.1:64580/api/v1/server/administration/scheduler/database_check/history?limit=10")
if [ "$status" != 200 ] || ! grep -q -- "\"pagination\"" "$RUN_DIR/scheduler.json"; then
  printf "scheduler API history failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -X PATCH -H "Authorization: Bearer $api_token" \
  -H "Content-Type: application/json" -d "{\"schedule\":\"@every 2m\"}" \
  -o "$RUN_DIR/scheduler.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/scheduler/database_check)
if [ "$status" != 200 ] || ! grep -q -- "@every 2m" "$RUN_DIR/scheduler.json"; then
  printf "scheduler API settings update failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -X POST -H "Authorization: Bearer $api_token" \
  -o "$RUN_DIR/scheduler.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/scheduler/database_check/run)
if [ "$status" != 202 ]; then
  printf "scheduler API run-now failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -X POST -H "Authorization: Bearer $api_token" \
  -o "$RUN_DIR/scheduler.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/scheduler/database_check/disable)
if [ "$status" != 422 ]; then
  printf "required scheduler task disable returned HTTP %s, want 422\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -X POST -H "Authorization: Bearer $api_token" \
  -o "$RUN_DIR/scheduler.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/scheduler/database_check/enable)
if [ "$status" != 200 ]; then
  printf "scheduler API enable failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -b "$RUN_DIR/cookies" -o "$RUN_DIR/admin-preferences.html" \
  -w "%{http_code}" \
  http://127.0.0.1:64580/server/administration/steward/preferences)
if [ "$status" != 200 ] || ! grep -q -- "name=\"date_format\"" "$RUN_DIR/admin-preferences.html" || \
  ! grep -q -- "value=\"dark\" selected" "$RUN_DIR/admin-preferences.html"; then
  printf "administrator preferences page failed: HTTP %s\n" "$status" >&2
  exit 1
fi

admin_csrf_token=$(awk "\$6 == \"csrf_token\" { print \$7 }" "$RUN_DIR/cookies")
status=$(curl -sS -b "$RUN_DIR/cookies" -D "$RUN_DIR/admin-preferences.headers" \
  -o "$RUN_DIR/admin-preferences.response" -w "%{http_code}" \
  -H "Origin: http://127.0.0.1:64580" \
  --data-urlencode "csrf_token=$admin_csrf_token" \
  --data-urlencode "theme=light" \
  --data-urlencode "font_size=large" \
  --data-urlencode "reduce_motion=false" \
  --data-urlencode "reduce_motion=true" \
  --data-urlencode "date_format=DD/MM/YYYY" \
  --data-urlencode "time_format=24h" \
  http://127.0.0.1:64580/server/administration/steward/preferences)
if [ "$status" != 303 ] || \
  ! grep -qi -- "Location: /server/administration/steward/preferences" "$RUN_DIR/admin-preferences.headers"; then
  printf "administrator preferences save failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -b "$RUN_DIR/cookies" -o "$RUN_DIR/admin-preferences.html" \
  -w "%{http_code}" \
  http://127.0.0.1:64580/server/administration/steward/preferences)
if [ "$status" != 200 ] || ! grep -q -- "value=\"light\" selected" "$RUN_DIR/admin-preferences.html" || \
  ! grep -q -- "value=\"large\" selected" "$RUN_DIR/admin-preferences.html" || \
  ! grep -q -- "value=\"DD/MM/YYYY\" selected" "$RUN_DIR/admin-preferences.html" || \
  ! grep -q -- "value=\"24h\" selected" "$RUN_DIR/admin-preferences.html" || \
  ! grep -q -- "class=\"admin-page admin-shell" "$RUN_DIR/admin-preferences.html" || \
  ! grep -q -- "font-large reduce-motion" "$RUN_DIR/admin-preferences.html"; then
  printf "saved administrator preferences were not applied: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -H "Authorization: Bearer $api_token" \
  -o "$RUN_DIR/admin-preferences.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/steward/preferences)
if [ "$status" != 200 ] || ! grep -q -- "\"theme\":\"light\"" "$RUN_DIR/admin-preferences.json" || \
  ! grep -q -- "\"reduce_motion\":true" "$RUN_DIR/admin-preferences.json"; then
  printf "administrator preferences API read failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -X PATCH -H "Authorization: Bearer $api_token" \
  -H "Content-Type: application/json" -d "{\"theme\":\"auto\"}" \
  -o "$RUN_DIR/admin-preferences.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/steward/preferences)
if [ "$status" != 200 ] || ! grep -q -- "\"theme\":\"auto\"" "$RUN_DIR/admin-preferences.json" || \
  ! grep -q -- "\"font_size\":\"large\"" "$RUN_DIR/admin-preferences.json"; then
  printf "administrator preferences API update failed: HTTP %s\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -X PATCH -H "Authorization: Bearer $api_token" \
  -H "Content-Type: application/json" -d "{\"unknown\":true}" \
  -o "$RUN_DIR/admin-preferences.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/steward/preferences)
if [ "$status" != 400 ]; then
  printf "unknown administrator preference field returned HTTP %s, want 400\n" "$status" >&2
  exit 1
fi

status=$(curl -sS -X PATCH -H "Authorization: Bearer $api_token" \
  -H "Content-Type: application/json" -d "{\"theme\":\"neon\"}" \
  -o "$RUN_DIR/admin-preferences.json" -w "%{http_code}" \
  http://127.0.0.1:64580/api/v1/server/administration/steward/preferences)
if [ "$status" != 422 ]; then
  printf "invalid administrator preference value returned HTTP %s, want 422\n" "$status" >&2
  exit 1
fi

__casanon_docker_stop_server
'

# ex: ts=2 sw=2 et filetype=sh

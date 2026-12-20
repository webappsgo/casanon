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
# @@File             :  incus.sh
# @@Description      :  Exercise Casanon in Debian systemd and Alpine OpenRC containers.
# @@Changelog        :  Add bounded Incus system-container integration tests.
# @@TODO             :  None
# @@Other            :  Test harness only; does not expose a product CLI.
# @@Resource         :  None
# @@Terminal App     :  yes
# @@sudo/root        :  yes
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2016
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2034
APPNAME="${0##*/}"
# shellcheck disable=SC2034
VERSION="202612180936-git"
# shellcheck disable=SC2034
RUN_USER="${SUDO_USER:-${USER:-root}}"
# shellcheck disable=SC2034
SET_UID="${UID:-$(id -u)}"
# shellcheck disable=SC2034
SCRIPT_SRC_DIR="${BASH_SOURCE[0]%/*}"

set -Ee -o pipefail

CASANON_INCUS_SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CASANON_INCUS_PROJECT_DIR=$(cd -- "${CASANON_INCUS_SCRIPT_DIR}/.." && pwd)
CASANON_INCUS_PROJECT_NAME=casanon
CASANON_INCUS_PROJECT_ORG=webappsgo
CASANON_INCUS_INTERNAL_NAME=casanon
CASANON_INCUS_INTERNAL_ORG=webappsgo
CASANON_INCUS_TEMP_ROOT=${TMPDIR:-${HOME}/.local/tmp}
CASANON_INCUS_PROJECT_TMP_DIR=${PROJECT_TMP_DIR:-${CASANON_INCUS_TEMP_ROOT}/${CASANON_INCUS_PROJECT_ORG}/${CASANON_INCUS_INTERNAL_NAME}}
CASANON_INCUS_RUNS_DIR=${CASANON_INCUS_PROJECT_TMP_DIR}/runs
CASANON_INCUS_GO_CACHE=${GO_CACHE:-${CASANON_INCUS_PROJECT_TMP_DIR}/go/mod}
CASANON_INCUS_GO_BUILD=${GO_BUILD:-${CASANON_INCUS_PROJECT_TMP_DIR}/go/build}
CASANON_INCUS_BIN_DIR=${BINDIR:-${CASANON_INCUS_PROJECT_TMP_DIR}/go/bin}
CASANON_INCUS_ALPINE_STABLE=${ALPINE_STABLE:-3.25}
CASANON_INCUS_CPU=${INCUS_CPUS:-2}
CASANON_INCUS_MEMORY=${INCUS_MEM:-6GiB}
CASANON_INCUS_CPU_PRIORITY=${INCUS_CPU_PRIORITY:-2}
CASANON_INCUS_OPERATION_TIMEOUT=${INCUS_OP_TIMEOUT:-120}
CASANON_INCUS_INSTALL_TIMEOUT=${INCUS_INSTALL_TIMEOUT:-900}
CASANON_INCUS_RUN_TIMEOUT=${INCUS_RUN_TIMEOUT:-3600}
CASANON_INCUS_DOCKER_TIMEOUT=${DOCKER_TIMEOUT:-3600}
CASANON_INCUS_NAME_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
CASANON_INCUS_NAME_PREFIX="${CASANON_INCUS_PROJECT_NAME}-${CASANON_INCUS_NAME_SUFFIX}"
CASANON_INCUS_BUILD_NAME="${CASANON_INCUS_PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
CASANON_INCUS_NETWORK="${CASANON_INCUS_PROJECT_NAME:0:5}-${CASANON_INCUS_NAME_SUFFIX:0:5}"
CASANON_INCUS_NETWORK_CREATED=0
CASANON_INCUS_INSTANCES=()

__casanon_incus_cleanup() {
  local status=$?
  local instance
  local cleanup_failed=0
  trap - EXIT INT TERM
  for instance in "${CASANON_INCUS_INSTANCES[@]}"; do
    if timeout "${CASANON_INCUS_OPERATION_TIMEOUT}" incus info "${instance}" >/dev/null 2>&1; then
      timeout "${CASANON_INCUS_OPERATION_TIMEOUT}" incus delete --force "${instance}" >/dev/null 2>&1 ||
        {
          printf 'ERROR: unable to remove Incus instance %s\n' "${instance}" >&2
          cleanup_failed=1
        }
    fi
  done
  if [[ ${CASANON_INCUS_NETWORK_CREATED} == 1 ]] &&
    ! timeout "${CASANON_INCUS_OPERATION_TIMEOUT}" incus network delete \
      "${CASANON_INCUS_NETWORK}" >/dev/null 2>&1; then
    {
      printf 'ERROR: unable to remove Incus network %s\n' "${CASANON_INCUS_NETWORK}" >&2
      cleanup_failed=1
    }
  fi
  if [[ ${cleanup_failed} == 1 && ${status} == 0 ]]; then
    status=1
  fi
  exit "${status}"
}

__casanon_incus_die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

__casanon_incus_exec() {
  local deadline=$1
  local instance=$2
  shift 2
  timeout "${deadline}" incus exec "${instance}" -- "$@"
}

__casanon_incus_remote() {
  local instance=$1
  local mode=$2
  timeout "${CASANON_INCUS_RUN_TIMEOUT}" incus exec "${instance}" -- env \
    INIT_MODE="${mode}" PROJECT_NAME="${CASANON_INCUS_PROJECT_NAME}" \
    INTERNAL_NAME="${CASANON_INCUS_INTERNAL_NAME}" INTERNAL_ORG="${CASANON_INCUS_INTERNAL_ORG}" \
    REQUIRE_OVERLAY="${REQUIRE_OVERLAY:-0}" TOR_WAIT="${TOR_WAIT:-300}" \
    I2P_WAIT="${I2P_WAIT:-600}" bash -s <<'REMOTE_TESTS'
set -Ee -o pipefail

failures=0
__casanon_incus_fail() { printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }
__casanon_incus_pass() { printf 'PASS: %s\n' "$*"; }
__casanon_incus_check() { local description=$1; shift; if "$@"; then __casanon_incus_pass "$description"; else __casanon_incus_fail "$description"; fi; }
__casanon_incus_wait_for() {
  local seconds=$1
  shift
  local attempt
  for ((attempt = 0; attempt < seconds; attempt++)); do
    "$@" && return 0
    sleep 1
  done
  return 1
}

service_file=/etc/systemd/system/${INTERNAL_NAME}.service
config_dir=/etc/${INTERNAL_ORG}/${INTERNAL_NAME}
data_dir=/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}
if [[ ${INIT_MODE} == openrc ]]; then
  service_file=/etc/init.d/${INTERNAL_NAME}
  __casanon_incus_service_active() { rc-service "${INTERNAL_NAME}" status >/dev/null 2>&1; }
  __casanon_incus_service_enabled() { test -e "/etc/runlevels/default/${INTERNAL_NAME}"; }
  __casanon_incus_service_pid() { cat "/var/run/${INTERNAL_ORG}-${INTERNAL_NAME}.pid"; }
  __casanon_incus_check 'OpenRC init is running' test -d /run/openrc
  __casanon_incus_check 'OpenRC container does not run systemd' test ! -d /run/systemd/system
else
  __casanon_incus_service_active() { systemctl is-active --quiet "${INTERNAL_NAME}"; }
  __casanon_incus_service_enabled() { systemctl is-enabled --quiet "${INTERNAL_NAME}"; }
  __casanon_incus_service_pid() { systemctl show -p MainPID --value "${INTERNAL_NAME}"; }
  __casanon_incus_check 'PID 1 is systemd' test "$(cat /proc/1/comm)" = systemd
fi
__casanon_incus_service_stopped() { ! __casanon_incus_service_active; }

api=http://127.0.0.1:8080/api/v1/server/healthz
__casanon_incus_health() { curl --fail --silent --max-time 5 -H 'Accept: application/json' "${api}"; }
__casanon_incus_health_ready() { __casanon_incus_health | jq -e '.status' >/dev/null; }
__casanon_incus_tor_healthy() { [[ $(__casanon_incus_feature tor status) == healthy ]]; }
CASANON_INCUS_I2P_READY_HEALTH=
__casanon_incus_i2p_ready() {
  local response
  response=$(__casanon_incus_health) || return 1
  jq -e '.features.i2p.status == "healthy" and .checks.i2p == "ok"' <<<"${response}" >/dev/null || return 1
  CASANON_INCUS_I2P_READY_HEALTH=${response}
}
__casanon_incus_feature() { __casanon_incus_health | jq -r --arg name "$1" --arg key "$2" '.features[$name][$key] // empty'; }
__casanon_incus_feature_bool() { __casanon_incus_health | jq -r --arg name "$1" --arg key "$2" '.features[$name][$key] // false'; }

"/usr/local/bin/${PROJECT_NAME}" --help >/dev/null
"/usr/local/bin/${PROJECT_NAME}" --version >/dev/null
if [[ -x /usr/local/bin/${PROJECT_NAME}-cli ]]; then
  "/usr/local/bin/${PROJECT_NAME}-cli" --help >/dev/null
  "/usr/local/bin/${PROJECT_NAME}-cli" --version >/dev/null
fi

"/usr/local/bin/${PROJECT_NAME}" --service --install
__casanon_incus_check 'service unit or init script installed' test -f "${service_file}"
if [[ ${INIT_MODE} == openrc ]]; then
  __casanon_incus_check 'OpenRC script uses openrc-run' grep -q -- '^#!/sbin/openrc-run' "${service_file}"
  __casanon_incus_check 'OpenRC script is executable' test -x "${service_file}"
else
  __casanon_incus_check 'systemd service is enabled' __casanon_incus_service_enabled
fi
__casanon_incus_check 'service is enabled at boot' __casanon_incus_service_enabled
# Incus hosts may already run a local DNS stub on port 53. Keep the system
# resolver configuration, but move the test server listener to an isolated port.
install -d -m 0700 "${config_dir}/server.d"
printf 'server:\n  port: "8080"\ndns:\n  port: 5353\n' > "${config_dir}/server.d/00-incus-test.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${config_dir}/server.d/00-incus-test.yml"
chmod 0600 "${config_dir}/server.d/00-incus-test.yml"
"/usr/local/bin/${PROJECT_NAME}" --service restart
__casanon_incus_check 'service becomes active' __casanon_incus_wait_for 60 __casanon_incus_service_active || true
__casanon_incus_check 'health API responds after install' __casanon_incus_wait_for 60 __casanon_incus_health_ready || true
__casanon_incus_check 'service account exists' getent passwd "${INTERNAL_NAME}"
printf 'tor:\n  expose: true\ni2p:\n  expose: true\n' > "${config_dir}/server.d/40-incus-test.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${config_dir}/server.d/40-incus-test.yml"
chmod 0600 "${config_dir}/server.d/40-incus-test.yml"
"/usr/local/bin/${PROJECT_NAME}" --service restart

old_pid=$(__casanon_incus_service_pid 2>/dev/null || true)
"/usr/local/bin/${PROJECT_NAME}" --service restart
__casanon_incus_check 'service becomes active after restart' __casanon_incus_wait_for 60 __casanon_incus_service_active || true
__casanon_incus_check 'health API responds after restart' __casanon_incus_wait_for 60 __casanon_incus_health_ready || true
new_pid=$(__casanon_incus_service_pid 2>/dev/null || true)
if [[ -n ${old_pid} && -n ${new_pid} && ${old_pid} != "${new_pid}" ]]; then
  __casanon_incus_pass 'restart replaces the server process'
else
  __casanon_incus_fail 'restart replaces the server process'
fi

"/usr/local/bin/${PROJECT_NAME}" --service stop
__casanon_incus_check 'service stops' __casanon_incus_wait_for 30 __casanon_incus_service_stopped || true
__casanon_incus_check 'health endpoint is closed while stopped' bash -c '! curl --fail --silent --max-time 3 "$1" >/dev/null' _ "${api}"
"/usr/local/bin/${PROJECT_NAME}" --service start
__casanon_incus_check 'service starts' __casanon_incus_wait_for 60 __casanon_incus_service_active || true
__casanon_incus_check 'health API responds after start' __casanon_incus_wait_for 60 __casanon_incus_health_ready || true

__casanon_incus_check 'Tor package is installed' command -v tor
__casanon_incus_check 'Tor enabled state is true' test "$(__casanon_incus_feature_bool tor enabled)" = true
case "$(__casanon_incus_feature tor status)" in
  starting|healthy|unavailable) __casanon_incus_pass 'Tor status uses a contract value' ;;
  *) __casanon_incus_fail 'Tor status uses a contract value' ;;
esac
if __casanon_incus_wait_for "${TOR_WAIT}" __casanon_incus_tor_healthy; then
  __casanon_incus_check 'Tor hostname is a v3 onion address' bash -c '[[ "$1" =~ ^[a-z2-7]{56}\.onion$ ]]' _ "$(__casanon_incus_feature tor hostname)"
  __casanon_incus_check 'Tor health check is ok' test "$(__casanon_incus_health | jq -r '.checks.tor')" = ok
  __casanon_incus_check 'Tor hostname persisted' test -s "/var/lib/${INTERNAL_ORG}/${INTERNAL_NAME}/tor/site/hostname"
  __casanon_incus_check 'Tor config directory is mode 0700' test "$(stat -c %a "${config_dir}/tor")" = 700
  __casanon_incus_check 'Tor data directory is mode 0700' test "$(stat -c %a "${data_dir}/tor")" = 700
  __casanon_incus_check 'Tor site directory is mode 0700' test "$(stat -c %a "${data_dir}/tor/site")" = 700
elif [[ ${REQUIRE_OVERLAY} == 1 ]]; then
  __casanon_incus_fail "Tor did not become healthy in ${TOR_WAIT}s"
else
  printf 'SKIP: Tor bootstrap did not finish within %ss\n' "${TOR_WAIT}" >&2
fi

printf 'tor:\n  binary: /usr/local/libexec/casanon-incus-missing-tor\n' > "${config_dir}/server.d/50-no-tor.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${config_dir}/server.d/50-no-tor.yml"
chmod 0600 "${config_dir}/server.d/50-no-tor.yml"
"/usr/local/bin/${PROJECT_NAME}" --service restart
__casanon_incus_check 'health API responds without the Tor provider' __casanon_incus_wait_for 60 __casanon_incus_health_ready || true
__casanon_incus_check 'Tor without a provider is disabled' test "$(__casanon_incus_feature tor status)" = disabled
__casanon_incus_check 'Tor without a provider has enabled=false' test "$(__casanon_incus_feature_bool tor enabled)" = false
__casanon_incus_check 'Tor without a provider has an empty hostname' test -z "$(__casanon_incus_feature tor hostname)"
__casanon_incus_check 'Tor without a provider omits its health check' test "$(__casanon_incus_health | jq '.checks | has("tor")')" = false
rm -- "${config_dir}/server.d/50-no-tor.yml"
"/usr/local/bin/${PROJECT_NAME}" --service restart
__casanon_incus_check 'health API responds after restoring the Tor provider' __casanon_incus_wait_for 60 __casanon_incus_health_ready || true

__casanon_incus_check 'i2pd package is installed' command -v i2pd
__casanon_incus_check 'I2P is disabled by default in a system container' test "$(__casanon_incus_feature_bool i2p enabled)" = false
__casanon_incus_check 'disabled I2P status is disabled' test "$(__casanon_incus_feature i2p status)" = disabled
__casanon_incus_check 'disabled I2P has no health check' test "$(__casanon_incus_health | jq '.checks | has("i2p")')" = false
install -d -m 0700 "${config_dir}/server.d"
printf 'i2p:\n  enabled: true\n' > "${config_dir}/server.d/50-i2p.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${config_dir}/server.d" "${config_dir}/server.d/50-i2p.yml"
chmod 0600 "${config_dir}/server.d/50-i2p.yml"
"/usr/local/bin/${PROJECT_NAME}" --service restart
__casanon_incus_check 'health API responds after enabling I2P' __casanon_incus_wait_for 60 __casanon_incus_health_ready || true
__casanon_incus_check 'I2P drop-in enables the feature' test "$(__casanon_incus_feature_bool i2p enabled)" = true
__casanon_incus_check 'I2P uses i2pd' test "$(__casanon_incus_feature i2p provider)" = i2pd
case "$(__casanon_incus_feature i2p status)" in
  starting|healthy|unavailable) __casanon_incus_pass 'I2P status uses a contract value' ;;
  *) __casanon_incus_fail 'I2P status uses a contract value' ;;
esac
if __casanon_incus_wait_for "${I2P_WAIT}" __casanon_incus_i2p_ready; then
  i2p_health=${CASANON_INCUS_I2P_READY_HEALTH}
  __casanon_incus_check 'I2P hostname is a b32 address' bash -c '[[ "$1" =~ ^[a-z2-7]{52}\.b32\.i2p$ ]]' _ "$(jq -r '.features.i2p.hostname' <<<"${i2p_health}")"
  __casanon_incus_check 'I2P health check is ok' test "$(jq -r '.checks.i2p' <<<"${i2p_health}")" = ok
  __casanon_incus_check 'I2P destination key persisted' bash -c '[[ -n $(find "$1" -type f -size +0 -print -quit) ]]' _ "${data_dir}/i2p/site"
elif [[ ${REQUIRE_OVERLAY} == 1 ]]; then
  __casanon_incus_fail "I2P did not become healthy (status $(__casanon_incus_feature i2p status))"
else
  printf 'SKIP: I2P did not become healthy (status %s)\n' "$(__casanon_incus_feature i2p status)" >&2
fi

printf 'i2p:\n  binary: /usr/local/libexec/casanon-incus-missing-i2pd\n' > "${config_dir}/server.d/60-no-i2pd.yml"
chown "${INTERNAL_NAME}:${INTERNAL_NAME}" "${config_dir}/server.d/60-no-i2pd.yml"
chmod 0600 "${config_dir}/server.d/60-no-i2pd.yml"
"/usr/local/bin/${PROJECT_NAME}" --service restart
__casanon_incus_check 'health API responds without the I2P provider' __casanon_incus_wait_for 60 __casanon_incus_health_ready || true
__casanon_incus_check 'I2P without a provider is disabled' test "$(__casanon_incus_feature_bool i2p enabled)" = false
__casanon_incus_check 'I2P without a provider reports none' test "$(__casanon_incus_feature i2p provider)" = none
__casanon_incus_check 'I2P without a provider has no health check' test "$(__casanon_incus_health | jq '.checks | has("i2p")')" = false
rm -- "${config_dir}/server.d/60-no-i2pd.yml"
rm -- "${config_dir}/server.d/50-i2p.yml"
"/usr/local/bin/${PROJECT_NAME}" --service restart
__casanon_incus_check 'health API responds after removing the I2P override' __casanon_incus_wait_for 60 __casanon_incus_health_ready || true

health_response=$(__casanon_incus_health)
if grep -Eq -- '/(etc|var|home|config|data)/' <<<"${health_response}"; then
  __casanon_incus_fail 'health API does not disclose filesystem paths'
else
  __casanon_incus_pass 'health API does not disclose filesystem paths'
fi
if [[ ${failures} -ne 0 ]]; then
  printf '%s check(s) failed\n' "${failures}" >&2
  exit 1
fi
REMOTE_TESTS
}

__casanon_incus_wait_boot() {
  local instance=$1
  local mode=$2
  local attempt state
  for ((attempt = 0; attempt < 60; attempt++)); do
    if __casanon_incus_exec "${CASANON_INCUS_OPERATION_TIMEOUT}" "${instance}" true >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  if [[ ${mode} == systemd ]]; then
    for ((attempt = 0; attempt < 90; attempt++)); do
      state=$(__casanon_incus_exec "${CASANON_INCUS_OPERATION_TIMEOUT}" "${instance}" systemctl is-system-running 2>/dev/null || true)
      [[ -n ${state} && ${state} != starting ]] && return 0
      sleep 1
    done
  else
    for ((attempt = 0; attempt < 60; attempt++)); do
      __casanon_incus_exec "${CASANON_INCUS_OPERATION_TIMEOUT}" "${instance}" test -d /run/openrc && return 0
      sleep 1
    done
  fi
  return 1
}

__casanon_incus_run_mode() {
  local mode=$1
  local image instance
  if [[ ${mode} == systemd ]]; then
    image=images:debian/trixie
  else
    image="images:alpine/${CASANON_INCUS_ALPINE_STABLE}"
  fi
  instance="${CASANON_INCUS_NAME_PREFIX}-${mode}"
  CASANON_INCUS_INSTANCES+=("${instance}")

  printf 'Launching %s container from %s\n' "${mode}" "${image}"
  timeout "${CASANON_INCUS_OPERATION_TIMEOUT}" incus launch "${image}" "${instance}" \
    --network "${CASANON_INCUS_NETWORK}" \
    -c "limits.cpu=${CASANON_INCUS_CPU}" -c "limits.memory=${CASANON_INCUS_MEMORY}" \
    -c "limits.cpu.priority=${CASANON_INCUS_CPU_PRIORITY}"
  __casanon_incus_wait_boot "${instance}" "${mode}" || __casanon_incus_die "${instance} did not boot as ${mode}"

  if [[ ${mode} == systemd ]]; then
    __casanon_incus_exec "${CASANON_INCUS_INSTALL_TIMEOUT}" "${instance}" bash -c \
      'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq bash curl jq tor i2pd ca-certificates'
    __casanon_incus_exec "${CASANON_INCUS_OPERATION_TIMEOUT}" "${instance}" \
      systemctl disable --now tor.service tor@default.service i2pd.service >/dev/null 2>&1 || true
  else
    __casanon_incus_exec "${CASANON_INCUS_INSTALL_TIMEOUT}" "${instance}" sh -c \
      'apk_log=$(mktemp)
      trap '\''rm -f "$apk_log"'\'' EXIT
      attempt=1
      while [ "$attempt" -le 3 ]; do
        if apk add --no-cache bash curl jq tor i2pd ca-certificates >"$apk_log" 2>&1; then
          cat "$apk_log"
          exit 0
        fi
        if [ "$attempt" -eq 3 ]; then
          cat "$apk_log" >&2
          exit 1
        fi
        sleep 5
        attempt=$((attempt + 1))
      done
      exit 1'
    __casanon_incus_exec "${CASANON_INCUS_OPERATION_TIMEOUT}" "${instance}" sh -c \
      'rc-service tor stop >/dev/null 2>&1 || true
      rc-service i2pd stop >/dev/null 2>&1 || true
      rc-update del tor >/dev/null 2>&1 || true
      rc-update del i2pd >/dev/null 2>&1 || true'
  fi

  timeout "${CASANON_INCUS_OPERATION_TIMEOUT}" incus file push \
    "${CASANON_INCUS_BIN_DIR}/${CASANON_INCUS_PROJECT_NAME}" "${instance}/usr/local/bin/${CASANON_INCUS_PROJECT_NAME}"
  __casanon_incus_exec "${CASANON_INCUS_OPERATION_TIMEOUT}" "${instance}" \
    chmod 0755 "/usr/local/bin/${CASANON_INCUS_PROJECT_NAME}"
  if [[ -f ${CASANON_INCUS_BIN_DIR}/${CASANON_INCUS_PROJECT_NAME}-cli ]]; then
    timeout "${CASANON_INCUS_OPERATION_TIMEOUT}" incus file push \
      "${CASANON_INCUS_BIN_DIR}/${CASANON_INCUS_PROJECT_NAME}-cli" \
      "${instance}/usr/local/bin/${CASANON_INCUS_PROJECT_NAME}-cli"
    __casanon_incus_exec "${CASANON_INCUS_OPERATION_TIMEOUT}" "${instance}" \
      chmod 0755 "/usr/local/bin/${CASANON_INCUS_PROJECT_NAME}-cli"
  fi

  __casanon_incus_remote "${instance}" "${mode}"
  printf 'Restarting %s to check service persistence\n' "${instance}"
  timeout "${CASANON_INCUS_OPERATION_TIMEOUT}" incus restart "${instance}"
  __casanon_incus_wait_boot "${instance}" "${mode}" || __casanon_incus_die "${instance} did not return after restart"
  timeout "${CASANON_INCUS_RUN_TIMEOUT}" incus exec "${instance}" -- env INIT_MODE="${mode}" bash -s <<'PERSISTENCE_CHECK'
set -Ee -o pipefail
if [[ ${INIT_MODE} == systemd ]]; then
  service_file=/etc/systemd/system/casanon.service
else
  service_file=/etc/init.d/casanon
fi
health_api=http://127.0.0.1:8080/api/v1/server/healthz
__casanon_incus_health_ready() {
  curl --fail --silent --max-time 1 -H 'Accept: application/json' "${health_api}" |
    jq -e '.status' >/dev/null 2>&1
}
for ((attempt = 0; attempt < 60; attempt++)); do
  __casanon_incus_health_ready && break
  sleep 0.2
done
__casanon_incus_health_ready
if [[ ${INIT_MODE} == systemd ]]; then
  systemctl is-enabled --quiet casanon
  systemctl is-active --quiet casanon
else
  test -e /etc/runlevels/default/casanon
  rc-service casanon status
fi
"/usr/local/bin/casanon" --service --disable
if [[ ${INIT_MODE} == systemd ]]; then
  ! systemctl is-enabled --quiet casanon
  ! systemctl is-active --quiet casanon
else
  default_services=$(rc-update show default)
  [[ ! ${default_services} =~ (^|[[:space:]])casanon([[:space:]]|$) ]]
  ! rc-service casanon status >/dev/null 2>&1
fi
test -f "${service_file}"
"/usr/local/bin/casanon" --service --install
"/usr/local/bin/casanon" --service --uninstall <<<y
test ! -e "${service_file}"
test ! -d /var/lib/webappsgo/casanon
PERSISTENCE_CHECK
}

__casanon_incus_main() {
  local mode
  local modes=()
  if [[ $# -gt 1 ]]; then
    printf 'Usage: %s [systemd|openrc|all]\n' "${0##*/}" >&2
    return 2
  fi
  case ${1:-all} in
    systemd | openrc) modes=("$1") ;;
    all) modes=(systemd openrc) ;;
    *)
      printf 'Usage: %s [systemd|openrc|all]\n' "${0##*/}" >&2
      return 2
      ;;
  esac
  if ! command -v incus >/dev/null 2>&1; then
    printf '%s\n' 'ERROR: Incus is required for the system-container test.' >&2
    return 69
  fi
  command -v docker >/dev/null 2>&1 || {
    printf '%s\n' 'ERROR: Docker is required to build test binaries.' >&2
    return 69
  }
  command -v timeout >/dev/null 2>&1 || {
    printf '%s\n' 'ERROR: timeout is required.' >&2
    return 69
  }

  mkdir -p -- "${CASANON_INCUS_RUNS_DIR}" "${CASANON_INCUS_GO_CACHE}" \
    "${CASANON_INCUS_GO_BUILD}" "${CASANON_INCUS_BIN_DIR}"
  trap __casanon_incus_cleanup EXIT INT TERM

  timeout "${CASANON_INCUS_OPERATION_TIMEOUT}" incus network create \
    "${CASANON_INCUS_NETWORK}"
  CASANON_INCUS_NETWORK_CREATED=1

  timeout -k 30 "${CASANON_INCUS_DOCKER_TIMEOUT}" docker run --rm --no-healthcheck \
    --name "${CASANON_INCUS_BUILD_NAME}" --memory=8g --cpus=2 --cpu-shares=256 \
    -v "${CASANON_INCUS_PROJECT_DIR}:/app" -v "${CASANON_INCUS_PROJECT_TMP_DIR}:${CASANON_INCUS_PROJECT_TMP_DIR}" \
    -v "${CASANON_INCUS_GO_CACHE}:/usr/local/share/go/pkg/mod" \
    -v "${CASANON_INCUS_GO_BUILD}:/usr/local/share/go/cache" -w /app \
    -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
    -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false casjaysdev/go:latest sh -c \
    'go mod download && go build -buildvcs=false -gcflags "all=-N -l" -o "$1/casanon" ./src && go build -buildvcs=false -gcflags "all=-N -l" -o "$1/casanon-cli" ./src/client' \
    sh "${CASANON_INCUS_BIN_DIR}"

  for mode in "${modes[@]}"; do
    __casanon_incus_run_mode "${mode}"
  done
  printf 'Incus integration checks completed: %s\n' "${modes[*]}"
}

trap __casanon_incus_cleanup EXIT INT TERM
__casanon_incus_main "$@"

# ex: ts=2 sw=2 et filetype=sh

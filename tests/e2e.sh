#!/usr/bin/env bash
# shellcheck shell=bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
##@Version           :  202612180936-git
# @@License          :  MIT
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Thursday, December 17, 2026 12:43 EST
# @@File             :  e2e.sh
# @@Description      :  Run the browser-based E2E suite with isolated Chromium.
# @@Changelog        :  Isolate E2E browser tests and clean successful run artifacts.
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

set -eo pipefail

CASANON_E2E_SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
CASANON_E2E_PROJECT_DIR=$(cd -- "${CASANON_E2E_SCRIPT_DIR}/.." && pwd)
CASANON_E2E_PROJECT_NAME=$(awk -F: '$1 == "project_name" { gsub(/[[:space:]]/, "", $2); print $2; exit }' "${CASANON_E2E_PROJECT_DIR}/IDEA.md")
CASANON_E2E_PROJECT_ORG=$(awk -F: '$1 == "project_org" { gsub(/[[:space:]]/, "", $2); print $2; exit }' "${CASANON_E2E_PROJECT_DIR}/IDEA.md")
CASANON_E2E_INTERNAL_NAME=$(awk -F: '$1 == "internal_name" { gsub(/[[:space:]]/, "", $2); print $2; exit }' "${CASANON_E2E_PROJECT_DIR}/IDEA.md")
CASANON_E2E_TEMP_ROOT=${TMPDIR:-${HOME}/.local/tmp}
CASANON_E2E_PROJECT_TMP_DIR=${PROJECT_TMP_DIR:-${CASANON_E2E_TEMP_ROOT}/${CASANON_E2E_PROJECT_ORG}/${CASANON_E2E_INTERNAL_NAME}}
CASANON_E2E_RUNS_DIR=${CASANON_E2E_PROJECT_TMP_DIR}/runs
CASANON_E2E_GO_CACHE=${GO_CACHE:-${CASANON_E2E_PROJECT_TMP_DIR}/go/mod}
CASANON_E2E_GO_BUILD=${GO_BUILD:-${CASANON_E2E_PROJECT_TMP_DIR}/go/build}
CASANON_E2E_TIMEOUT=${CASANON_E2E_TIMEOUT:-1800}
CASANON_E2E_DOCKER_TIMEOUT=${DOCKER_TIMEOUT:-3600}
CASANON_E2E_SUFFIX=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
CASANON_E2E_NETWORK=${CASANON_E2E_PROJECT_NAME}-e2e-${CASANON_E2E_SUFFIX}
CASANON_E2E_CHROME=${CASANON_E2E_PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
CASANON_E2E_TEST=${CASANON_E2E_PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
CASANON_E2E_DOWNLOAD=${CASANON_E2E_PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
CASANON_E2E_PORT=$((64000 + RANDOM % 1000))
CASANON_E2E_RUN_DIR=
CASANON_E2E_NETWORK_CREATED=0
CASANON_E2E_CHROME_CREATED=0
CASANON_E2E_TEST_CREATED=0

__casanon_e2e_cleanup() {
  local status=$?
  local cleanup_failed=0
  trap - EXIT INT TERM
  if [[ ${CASANON_E2E_TEST_CREATED} == 1 ]] && docker container inspect "${CASANON_E2E_TEST}" >/dev/null 2>&1; then
    timeout -k 30 60 docker container rm --force "${CASANON_E2E_TEST}" >/dev/null 2>&1 ||
      {
        printf 'ERROR: unable to remove E2E test container %s\n' "${CASANON_E2E_TEST}" >&2
        cleanup_failed=1
      }
  fi
  if [[ ${CASANON_E2E_CHROME_CREATED} == 1 ]] && docker container inspect "${CASANON_E2E_CHROME}" >/dev/null 2>&1; then
    timeout -k 30 60 docker container rm --force "${CASANON_E2E_CHROME}" >/dev/null 2>&1 ||
      {
        printf 'ERROR: unable to remove Chromium sidecar %s\n' "${CASANON_E2E_CHROME}" >&2
        cleanup_failed=1
      }
  fi
  if [[ ${CASANON_E2E_NETWORK_CREATED} == 1 ]] && docker network inspect "${CASANON_E2E_NETWORK}" >/dev/null 2>&1; then
    timeout -k 30 60 docker network rm "${CASANON_E2E_NETWORK}" >/dev/null 2>&1 ||
      {
        printf 'ERROR: unable to remove E2E network %s\n' "${CASANON_E2E_NETWORK}" >&2
        cleanup_failed=1
      }
  fi
  if [[ ${status} == 0 && -n ${CASANON_E2E_RUN_DIR} && -d ${CASANON_E2E_RUN_DIR} ]]; then
    rm -r -- "${CASANON_E2E_RUN_DIR}" || cleanup_failed=1
  elif [[ -n ${CASANON_E2E_RUN_DIR} && -d ${CASANON_E2E_RUN_DIR} ]]; then
    printf 'E2E failure artifacts retained at %s\n' "${CASANON_E2E_RUN_DIR}" >&2
  fi
  if [[ ${cleanup_failed} == 1 && ${status} == 0 ]]; then
    status=1
  fi
  exit "${status}"
}

trap __casanon_e2e_cleanup EXIT INT TERM

if ! command -v docker >/dev/null 2>&1; then
  printf '%s\n' 'Docker is required for browser E2E testing.' >&2
  exit 69
fi

if [[ -z ${CASANON_E2E_PROJECT_NAME} || -z ${CASANON_E2E_PROJECT_ORG} || -z ${CASANON_E2E_INTERNAL_NAME} ]]; then
  printf '%s\n' 'Project name, organization, and internal name are required in IDEA.md.' >&2
  exit 78
fi

mkdir -p -- "${CASANON_E2E_RUNS_DIR}" "${CASANON_E2E_GO_CACHE}" "${CASANON_E2E_GO_BUILD}"
CASANON_E2E_RUN_DIR=$(mktemp -d "${CASANON_E2E_RUNS_DIR}/${CASANON_E2E_INTERNAL_NAME}-XXXXXX")
chmod 0700 "${CASANON_E2E_RUN_DIR}"
timeout -k 30 "${CASANON_E2E_DOCKER_TIMEOUT}" docker run --rm --no-healthcheck \
  --name "${CASANON_E2E_DOWNLOAD}" \
  --memory="${DOCKER_MEM:-8g}" --cpus="${DOCKER_CPUS:-2}" \
  -v "${CASANON_E2E_PROJECT_DIR}:/app" \
  -v "${CASANON_E2E_PROJECT_TMP_DIR}:${CASANON_E2E_PROJECT_TMP_DIR}" \
  -v "${CASANON_E2E_GO_CACHE}:/usr/local/share/go/pkg/mod" \
  -v "${CASANON_E2E_GO_BUILD}:/usr/local/share/go/cache" -w /app \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache \
  -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 \
  casjaysdev/go:latest sh -c 'set -e; go mod download'

timeout -k 30 60 docker network create --internal "${CASANON_E2E_NETWORK}" >/dev/null
CASANON_E2E_NETWORK_CREATED=1
CASANON_E2E_TEST_CREATED=1
timeout -k 30 "${CASANON_E2E_DOCKER_TIMEOUT}" docker run --detach --no-healthcheck \
  --name "${CASANON_E2E_TEST}" --network "${CASANON_E2E_NETWORK}" \
  --memory="${DOCKER_MEM:-8g}" \
  --cpus="${DOCKER_CPUS:-2}" --cpu-shares="${DOCKER_CPU_SHARES:-256}" \
  -v "${CASANON_E2E_PROJECT_DIR}:/app" \
  -v "${CASANON_E2E_PROJECT_TMP_DIR}:${CASANON_E2E_PROJECT_TMP_DIR}" \
  -v "${CASANON_E2E_GO_CACHE}:/usr/local/share/go/pkg/mod" \
  -v "${CASANON_E2E_GO_BUILD}:/usr/local/share/go/cache" \
  -v "${CASANON_E2E_RUN_DIR}:/e2e-artifacts" -w /app \
  -e GOMODCACHE=/usr/local/share/go/pkg/mod \
  -e GOCACHE=/usr/local/share/go/cache -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 \
  -e E2E_PORT="${CASANON_E2E_PORT}" -e E2E_ARTIFACT_DIR=/e2e-artifacts \
  casjaysdev/go:latest sh -c 'while :; do sleep 3600; done' >/dev/null
CASANON_E2E_TEST_IP=$(timeout -k 30 60 docker inspect --format \
  '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${CASANON_E2E_TEST}")
if [[ -z ${CASANON_E2E_TEST_IP} ]]; then
  printf '%s\n' 'Could not determine the E2E test container IP address.' >&2
  exit 1
fi

CASANON_E2E_CHROME_CREATED=1
timeout -k 30 "${CASANON_E2E_DOCKER_TIMEOUT}" docker run --detach --no-healthcheck \
  --name "${CASANON_E2E_CHROME}" --network "${CASANON_E2E_NETWORK}" \
  --network-alias casanon-e2e-chrome --memory=2g --cpus=2 \
  chromedp/headless-shell:latest --ignore-certificate-errors >/dev/null
CASANON_E2E_BROWSER_IP=$(timeout -k 30 60 docker inspect --format \
  '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${CASANON_E2E_CHROME}")
if [[ -z ${CASANON_E2E_BROWSER_IP} ]]; then
  printf '%s\n' 'Could not determine the Chromium container IP address.' >&2
  exit 1
fi

timeout -k 30 "${CASANON_E2E_TIMEOUT}" docker exec \
  -e E2E_BROWSER_ENDPOINT="ws://${CASANON_E2E_BROWSER_IP}:9222" \
  -e E2E_BASE_URL="https://${CASANON_E2E_TEST_IP}:${CASANON_E2E_PORT}" \
  "${CASANON_E2E_TEST}" sh -c \
  'set -e; go test -count=1 -tags=e2e ./tests/e2e/...'

# ex: ts=2 sw=2 et filetype=sh

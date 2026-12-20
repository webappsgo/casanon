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
# @@Description      :  Configure and start the Casanon application container.
# @@Changelog        :  Add project metadata and namespaced logging.
# @@TODO             :  None
# @@Other            :  Container entrypoint; not a product CLI.
# @@Resource         :  None
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/bash
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2034
# - - - - - - - - - - - - - - - - - - - - - - - - -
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

CASANON_APP_NAME="casanon"
CASANON_APP_BIN="/usr/local/bin/${CASANON_APP_NAME}"

export TZ="${TZ:-America/New_York}"
export CONFIG_DIR="${CONFIG_DIR:-/config/${CASANON_APP_NAME}}"
export DATA_DIR="${DATA_DIR:-/data/${CASANON_APP_NAME}}"

__log() { echo "[entrypoint] $(date '+%Y-%m-%dT%H:%M:%S%z') $*"; }

__log "Starting ${CASANON_APP_NAME}..."

args=(--address "${LISTEN:-[::]}" --port "${PORT:-80}")
case "$(printf '%s' "${DEBUG:-false}" | tr '[:upper:]' '[:lower:]')" in
  true | yes | 1 | on | enable | enabled) args+=(--debug) ;;
esac

exec "${CASANON_APP_BIN}" "${args[@]}" "$@"

# ex: ts=2 sw=2 et filetype=sh

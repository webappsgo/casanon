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
# @@File             :  run_tests.sh
# @@Description      :  Run the Docker-only basic integration-test tier.
# @@Changelog        :  Run binary checks and an optional image contract.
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

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
"${script_dir}/docker.sh"

if [[ -n "${CASANON_TEST_IMAGE:-}" ]]; then
  "${script_dir}/image_contract.sh" "${CASANON_TEST_IMAGE}"
fi

# ex: ts=2 sw=2 et filetype=sh

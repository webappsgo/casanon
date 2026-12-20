#!/usr/bin/env sh
# shellcheck shell=sh
# - - - - - - - - - - - - - - - - - - - - - - - - -
# @@Author           :  Jason Hempstead
# @@Contact          :  git-admin@casjaysdev.pro
##@Version           :  202612180936-git
# @@License          :  MIT
# @@ReadME           :  docs/development.md
# @@Copyright        :  Copyright: (c) 2026 Jason Hempstead, Casjays Developments
# @@Created          :  Thursday, December 17, 2026 12:43 EST
# @@File             :  official-site.sh
# @@Description      :  Resolve and validate the official site build value.
# @@Changelog        :  Centralize CI official-site validation before export.
# @@TODO             :  None
# @@Other            :  CI helper; not a product CLI.
# @@Resource         :  None
# @@Terminal App     :  no
# @@sudo/root        :  no
# @@Template         :  shell/sh
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC1001,SC1003,SC2001,SC2003,SC2016,SC2031,SC2090,SC2115,SC2120,SC2155,SC2199,SC2229,SC2317,SC2329
# - - - - - - - - - - - - - - - - - - - - - - - - -
# shellcheck disable=SC2034
# - - - - - - - - - - - - - - - - - - - - - - - - -
APPNAME="${0##*/}"
# shellcheck disable=SC2034
VERSION="202612180936-git"
# shellcheck disable=SC2034
RUN_USER="${USER:-root}"
# shellcheck disable=SC2034
SET_UID="$(id -u)"
# shellcheck disable=SC2034
SCRIPT_SRC_DIR="${0%/*}"

set -e

fallback=${1:-}
if [ -f site.txt ]; then
  site=$(head -n 1 site.txt)
else
  site=$fallback
fi

case "$site" in
  '' | http://* | https://*) ;;
  *)
    printf '%s\n' 'OFFICIAL_SITE must be an http(s) URL' >&2
    exit 1
    ;;
esac
if printf '%s' "$site" | grep -q -- '[^A-Za-z0-9._~:/?#@!&()*+,;=%-]'; then
  printf '%s\n' 'OFFICIAL_SITE has characters outside a URL' >&2
  exit 1
fi
printf '%s' "$site"

# vim: set ts=2 sw=2 et filetype=sh:

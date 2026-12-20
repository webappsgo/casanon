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
# @@File             :  workflow-policy.sh
# @@Description      :  Check immutable pins in CI workflow files.
# @@Changelog        :  Follow project shell metadata and line length conventions.
# @@TODO             :  None
# @@Other            :  CI policy check; not a product CLI.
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
VERSION="202612180936-git"
# shellcheck disable=SC2034
RUN_USER="${SUDO_USER:-${USER:-root}}"
# shellcheck disable=SC2034
SET_UID="${UID:-$(id -u)}"
# shellcheck disable=SC2034
SCRIPT_SRC_DIR="${BASH_SOURCE[0]%/*}"

set -eo pipefail

script_dir=${BASH_SOURCE[0]%/*}
root=$(cd -- "$script_dir/../.." && pwd)
cd "$root"

failed=0

__check_image_pin() {
  local image=$1
  if [[ $image == casjaysdev/go:latest || $image == "\$BUILD_IMAGE" ]]; then
    return 0
  fi
  if [[ ! $image =~ @sha256:[[:xdigit:]]{64}$ ]]; then
    printf '::error file=.gitlab-ci.yml::Third-party image is not pinned by digest: %s\n' "$image" >&2
    failed=1
  fi
}

while IFS= read -r -d '' file; do
  while IFS= read -r line; do
    if [[ $line =~ ^[[:space:]]*-?[[:space:]]*uses:[[:space:]]*[^#[:space:]]+@([^#[:space:]]+) ]]; then
      revision=${BASH_REMATCH[1]}
      if [[ ! $revision =~ ^[[:xdigit:]]{40}$ ]]; then
        printf '::error file=%s::Action reference is not pinned to a 40-character commit SHA: %s\n' "$file" "$line" >&2
        failed=1
      fi
    fi
  done <"$file"
done < <(find .github .gitea .forgejo -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 2>/dev/null)

if grep -RhnE -- '^[[:space:]]*pull_request_target([[:space:]]*:|[[:space:]]*$)' .github/workflows .gitea/workflows .forgejo/workflows 2>/dev/null; then
  printf '%s\n' '::error::pull_request_target is forbidden for untrusted code paths.' >&2
  failed=1
fi

while IFS= read -r -d '' file; do
  if ! awk '
    /^[[:space:]]*-[[:space:]]*uses:[[:space:]]*docker\/build-push-action@/ { action = 1; provenance = 0; next }
    action && /^[[:space:]]*-[[:space:]]*uses:/ { if (!provenance) exit 1; action = 0 }
    action && /^[[:space:]]*provenance:[[:space:]]*false([[:space:]#]|$)/ { provenance = 1 }
    END { if (action && !provenance) exit 1 }
  ' "$file"; then
    printf '::error file=%s::docker/build-push-action must set provenance: false.\n' "$file" >&2
    failed=1
  fi
done < <(find .github .gitea .forgejo -type f \( -name '*.yml' -o -name '*.yaml' \) -print0 2>/dev/null)

if [[ -f .gitlab-ci.yml ]]; then
  image_block=0
  service_block=0
  while IFS= read -r line; do
    if [[ $line =~ ^[[:space:]]{2}image:[[:space:]]*$ ]]; then
      image_block=1
      service_block=0
      continue
    fi
    if [[ $line =~ ^[[:space:]]{2}services:[[:space:]]*$ ]]; then
      image_block=0
      service_block=1
      continue
    fi
    if [[ $line =~ ^[[:space:]]{2}[[:alnum:]_-]+: ]]; then
      image_block=0
      service_block=0
    fi
    if [[ $line =~ ^[[:space:]]{2}image:[[:space:]]*([^[:space:]#]+) ]]; then
      __check_image_pin "${BASH_REMATCH[1]}"
    elif ((image_block)) && [[ $line =~ ^[[:space:]]{4}name:[[:space:]]*([^[:space:]#]+) ]]; then
      __check_image_pin "${BASH_REMATCH[1]}"
    elif ((service_block)) && [[ $line =~ ^[[:space:]]{4}-[[:space:]]*name:[[:space:]]*([^[:space:]#]+) ]]; then
      __check_image_pin "${BASH_REMATCH[1]}"
    fi
  done <.gitlab-ci.yml
fi

if [[ -f Jenkinsfile ]]; then
  while IFS= read -r image; do
    [[ -z $image || $image == casjaysdev/go:latest ]] && continue
    if [[ ! $image =~ @sha256:[[:xdigit:]]{64}$ ]]; then
      printf '::error file=Jenkinsfile::Third-party image is not pinned by digest: %s\n' "$image" >&2
      failed=1
    fi
  done < <(awk '
    /docker run([[:space:]]|\\)/ { capture = 1; command = "" }
    capture {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      continued = line ~ /\\[[:space:]]*$/
      sub(/[[:space:]]*\\[[:space:]]*$/, "", line)
      command = command " " line
      if (!continued) {
        sub(/^.*docker run[[:space:]]+/, "", command)
        gsub(/\$\([^)]*\)/, " ", command)
        gsub(/"/, " ", command)
        n = split(command, fields, /[[:space:]]+/)
        for (i = 1; i <= n; i++) {
          if (fields[i] == "-v" || fields[i] == "-w" || fields[i] == "-e" ||
              fields[i] == "--name" || fields[i] == "--network" ||
              fields[i] == "--user" || fields[i] == "--mount" ||
              fields[i] == "--platform" || fields[i] == "--entrypoint" ||
              fields[i] == "--cpus" || fields[i] == "--memory" || fields[i] == "-p") {
            i++
          } else if (fields[i] !~ /^-/ && fields[i] != "" && fields[i] != "\\") {
            print fields[i]
            break
          }
        }
        capture = 0
      }
    }
  ' Jenkinsfile)
fi

if [[ $failed -ne 0 ]]; then
  exit 1
fi

printf 'Workflow policy %s passed: all third-party actions and CI images use immutable pins.\n' "$VERSION"

# vim: set ts=2 sw=2 et filetype=sh:

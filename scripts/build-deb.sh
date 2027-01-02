#!/usr/bin/env bash
# Keep the original Ubuntu-only entry point.
set -eu
[[ $# == 1 ]] || { echo 'Expected one stable SemVer tag' >&2; exit 2; }
exec "$(dirname "$0")/build-packages.sh" "$1" deb

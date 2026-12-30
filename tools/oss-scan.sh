#!/usr/bin/env bash
# Fails when a tree holds what must not be published: private host names and
# addresses of the author's networks, names of private projects, and anything
# shaped like a key, a token or a password. See tools/ossscan/main.go.
#
#   tools/oss-scan.sh            the files git would commit in this repository
#   tools/oss-scan.sh <dir>      every file under <dir> (or what git would commit there)
#
# The denied names and addresses are a private list that is never in the tree
# (tools/ossscan/main.go says why and what an entry is): OSS_SCAN_DENY=<file>,
# by default ~/.config/free-proxy-collector/oss-deny when it exists, or
# OSS_SCAN_DENY_LIST=<entries> (a CI secret). OSS_SCAN_EXTRA=<file> adds plain
# regular expressions. Without any of them only key shapes are checked.
set -euo pipefail

default_deny="${XDG_CONFIG_HOME:-$HOME/.config}/free-proxy-collector/oss-deny"
if [ -z "${OSS_SCAN_DENY:-}" ] && [ -f "$default_deny" ]; then
	export OSS_SCAN_DENY="$default_deny"
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dir="${1:-$root}"
dir="$(cd "$dir" && pwd)"
cd "$root"
exec go run ./tools/ossscan "$dir"

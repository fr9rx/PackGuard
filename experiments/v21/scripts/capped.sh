#!/usr/bin/env bash
set -euo pipefail
usage="usage: capped.sh <most memory, such as 1500M> <command> [arguments]"
most="${1:?$usage}"
shift
[ "$#" -gt 0 ] || { echo "$usage" >&2; exit 2; }
exec systemd-run --quiet --scope -p "MemoryMax=$most" -p MemorySwapMax=0 choom -n 1000 -- nice -n 5 "$@"

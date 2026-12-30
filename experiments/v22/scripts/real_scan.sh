#!/usr/bin/env bash
set -euo pipefail
usage="usage: real_scan.sh <new work folder> <packguard> <malware file without rules> <harmless file> <rules> <lists folder> <percent of false alarms>..."
[ "$#" -ge 7 ] || { echo "$usage" >&2; exit 2; }
older="$(cd "$(dirname "$0")" && pwd)/../../v21/scripts"
program="$(realpath "$2")" malware="$(realpath "$3")" harmless="$(realpath "$4")" rules="$(realpath "$5")" lists="$(realpath "$6")"
mkdir -p "$1"
cd "$1"
shift 6
first() { choom -n 1000 -- nice -n 5 "$@"; }
date +%T
for side in M H; do
    rm -rf "limits_$side"
    mkdir "limits_$side"
    { grep "^$side" "$lists/check.txt" || true; } | cut -c3- | xargs -r ln -s -t "limits_$side"
done
"$program" rules --model "$malware" --set "$rules" -o ruled.model
first "$program" light --limits --model ruled.model --model "$harmless" -j 3 -B limits_H limits_M 2>&1 | grep -v measured
sha256sum "$program" ruled.model "$harmless" > made_with.txt
date +%T
for percent in "$@"; do
    for name in check late; do
        out="scan_${name}_$percent"
        cut -c3- "$lists/$name.txt" | first "$program" scan --mode light --model ruled.model --model "$harmless" --false-alarms "$percent" -j 3 --jobs \
            > "$out.jsonl" 2> "$out.err" || [ "$?" -eq 1 ]
        echo "== $name at $percent%"
        first python3 "$older/scan_table.py" "$out.jsonl" "$lists/$name.txt"
        date +%T
    done
done
echo "real scan done"

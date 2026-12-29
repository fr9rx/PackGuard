#!/usr/bin/env bash
set -euo pipefail
usage="usage: add_maps.sh <folder with add_maps and packguard> <malware file> <its list> <harmless file> <its list> <check list>"
[ "$#" -eq 6 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
cd "$1"
date +%T
"$here/capped.sh" 1200M ./add_maps "$2" malware.model 1 < "$3" &
first=$!
"$here/capped.sh" 1800M ./add_maps "$4" harmless.model 2 < "$5"
wait "$first"
date +%T
ls -l malware.model harmless.model
for side in M H; do
    rm -rf "limits_$side"
    mkdir "limits_$side"
    { grep "^$side" "$6" || true; } | cut -c3- | xargs -r ln -s -t "limits_$side"
done
"$here/capped.sh" 2500M ./packguard light --limits --model malware.model --model harmless.model -j 3 -B limits_H limits_M
date +%T
echo finished

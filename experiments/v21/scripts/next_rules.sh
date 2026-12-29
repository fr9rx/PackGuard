#!/usr/bin/env bash
set -euo pipefail
usage="usage: next_rules.sh <work folder> <lists folder> <malware file without maps> <harmless file without maps> [changed rule]..."
[ "$#" -ge 4 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
cd "$1"
lists="$2" malware="$3" harmless="$4"
shift 4
date +%T
"$here/capped.sh" 2500M python3 "$here/retry.py" ./packguard rules/light.txt tried.jsonl --changed "$@" --actions env.one --out tried_now.jsonl
grep -F /malware/ tried_now.jsonl > tried_m.jsonl
grep -F /benign/ tried_now.jsonl > tried_h.jsonl
python3 "$here/set_points.py" rules/light.txt --malware tried_m.jsonl --harmless tried_h.jsonl --leave-out not_harmless.txt --hard hard_plain.txt --out light_set.txt > points.txt
tail -1 points.txt
date +%T
cat "$lists/count_m.txt" "$lists/added_m.txt" > listed_m.txt
grep -vFf not_harmless.txt "$lists/count_h.txt" > listed_h.txt
"$here/capped.sh" 1000M ./add_maps "$malware" malware.model 1 < listed_m.txt &
first=$!
"$here/capped.sh" 1700M ./add_maps "$harmless" harmless.model 2 < listed_h.txt
wait "$first"
date +%T
"$here/with_rules.sh" "$PWD" light_set.txt "$lists/check.txt" "$lists/late.txt" "$lists/check.txt"

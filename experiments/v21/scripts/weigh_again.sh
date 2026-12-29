#!/usr/bin/env bash
set -euo pipefail
usage="usage: weigh_again.sh <work folder of all_maps.sh, with hard_plain.txt> <answers on counted malware> <answers on counted harmless packages> <rules>"
[ "$#" -eq 4 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
cd "$1"
malware="$2" harmless="$3" rules="$4"
date +%T
python3 - "$harmless" listed_h.txt > untried_h.txt <<'END'
import json, sys
tried = {json.loads(line)["package"] for line in open(sys.argv[1], encoding="utf-8") if '"package"' in line}
listed = (line[2:].rstrip("\n") for line in open(sys.argv[2], encoding="utf-8"))
print("\n".join(path for path in listed if path not in tried))
END
wc -l untried_h.txt
"$here/capped.sh" 2000M ./packguard rules --check "$rules" -j 3 - < untried_h.txt > tried_fresh_h.jsonl
cat "$harmless" tried_fresh_h.jsonl > tried_all_h.jsonl
python3 "$here/set_points.py" "$rules" --malware "$malware" --harmless tried_all_h.jsonl --leave-out not_harmless.txt --hard hard_plain.txt --out weighed.txt > points.txt
tail -1 points.txt
date +%T
echo "weighed"

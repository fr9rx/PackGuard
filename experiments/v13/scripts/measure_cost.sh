#!/usr/bin/env bash
set -uo pipefail

CURVE="${CURVE:-$HOME/pg-curve}"
SEED="${SEED:-20261114}"
RUN="${RUN:-p100}"
WORK="${WORK:-$HOME/pg-ast}"
THREADS="${THREADS:-3}"
MEMORY="${MEMORY:-3500M}"
PER_SET="${PER_SET:-5}"
PACKGUARD="${PACKGUARD:-$WORK/bin/packguard}"
AST_THRESHOLD="${AST_THRESHOLD:?set AST_THRESHOLD to the calibrated threshold}"
OUT="${OUT:-$WORK/cost}"

timer='
import resource, subprocess, sys, time
start = time.time()
status = subprocess.call(sys.argv[2:])
peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
with open(sys.argv[1], "w") as f:
    f.write("%.1f %d" % (time.time() - start, peak))
sys.exit(status)
'
base="$CURVE/seed$SEED/$RUN"
mkdir -p "$OUT"
packages=()
for dir in "$CURVE/test"/*/; do
    while IFS= read -r name; do
        packages+=("$dir$name")
    done < <(ls "$dir" | awk -v n="$PER_SET" 'NR <= n')
done

measure() {
    local label="$1" pass="$2"
    shift 2
    mkdir -p "$OUT/reports_$label"
    systemd-run --scope --quiet -p "MemoryMax=$MEMORY" -p MemorySwapMax=0 \
        python3 -I -c "$timer" "$OUT/time.txt" \
        "$PACKGUARD" scan --mode known "$@" -j "$THREADS" -B "$base/benign" -d "$OUT/reports_$label" \
        "$base/malware" "${packages[@]}" >/dev/null 2>"$OUT/scan_$label.log"
    echo "$label $pass status $? seconds_and_peak_kb $(cat "$OUT/time.txt")"
}

echo "${#packages[@]} packages, $PER_SET from each set"
measure off 1
measure on 1 -a "$AST_THRESHOLD"
measure on 2 -a "$AST_THRESHOLD"
measure off 2
echo "ALL DONE $(date -Is)"

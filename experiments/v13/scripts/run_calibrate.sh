#!/usr/bin/env bash
set -uo pipefail

CURVE="${CURVE:-$HOME/pg-curve}"
SEED="${SEED:-20261114}"
RUN="${RUN:-p100}"
WORK="${WORK:-$HOME/pg-ast}"
OUT="${OUT:-$WORK/calibrate}"
THREADS="${THREADS:-3}"
MEMORY="${MEMORY:-3500M}"
PACKGUARD="${PACKGUARD:-$WORK/bin/packguard}"

base="$CURVE/seed$SEED/$RUN"
mkdir -p "$OUT"
if [ -s "$OUT/calibration.json" ]; then
    echo "$OUT/calibration.json exists; not calibrating twice"
    exit 1
fi
echo "$(date -Is) calibrate start"
start=$(date +%s)
systemd-run --scope --quiet -p "MemoryMax=$MEMORY" -p MemorySwapMax=0 \
    "$PACKGUARD" calibrate -B "$base/benign" --sample 2000 --seed 1 --recall-tolerance 1 \
    --ast 1 --alarm-tolerance 1 -j "$THREADS" \
    --packages "$OUT/packages.csv" -o "$OUT/calibration.json" "$base/malware" 2>&1 | tee "$OUT/calibrate.log"
status=${PIPESTATUS[0]}
echo "$(( $(date +%s) - start )) $status" > "$OUT/seconds.txt"
echo "ALL DONE $(date -Is) status=$status"
exit "$status"

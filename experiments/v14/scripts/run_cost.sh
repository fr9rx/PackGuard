#!/usr/bin/env bash
set -uo pipefail

CURVE="${CURVE:-$HOME/pg-curve}"
SEED="${SEED:-20261114}"
RUN="${RUN:-p100}"
WORK="${WORK:-$HOME/pg-deobf}"
THREADS="${THREADS:-3}"
MEMORY="${MEMORY:-3500M}"
COUNT="${COUNT:-100}"
PACKGUARD="${PACKGUARD:-$WORK/bin/packguard}"
TARGETS="${TARGETS:-$WORK/realtools/targets}"
MANIFEST="${MANIFEST:-$WORK/realtools/manifest.json}"
MODE="${MODE:?set MODE to the chosen mode, only or both}"
CALIBRATION_OFF="${CALIBRATION_OFF:-$HOME/pg-k-nearest/calibrate/calibration.json}"
CALIBRATION_ON="${CALIBRATION_ON:-$WORK/calibrate-$MODE/calibration.json}"
OUT="${OUT:-$WORK/cost}"
read -r -a extra <<< "${EXTRA:-}"

timer='
import re, resource, subprocess, sys, time
out, log = sys.argv[1], sys.argv[2]
start = time.time()
with open(log, "wb") as f:
    status = subprocess.call(sys.argv[3:], stdout=subprocess.DEVNULL, stderr=f)
total = time.time() - start
peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
with open(log, encoding="utf-8", errors="replace") as f:
    text = f.read()
loading = sum(float(s) for s in re.findall(r"loaded in ([0-9.]+) s", text))
with open(out, "w") as f:
    f.write("total=%.1f loading=%.1f scan=%.1f peak_kb=%d warnings=%d" % (
        total, loading, total - loading, peak, text.count("packguard: warning")))
sys.exit(status)
'
names='
import json, sys
manifest = json.load(open(sys.argv[1], encoding="utf-8"))
count, targets = int(sys.argv[2]), sys.argv[3]
for side, variant in (("benign", "original"), ("malware", "v5.12.2-default")):
    for name in manifest[side]["chosen"][:count]:
        print("%s/%s-%s/%s" % (targets, side, variant, name))
'
base="$CURVE/seed$SEED/$RUN"
for file in "$CALIBRATION_OFF" "$CALIBRATION_ON" "$MANIFEST"; do
    if [ ! -s "$file" ]; then
        echo "missing $file"
        exit 1
    fi
done
mkdir -p "$OUT"
mapfile -t packages < <(python3 -I -c "$names" "$MANIFEST" "$COUNT" "$TARGETS" | tr -d '\r')
if [ "${#packages[@]}" -ne $((2 * COUNT)) ]; then
    echo "${#packages[@]} packages in $MANIFEST, not $((2 * COUNT))"
    exit 1
fi
for dir in "${packages[@]}"; do
    if [ ! -d "$dir" ]; then
        echo "no package folder $dir"
        exit 1
    fi
done
failed=0

measure() {
    local clean="$1" pass="$2" calibration="$CALIBRATION_OFF"
    local label="off"
    if [ "$clean" != off ]; then
        calibration="$CALIBRATION_ON"
        label="on"
    fi
    mkdir -p "$OUT/reports_$label"
    rm -f "$OUT/time.txt"
    systemd-run --scope --quiet -p "MemoryMax=$MEMORY" -p MemorySwapMax=0 \
        python3 -I -c "$timer" "$OUT/time.txt" "$OUT/scan_${label}_$pass.log" \
        "$PACKGUARD" scan --mode known -C "$calibration" --clean "$clean" ${extra[@]+"${extra[@]}"} \
        -j "$THREADS" -B "$base/benign" -d "$OUT/reports_$label" "$base/malware" "${packages[@]}"
    local status=$?
    local line
    line="$(cat "$OUT/time.txt")"
    echo "run=$label pass=$pass status=$status $line"
    if [ "$status" -ne 0 ] || [[ "$line" != *"warnings=0" ]]; then
        failed=1
    fi
}

echo "${#packages[@]} packages: $COUNT benign originals and $COUNT malware after 5.12.2 default, mode $MODE"
measure off 1
measure "$MODE" 1
measure "$MODE" 2
measure off 2
echo "ALL DONE $(date -Is) failed=$failed"
exit "$failed"

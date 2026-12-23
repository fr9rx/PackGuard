#!/usr/bin/env bash
set -uo pipefail

CURVE="${CURVE:-$HOME/pg-curve}"
SEED="${SEED:-20261114}"
RUN="${RUN:-p100}"
WORK="${WORK:-$HOME/pg-deobf}"
THREADS="${THREADS:-3}"
MEMORY="${MEMORY:-3500M}"
PACKGUARD="${PACKGUARD:-$WORK/bin/packguard}"
SETS="${SETS:-$CURVE/test}"
MODE="${MODE:?set MODE to off, only or both}"
OUT="${OUT:?set OUT to the report folder}"
CALIBRATION="${CALIBRATION:?set CALIBRATION to a calibration.json}"
read -r -a extra <<< "${EXTRA:-}"

case "$MODE" in
    off | only | both) ;;
    *)
        echo "MODE is off, only or both, not $MODE"
        exit 2
        ;;
esac
base="$CURVE/seed$SEED/$RUN"

scan() {
    systemd-run --scope --quiet -p "MemoryMax=$MEMORY" -p MemorySwapMax=0 \
        "$PACKGUARD" scan --mode known -C "$CALIBRATION" --clean "$MODE" ${extra[@]+"${extra[@]}"} \
        -j "$THREADS" -B "$base/benign" "$@"
}

if [ ! -s "$CALIBRATION" ]; then
    echo "no calibration at $CALIBRATION"
    exit 1
fi
mkdir -p "$OUT" "$OUT.preflight/pkg@1.0.0"
printf 'module.exports = function add(a, b) { return a + b; };\n' > "$OUT.preflight/pkg@1.0.0/index.js"
scan -o "$OUT.preflight/report.json" "$base/malware" "$OUT.preflight/pkg@1.0.0" 2>"$OUT.preflight/scan.log"
if [ $? -ne 0 ] || grep -q "warning" "$OUT.preflight/scan.log"; then
    echo "the calibration does not fit this scan, or it failed; no package was scored"
    tail -5 "$OUT.preflight/scan.log"
    exit 1
fi
failed=0
for dir in "$SETS"/*/; do
    cat="$(basename "$dir")"
    report="$OUT/$cat"
    if [ -e "$report.done" ]; then
        echo "$(date -Is) $cat skip (done)"
        continue
    fi
    echo "$(date -Is) $cat start"
    mkdir -p "$report"
    start=$(date +%s)
    scan -d "$report" "$base/malware" "$SETS/$cat"/* >/dev/null 2>"$report.log"
    status=$?
    secs=$(( $(date +%s) - start ))
    if [ "$status" -eq 0 ] && ! grep -q "packguard: warning" "$report.log"; then
        echo "$secs $status" > "$report.done"
        echo "$(date -Is) $cat finished ${secs}s"
    else
        failed=1
        echo "$(date -Is) $cat FAILED status=$status after ${secs}s"
    fi
done
echo "ALL DONE $(date -Is) failed=$failed"
exit "$failed"

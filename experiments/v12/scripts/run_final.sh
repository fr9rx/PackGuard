#!/usr/bin/env bash
set -uo pipefail

CURVE="${CURVE:-$HOME/pg-curve}"
SEED="${SEED:-20261114}"
RUN="${RUN:-p100}"
WORK="${WORK:-$HOME/pg-k-nearest}"
OUT="${OUT:-$WORK/final/$RUN}"
THREADS="${THREADS:-3}"
PACKGUARD="${PACKGUARD:-$WORK/bin/packguard}"
CALIBRATION="${CALIBRATION:-$WORK/calibrate/calibration.json}"

base="$CURVE/seed$SEED/$RUN"
if [ ! -s "$CALIBRATION" ]; then
    echo "no calibration at $CALIBRATION"
    exit 1
fi
mkdir -p "$OUT" "$OUT.preflight/pkg@1.0.0"
printf 'module.exports = function add(a, b) { return a + b; };\n' > "$OUT.preflight/pkg@1.0.0/index.js"
"$PACKGUARD" scan --mode known -C "$CALIBRATION" -j "$THREADS" -B "$base/benign" -o "$OUT.preflight/report.json" \
    "$base/malware" "$OUT.preflight/pkg@1.0.0" 2>"$OUT.preflight/scan.log"
if [ $? -ne 0 ] || grep -q "warning" "$OUT.preflight/scan.log"; then
    echo "the calibration does not fit this scan; no test set was scored"
    grep "warning" "$OUT.preflight/scan.log"
    exit 1
fi
for dir in "$CURVE"/test/*/; do
    cat="$(basename "$dir")"
    report="$OUT/$cat"
    if [ -e "$report.done" ]; then
        echo "$(date -Is) $RUN $cat skip (done)"
        continue
    fi
    echo "$(date -Is) $RUN $cat start"
    rm -rf "$report"
    mkdir -p "$report"
    start=$(date +%s)
    "$PACKGUARD" scan --mode known -C "$CALIBRATION" -j "$THREADS" -B "$base/benign" -d "$report" \
        "$base/malware" "$CURVE/test/$cat"/* >/dev/null 2>"$report.log"
    status=$?
    secs=$(( $(date +%s) - start ))
    if grep -q "packguard: warning" "$report.log"; then
        echo "$(date -Is) $RUN $cat STOPPED: the calibration no longer fits the references"
        exit 1
    elif [ "$status" -eq 0 ]; then
        echo "$secs $status" > "$report.done"
        echo "$(date -Is) $RUN $cat finished ${secs}s"
    else
        echo "$(date -Is) $RUN $cat FAILED status=$status after ${secs}s"
    fi
done
echo "ALL DONE $(date -Is)"

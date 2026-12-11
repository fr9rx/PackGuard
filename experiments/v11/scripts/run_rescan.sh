#!/usr/bin/env bash
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CURVE="${CURVE:-$HOME/pg-curve}"
SEED="${SEED:-20261114}"
RUN="${RUN:-p100}"
OUT="${OUT:-$HOME/pg-norm-floor/rescan/$RUN}"
THREADS="${THREADS:-3}"
PACKGUARD="${PACKGUARD:-$HOME/pg-norm-floor/bin/packguard}"

base="$CURVE/seed$SEED/$RUN"
mkdir -p "$OUT"
"$PACKGUARD" -h 2>&1 | grep -q -- "-M  leave normalised-view chunks" || { echo "$PACKGUARD has no -M"; exit 1; }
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
    "$PACKGUARD" --mode known -j "$THREADS" -B "$base/benign" -d "$report" "$base/malware" "$CURVE/test/$cat"/* >/dev/null 2>"$report.log"
    status=$?
    secs=$(( $(date +%s) - start ))
    if [ "$status" -eq 0 ]; then
        echo "$secs $status" > "$report.done"
        echo "$(date -Is) $RUN $cat finished ${secs}s"
    else
        echo "$(date -Is) $RUN $cat FAILED status=$status after ${secs}s"
    fi
done
echo "ALL DONE $(date -Is)"

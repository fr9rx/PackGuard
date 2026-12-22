#!/usr/bin/env bash
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CURVE="${CURVE:-$HOME/pg-curve}"
SEED="${SEED:-20261114}"
RUN="${RUN:-p100}"
WORK="${WORK:-$HOME/pg-k-nearest}"
OUT="${OUT:-$WORK/r1_check}"
THREADS="${THREADS:-3}"
PACKGUARD="${PACKGUARD:-$WORK/bin/packguard}"

base="$CURVE/seed$SEED/$RUN"
duplicates="$(for dir in "$CURVE"/test/*/; do ls "$dir"; done | sort | uniq -d | wc -l)"
if [ "$duplicates" -ne 0 ]; then
    echo "$duplicates package folders appear in two test sets; one report folder cannot hold both"
    exit 1
fi
rm -rf "$OUT/reports"
mkdir -p "$OUT/reports"
cat > "$OUT/r1.json" <<'EOF'
{"rule": "R1", "k": 1, "malware_references": null, "benign_references": null,
 "limits": {"threshold": 0.70, "norm_threshold": 0.65, "script_threshold": 0.50, "margin": 0.10, "norm_margin": 0.07,
            "min_js_bytes": 256, "min_norm_bytes": 256, "candidates": 256, "benign_candidates": 64}}
EOF
echo "$(date -Is) R1 check start"
start=$(date +%s)
"$PACKGUARD" scan --mode known -C "$OUT/r1.json" -j "$THREADS" -B "$base/benign" -d "$OUT/reports" \
    "$base/malware" "$CURVE"/test/*/*/ >/dev/null 2>"$OUT/scan.log"
status=$?
echo "$(( $(date +%s) - start )) $status" > "$OUT/seconds.txt"
echo "$(date -Is) R1 check finished status=$status"
python3 -I "$HERE/compare_reports.py" --curve "$CURVE" --old "$HOME/pg-norm-floor/rescan/$RUN" \
    --new "$OUT/reports" --out "$OUT/r1_check.json"
echo "ALL DONE $(date -Is)"

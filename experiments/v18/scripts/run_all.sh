set -euo pipefail
base="${PG_GRAMMAR:-$HOME/pg-grammar}"
scripts="$base/repo/experiments/v18/scripts"
calibrated="$base/repo/experiments/v13/results/calibrate/packages.csv"
counted="${PG_COUNT:-$HOME/pg-count}/data"
work="$base/work"
results="$base/results"
mkdir -p "$work" "$results"

same_tokens() {
    "$base/bin/tokenise" js "$counted/js.list" "$work/js" 1
    for kind in symbols files vocab; do cmp "$work/js.$kind" "$counted/js.$kind"; done
    rm "$work/js.symbols" "$work/js.files" "$work/js.vocab"
    echo "the scanner still reads the same tokens as v15's corpus"
}

case "${1:?usage: run_all.sh prepare|folds|compare}" in
prepare)
    pids=()
    same_tokens & pids+=($!)
    python3 -I "$base/repo/experiments/v15/scripts/check_parts.py" "$counted/packages.json" & pids+=($!)
    python3 "$scripts/pick_targets.py" --data "$counted" --calibrated "$calibrated" --bin "$base/bin/packguard" \
        --work "$work" --out "$work/targets.json" & pids+=($!)
    for pid in "${pids[@]}"; do wait "$pid"; done
    ;;
folds)
    time python3 "$scripts/run_variants.py" --data "$counted" --bin "$base/bin" --calibrated "$calibrated" \
        --out "$work/runs"
    ;;
compare)
    time python3 "$scripts/compare.py" --data "$counted" --runs "$work/runs" --targets "$work/targets.json" \
        --out "$results/compare.json"
    ;;
esac
echo "STEP $1 DONE"

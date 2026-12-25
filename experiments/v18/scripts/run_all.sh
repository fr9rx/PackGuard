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

measure() {
    step="$1"
    shift
    python3 "$scripts/measure.py" "$step" --bin "$base/bin/packguard" --sets "$HOME/pg-curve/test" \
        --tools "$HOME/pg-ast/realtools" --work "$work/sets" "$@"
}

case "${1:?usage: run_all.sh prepare|folds|compare|ship|rules|sets|hits|clean}" in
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
ship)
    time python3 "$scripts/ship.py" --data "$counted" --compared "$results/compare.json" --groups "$work/runs/groups.txt" \
        --bin "$base/bin/grammar_score" --out "$work/ship" | tee "$results/ship.log"
    ;;
rules)
    "$base/bin/print_rules" > "$work/ship/texts.txt"
    python3 "$scripts/explain_rules.py" --rules "$work/ship/model1.rules" --texts "$work/ship/texts.txt" \
        --out "$results/rules.json"
    ;;
sets)
    measure sets --out "$results/measure.json" --old "$HOME/pg-ast/off" --references "$HOME/pg-curve/seed20261114/p100" \
        --calibration "$HOME/pg-k-nearest/calibrate/calibration.json" --calibrated "$calibrated" \
        --disjoint "$base/repo/experiments/v14/results/final/disjoint.json" --packages "$counted/packages.json" \
        --compared "$results/compare.json" \
        --scores "$work/ship/model1.r$(python3 -c "import json;print(json.load(open('$results/compare.json'))['to_ship']['rules']['rules'])").csv"
    ;;
hits)
    python3 "$scripts/count_hits.py" --reports "$work/sets/quick" --out "$results/hits.json"
    ;;
clean)
    measure clean --out "$results/clean.json"
    ;;
esac
echo "STEP $1 DONE"

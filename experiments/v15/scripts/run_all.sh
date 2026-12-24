set -euo pipefail
base="${PG_COUNT:-$HOME/pg-count}"
scripts="$base/repo/experiments/v15/scripts"
calibrated="$base/repo/experiments/v13/results/calibrate/packages.csv"
data="$base/data"

case "${1:?usage: run_all.sh prepare|folds|time|judge}" in
prepare)
    python3 "$scripts/prepare.py" lists --out "$data"
    "$base/bin/tokenise" js "$data/js.list" "$data/js" 2 & js=$!
    "$base/bin/tokenise" bytes "$data/scripts.list" "$data/scripts" 1 & sh=$!
    wait "$js"
    wait "$sh"
    python3 "$scripts/prepare.py" parts --out "$data" --jobs 3
    python3 -I "$scripts/check_parts.py" "$data/packages.json"
    ;;
folds)
    time python3 "$scripts/run_folds.py" --data "$data" --bin "$base/bin" --calibrated "$calibrated"
    ;;
time)
    time python3 "$scripts/run_folds.py" --data "$data" --bin "$base/bin" --calibrated "$calibrated" --time
    ;;
judge)
    python3 -I "$scripts/judge.py" --data "$data" --calibrated "$calibrated" --out "$base/results/primary"
    python3 -I "$scripts/judge.py" --data "$data" --calibrated "$calibrated" --out "$base/results/secondary" --whole
    "$base/bin/rule_check" < "$data/scripts.list" > "$data/rule.txt"
    python3 -I "$scripts/explain.py" --data "$data" --calibrated "$calibrated" --results "$base/results/primary" \
        --rule "$data/rule.txt" > "$base/results/explain.log"
    ;;
esac
echo "STEP $1 DONE"

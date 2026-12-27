set -euo pipefail
base="${PG_TRACE:-$HOME/pg-install-trace}"
repo="$base/repo"
scripts="$repo/experiments/v19/scripts"
xz="$HOME/pg-k-nearest/xz-install"
work="$base/work/model"
mkdir -p "$work" "$base/results"

step() {
    python3 "$scripts/model.py" "$1" --work "$work" --calibrated "$repo/experiments/v13/results/calibrate/packages.csv" \
        --out "$base/results/script_model.json"
}

case "${1:?usage: run_model.sh prepare|write|result}" in
prepare)
    bash "$scripts/build.sh" corpus "$base/bin" "$xz"
    step prepare
    ;;
write)
    step folds
    setting="$(step setting)"
    echo "order, window, threshold: $setting"
    "$base/bin/write_script_model" "$work/scripts" "$work/all.roles" $setting "$repo/src/script_model_data.c"
    bash "$scripts/build.sh" scanner "$base/bin" "$xz"
    ;;
result)
    "$base/bin/script_scores" "$work/scripts.list" > "$work/scores.csv"
    step result
    ;;
esac
echo "STEP $1 DONE"

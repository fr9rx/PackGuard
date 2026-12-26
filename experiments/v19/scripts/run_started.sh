set -euo pipefail
usage="usage: run_started.sh start|run left|benign|malware|sets"
base="${PG_TRACE:-$HOME/pg-install-trace}"
repo="$base/repo"
scripts="$repo/experiments/v19/scripts"
how="${1:?$usage}"
what="${2:?$usage}"
mkdir -p "$base/logs" "$base/results" "$base/work/started"

limited() {
    systemd-run --scope --quiet -p MemoryMax=3500M -p MemorySwapMax=0 "$@"
}

if [ "$how" = start ]; then
    tmux new-session -d -s "v19-$what" "bash '$scripts/run_started.sh' run $what 2>&1 | tee '$base/logs/$what.log'"
    echo "started v19-$what"
    exit 0
fi

case "$what" in
left)
    python3 "$scripts/pick_started.py" --data "$HOME/pg-count/data" --targets "$HOME/pg-grammar/work/targets.json" \
        --js-setting "$repo/experiments/v17/results/setting.json" --index "$HOME/packguard-data/v9/index_cache.json" \
        --out "$base/work/started/left.json"
    ;;
benign | malware)
    limited python3 "$scripts/started.py" "$what" --out "$base/results/started_$what.json"
    ;;
sets)
    limited python3 "$scripts/test_sets.py" --bin "$base/bin/packguard" --sets "$HOME/pg-curve/test" --old "$HOME/pg-ast/off" \
        --references "$HOME/pg-curve/seed20261114/p100" --calibration "$HOME/pg-k-nearest/calibrate/calibration.json" \
        --disjoint "$repo/experiments/v14/results/final/disjoint.json" --work "$base/work/sets" \
        --out "$base/results/test_sets.json"
    ;;
*)
    echo "$usage"
    exit 2
    ;;
esac
echo "STEP $what DONE"

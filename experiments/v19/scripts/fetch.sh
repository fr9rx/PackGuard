set -euo pipefail
usage="usage: fetch.sh start|run random|starters|others"
base="${PG_INSTALL_TRACE:-$HOME/pg-install-trace}"
scripts="$(cd "$(dirname "$0")" && pwd)"
counted="${PG_COUNT:-$HOME/pg-count}"
how="${1:?$usage}"
what="${2:?$usage}"
mkdir -p "$base/logs" "$base/random" "$base/results"

limited() {
    systemd-run --scope --quiet -p MemoryMax=3500M -p MemorySwapMax=0 "$@"
}

if [ "$how" = start ]; then
    tmux new-session -d -s "v19-$what" "bash '$scripts/fetch.sh' run $what 2>&1 | tee '$base/logs/$what.log'"
    echo "started v19-$what"
    exit 0
fi

case "$what" in
random)
    limited python3 -I "$scripts/fetch_random_scripts.py" --out "$base/random" \
        --malware-index "$HOME/packguard-data/v9/index_cache.json" --malware "$HOME/pg-curve/seed20261114/p100/malware" \
        --benign "$HOME/pg-curve/seed20261114/p100/benign" --tests "$HOME/pg-curve/test"
    ;;
starters)
    limited python3 -I "$scripts/fetch_benign_packages.py" --data "$counted/data" \
        --metadata "$counted/scripts-data/metadata" --out "$base/benign_tgz/starters" \
        --summary "$base/results/fetch_starters.json"
    ;;
others)
    mkdir -p "$base/work/saved"
    python3 -I "$scripts/saved_kinds.py" --scripts "$counted/scripts-data/benign_scripts_*.jsonl" --bin "$base/bin" \
        --work "$base/work/saved" --out "$base/results/saved_kinds.json"
    limited python3 -I "$scripts/fetch_benign_packages.py" --data "$counted/data" \
        --metadata "$counted/scripts-data/metadata" --folders "$base/work/saved/to_fetch.txt" \
        --out "$base/benign_tgz/others" --summary "$base/results/fetch_others.json"
    ;;
*)
    echo "$usage"
    exit 2
    ;;
esac
echo "STEP $what DONE"

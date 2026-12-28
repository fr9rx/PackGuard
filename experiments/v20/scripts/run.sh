set -euo pipefail
usage="usage: run.sh start|run fetch_malware|fetch_benign|corpus|folds|views|part1|part2"
base="${PG_FIXED_NAMES:-$HOME/pg-fixed-names}"
repo="$base/repo"
scripts="$repo/experiments/v20/scripts"
bin="$base/bin"
work="$base/count"
references="${PG_REFERENCES:-$HOME/pg-curve/seed20261114/p100}"
earlier="$repo/experiments/v13/results/calibrate/packages.csv"
how="${1:?$usage}"
what="${2:?$usage}"
mkdir -p "$base/logs" "$base/results" "$work" "$base/new"

limited() {
    systemd-run --scope --quiet -p "MemoryMax=${MEMORY:-3500M}" -p MemorySwapMax=0 "$@"
}

if [ "$how" = start ]; then
    tmux new-session -d -s "v20-$what" "MEMORY='${MEMORY:-3500M}' THREADS='${THREADS:-3}' bash '$scripts/run.sh' run $what 2>&1 | tee '$base/logs/$what.log'"
    echo "started v20-$what"
    exit 0
fi

case "$what" in
fetch_malware)
    limited python3 "$scripts/fetch_new.py" malware
    ;;
fetch_benign)
    limited python3 "$scripts/fetch_new.py" benign
    ;;
corpus)
    list="$HOME/pg-count/data/js.list"
    limited "$bin/tokenise_fixed" js "$list" "$work/js" 1 & tokens=$!
    for part in 0 1; do
        awk -F'\t' -v part=$part '$1 % 2 == part' "$list" | limited "$bin/package_words" > "$work/words.$part" & words[part]=$!
    done
    for pid in "$tokens" "${words[@]}"; do wait "$pid"; done
    cat "$work/words.0" "$work/words.1" > "$work/words.tsv"
    wc -l "$work/words.tsv" "$work/js.vocab" "$work/js.files"
    ;;
folds)
    limited python3 "$scripts/measure.py" folds --jobs "${THREADS:-2}"
    ;;
views)
    limited "$bin/measure_views" "$references/malware" "$references/benign" "$earlier" "$base/results/views.csv" "${THREADS:-3}" 2000
    ;;
part1)
    python3 "$scripts/measure.py" part1 --out "$base/results/part1.json"
    ;;
part2)
    python3 "$scripts/measure.py" part2 --view "${VIEW:?set VIEW to the default view that part 1 left}" --out "$base/results/part2.json"
    ;;
*)
    echo "$usage"
    exit 2
    ;;
esac
echo "STEP $what DONE"

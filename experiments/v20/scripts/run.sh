set -euo pipefail
usage="usage: run.sh start|run fetch_malware|fetch_benign|corpus|folds|views|part1|part2|ship|counts|starters|same|new|tests|tools|cost|all"
base="${PG_FIXED_NAMES:-$HOME/pg-fixed-names}"
repo="$base/repo"
scripts="$repo/experiments/v20/scripts"
bin="$base/bin"
work="$base/count"
references="${PG_REFERENCES:-$HOME/pg-curve/seed20261114/p100}"
earlier="$repo/experiments/v13/results/calibrate/packages.csv"
before="${PG_BEFORE:-$HOME/pg-install-trace/bin/packguard}"
trace="$HOME/pg-install-trace"
tests="$HOME/pg-curve/test"
tools="$HOME/pg-ast/realtools/targets"
how="${1:?$usage}"
what="${2:?$usage}"
mkdir -p "$base/logs" "$base/results" "$work" "$base/new" "$base/ship" "$base/scans" "$base/work"

limited() {
    systemd-run --scope --quiet -p "MemoryMax=${MEMORY:-3500M}" -p MemorySwapMax=0 "$@"
}

scan_both() {
    name="$1"
    shift
    for run in "new --fixed-names 1 --word-points 1" "old --fixed-names 0 --word-points 0"; do
        label="${run%% *}"
        [[ " ${RUNS:-new old} " == *" $label "* ]] || continue
        limited python3 "$scripts/score_sets.py" scan "$@" --options "${run#* }" --benign "$references/benign" \
            --threads "${THREADS:-3}" --up-to "${UP_TO:-0}" --out "$base/scans/$name.$label.jsonl"
    done
    python3 "$scripts/score_sets.py" summary --runs "old=$base/scans/$name.old.jsonl" "new=$base/scans/$name.new.jsonl" \
        --without-points new ${DISJOINT:+--disjoint "$DISJOINT"} --out "$base/results/$name.json"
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
ship)
    python3 "$scripts/measure.py" ship-setting --out "$base/results/setting.json"
    python3 "$scripts/measure.py" ship-points --setting "$base/results/part2.json" --source "$base/ship/word_points_data.c" \
        --out "$base/results/points.csv"
    read -r order window threshold < <(python3 -c 'import json, sys; s = json.load(open(sys.argv[1])); print(s["order"], s["window"], s["threshold"])' \
        "$base/results/setting.json")
    limited "$bin/write_model" "$work/js" "$work/all.roles" "$order" "$window" "$threshold" "$base/ship/fixed_model_data.c" \
        "$base/ship/model_scores.csv"
    ;;
starters)
    limited python3 "$scripts/score_sets.py" scan "starters=$trace/benign_tgz/starters" --options "-n 0 -p 1 --count-model 0 --word-points 1" \
        --malware "$base/tiny" --threads "${THREADS:-3}" --out "$base/scans/starters.jsonl"
    python3 "$scripts/score_sets.py" summary --runs "points=$base/scans/starters.jsonl" --out "$base/results/starters.json"
    ;;
same)
    rm -rf "$base/work/same_both"
    limited python3 "$repo/experiments/v14/scripts/compare_off.py" --old-bin "$before" --new-bin "$bin/packguard" \
        --new-args "--fixed-names 0 --word-points 0" --sets "$tests" --out "$base/work/same_both" --references "$references" \
        --calibration "$HOME/pg-k-nearest/calibrate/calibration.json"
    cp "$base/work/same_both/compare.json" "$base/results/same_both_off.json"
    ;;
new)
    for limit in ${UP_TO:-10000000 0}; do
        UP_TO="$limit" scan_both new "benign=$base/new/benign_tgz" "renamed malware=$base/new/renamed_malware"
    done
    ;;
tests)
    DISJOINT="$repo/experiments/v14/results/final/disjoint.json"
    scan_both tests $(ls -d "$tests"/*/ | while read -r set; do echo "$(basename "$set")=${set%/}"; done)
    ;;
tools)
    scan_both tools $(ls -d "$tools"/*/ | while read -r set; do echo "$(basename "$set")=${set%/}"; done)
    ;;
counts)
    rm -rf "$base/work/counted" "$base/scans/counts.jsonl"
    mkdir -p "$base/work/counted"
    ls -d "$references"/malware/* "$references"/benign/* | awk 'NR % 36 == 7' | while read -r package; do ln -s "$package" "$base/work/counted/"; done
    limited python3 "$scripts/score_sets.py" scan "counted=$base/work/counted" --options "-n 0 -p 1 --fixed-names 1 --word-points 1" \
        --malware "$base/tiny" --threads "${THREADS:-3}" --out "$base/scans/counts.jsonl"
    column="$(python3 -c 'import json, sys; s = json.load(open(sys.argv[1])); print("o%d_w%d" % (s["order"], s["window"]))' "$base/results/setting.json")"
    python3 "$scripts/score_sets.py" compare --scan "$base/scans/counts.jsonl" --model-scores "$base/ship/model_scores.csv" --column "$column" \
        --points "$base/results/points.csv"
    ;;
all)
    for step in counts starters cost same; do bash "$scripts/run.sh" run "$step"; done
    RUNS=new bash "$scripts/run.sh" run tests
    UP_TO=1000000 bash "$scripts/run.sh" run new
    RUNS=new bash "$scripts/run.sh" run tools
    for step in tests new; do bash "$scripts/run.sh" run "$step"; done
    ;;
cost)
    limited python3 "$scripts/cost.py" --before "$before" --program "$bin/packguard" --tiny "$base/tiny" --references "$references" \
        --packages "$base/new/benign_tgz" --work "$base/work" --out "$base/results/cost.json"
    ;;
*)
    echo "$usage"
    exit 2
    ;;
esac
echo "STEP $what DONE"

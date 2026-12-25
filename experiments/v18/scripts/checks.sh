set -euo pipefail
base="${PG_GRAMMAR:-$HOME/pg-grammar}"
cd "$base"
repo="$base/repo"
bin="$base/bin"
curve="$HOME/pg-curve"
tools="$HOME/pg-ast/realtools/targets"
compare="$repo/experiments/v14/scripts/compare_off.py"
calibration="$HOME/pg-k-nearest/calibrate/calibration.json"
tests="$repo/tests/clean_mode_test"
mkdir -p work results

scan_with() {
    name="$1"
    program="$2"
    shift 2
    rm -rf "work/$name"
    mkdir -p "work/$name"
    "$bin/$program" --mode known --grammar 1 -a 0.45 -p 1 "$@" -d "work/$name" "$tests/refs" "$tests"/targets/* \
        $(ls -d "$tools"/benign-obfuscator/* "$tools"/malware-obfuscator/* | awk 'NR%20==0') 2>"work/$name.log" || true
    echo "$name: $(ls "work/$name" | wc -l) reports, $(grep -l '"count_shapes"' "work/$name"/*.json | wc -l) with shapes," \
        "$(grep -c 'ERROR: \|WARNING: ThreadSanitizer\|runtime error' "work/$name.log" || true) findings"
}

case "${1:?usage: checks.sh off|threads|cost|sanitizers|hostile|harmless}" in
off)
    mkdir -p work/both_sets
    for set in "$curve"/test/*/ "$tools"/*/; do ln -sfn "${set%/}" "work/both_sets/$(basename "$set")"; done
    rm -rf work/off60
    python3 -I "$compare" --old-bin "$bin/packguard-before" --new-bin "$bin/packguard" --new-args "--grammar 0" \
        --calibration "$calibration" --references "$curve/seed20261114/p100" --sets work/both_sets --out work/off60
    cp work/off60/compare.json results/off60.json
    ;;
threads)
    mkdir -p work/both_sets
    for set in "$curve"/test/*/ "$tools"/*/; do ln -sfn "${set%/}" "work/both_sets/$(basename "$set")"; done
    rm -rf work/threads
    python3 -I "$compare" --old-bin "$bin/packguard" --new-bin "$bin/packguard" --old-args "--grammar 1" \
        --new-args "--grammar 1" --old-threads 1 --new-threads 3 --calibration "$calibration" \
        --references "$curve/seed20261114/p010" --sets work/both_sets --out work/threads
    cp work/threads/compare.json results/threads.json
    ;;
cost)
    python3 -I "$repo/experiments/v18/scripts/cost.py" --before "$bin/packguard-before" --bin "$bin/packguard" \
        --tiny work/sets/tiny --packages "$curve/test/benign" --work work --out results/cost.json
    ;;
sanitizers)
    pids=()
    for mode in off only both; do scan_with "san_$mode" packguard_san --clean "$mode" -j 1 & pids+=($!); done
    for pid in "${pids[@]}"; do wait "$pid"; done
    scan_with tsan packguard_tsan -j 3
    ;;
hostile)
    python3 -I "$repo/experiments/v18/scripts/make_hostile.py" work/hostile
    "$bin/time_model" work/hostile/*.js | tee results/hostile.txt
    ;;
harmless)
    rm -rf work/harmless
    python3 -I "$repo/experiments/v18/scripts/harmless_reports.py" --bin "$bin/packguard" --work work/harmless \
        --out work/harmless_reports.json
    sha256sum work/harmless_reports.json
    ;;
esac
echo "CHECK $1 DONE"

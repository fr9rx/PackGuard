set -uo pipefail
base="${PG_TRACE:-$HOME/pg-install-trace}"
repo="$base/repo"
bin="$base/bin"
work="$base/work/checks"
xz="${PG_XZ:-$HOME/pg-k-nearest/xz-install}"
mkdir -p "$work"
cd "$repo/tests"

run() {
    name="$1"
    shift
    { "$@" > "$work/$name.log" 2>&1; echo "exit $?" >> "$work/$name.log"; } &
}

trace_test() {
    program="$1"
    folder="$work/$2"
    rm -rf "$folder"
    mkdir -p "$folder"
    cp trace_install_test/*.py "$folder"
    cd "$folder" && python3 -B make_inputs.py "$bin/$program" && python3 -B check.py | grep -v '^PASS'
    python3 -B hostile.py "$bin/$program" $3
}

compare_off() {
    sets="$base/work/both_sets"
    mkdir -p "$sets"
    for set in "$HOME"/pg-curve/test/*/ "$HOME"/pg-ast/realtools/targets/*/; do
        ln -sfn "${set%/}" "$sets/$(basename "$set")"
    done
    rm -rf "$base/work/off60"
    python3 -I "$repo/experiments/v14/scripts/compare_off.py" --old-bin "$HOME/pg-grammar/bin/packguard" \
        --new-bin "$bin/packguard" --new-args "--trace 0 --script-model 0" --sets "$sets" --out "$base/work/off60" \
        --calibration "$HOME/pg-k-nearest/calibrate/calibration.json" --references "$HOME/pg-curve/seed20261114/p100"
    cp "$base/work/off60/compare.json" "$base/results/off60.json"
}

copied_test() {
    folder="$work/$1"
    rm -rf "$folder"
    cp -r "$1" "$folder"
    cd "$folder" && python3 -B make_inputs.py "$bin/$2" > /dev/null && python3 -B check.py | grep -v '^PASS'
}

scan_real() {
    out="$work/$1"
    program="$2"
    shift 2
    rm -rf "$out"
    mkdir -p "$out"
    "$bin/$program" --mode known --trace 1 --script-model 1 -p 1 -d "$out" "$@" "$base/work/started/tiny" \
        $(ls -S "$base"/benign_tgz/others/*.tgz | awk 'NR > 20 && NR % 3 == 0') \
        $(ls -d "$base"/work/started/npm_run/* | awk 'NR % 4 == 0') \
        $(ls -d "$HOME"/pg-curve/test/new_mal_scripts/* | awk 'NR % 8 == 0') 2> "$out.log" || true
    echo "$(basename "$out"): $(ls "$out" | wc -l) reports, $(grep -l '"kind": "shell"' "$out"/*.json | wc -l) with shell files," \
        "$(grep -c 'ERROR: \|WARNING: ThreadSanitizer\|runtime error' "$out.log") findings"
}

case "${1:?usage: checks.sh all|tests|real|older|off|off_tgz|cost}" in
all)
    scripts="$repo/experiments/v19/scripts"
    for what in scanner sanitizers threads; do
        bash "$scripts/build.sh" "$what" "$bin" "$xz" || exit 1
    done
    for step in tests off_tgz real older off cost; do
        echo "STEP $step"
        bash "$scripts/checks.sh" "$step"
    done
    echo "ALL STEPS DONE"
    ;;
older)
    bash "$repo/experiments/v19/scripts/older_tests.sh" "$bin/san" "$xz/lib/liblzma.a" "$bin/packguard" "$work/older"
    ;;
real)
    scan_real real_san packguard_san -j 1 &
    scan_real real_tsan packguard_tsan -j 2 &
    wait
    ;;
off)
    compare_off
    ;;
off_tgz)
    for name in before now; do
        rm -rf "$work/$name"
        mkdir -p "$work/$name"
    done
    tiny="$base/work/started/tiny"
    files="$(ls -S "$base"/benign_tgz/starters/*.tgz | awk 'NR > 100 && NR % 8 == 0')"
    "$HOME/pg-grammar/bin/packguard" --mode known -p 1 -j 1 -d "$work/before" "$tiny" $files 2> /dev/null &
    "$bin/packguard" --mode known --trace 0 --script-model 0 -p 1 -j 1 -d "$work/now" "$tiny" $files 2> /dev/null &
    wait
    different=0
    for report in "$work"/before/*.json; do
        diff -q <(grep -v '^  "seconds"' "$report") <(grep -v '^  "seconds"' "$work/now/$(basename "$report")") > /dev/null \
            || { echo "DIFFERENT $(basename "$report")"; different=$((different + 1)); }
    done
    echo "$(ls "$work/before" | wc -l) packages with an install script as .tgz, $different reports differ with both switches off"
    ;;
cost)
    python3 "$repo/experiments/v19/scripts/cost.py" --before "$HOME/pg-grammar/bin/packguard" --bin "$bin/packguard" \
        --tiny "$base/work/started/tiny" --packages "$base/benign_tgz/starters" --work "$base/work" \
        --out "$base/results/cost.json"
    ;;
tests)
    run commands python3 -B sort_commands_test/check.py "$bin/sort_commands_check"
    run loads python3 -B find_loads_test/check.py "$bin/find_loads_check"
    run random1 "$bin/random_packages" 40000 11
    run random2 "$bin/random_packages" 40000 12
    wait
    run count_model "$bin/count_model_score_check"
    run archives python3 -B archive_open_tgz_test/check.py "$bin/list_archive"
    run mutated "$bin/mutate_archive" 3000 5 "$work/scratch.bin" archive_open_tgz_test/inputs/*.tgz
    run trace_fast trace_test packguard trace_fast "20 700"
    wait
    run trace_san trace_test packguard_san trace_san 120
    run options copied_test parse_args_test packguard
    run reports copied_test write_package_test packguard_san
    wait
    for json in install_scripts_test/*.json; do
        "$bin/install_scripts_check" "$json" "$work/scripts.out" && cmp "$work/scripts.out" "${json%.json}.out" || echo "FAIL $json"
    done > "$work/scripts.log" 2>&1
    echo "exit 0" >> "$work/scripts.log"
    for log in commands loads random1 random2 count_model archives mutated trace_fast trace_san options reports scripts; do
        echo "$log: $(tail -n 2 "$work/$log.log" | tr '\n' ' ')"
    done
    echo "findings: $(grep -l 'ERROR: \|runtime error\|FAIL' "$work"/*.log | tr '\n' ' ')"
    ;;
esac

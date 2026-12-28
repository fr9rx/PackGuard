set -uo pipefail
base="${PG_FIXED_NAMES:-$HOME/pg-fixed-names}"
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
bin="${PG_CHECK_BIN:-$base/bin}"
work="$base/work/checks"
xz="${PG_XZ:-$HOME/pg-k-nearest/xz-install}"
cc="gcc -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -pthread -std=c17 -Wall -Wextra -DLZMA_API_STATIC -Isrc -I$xz/include"
mkdir -p "$work"
cd "$repo"
rest="$(ls "$bin"/san/*.o 2>/dev/null | grep -v /main.o)"

one() {
    name="$(basename "$1" .c)"
    source="tests/$1"
    more="$2"
    shift 2
    rm -f "$work/$name"
    $cc -o "$work/$name" "$source" $more $rest "$xz/lib/liblzma.a" -lm 2>&1 | grep -E "error|warning" | head -5
    if [ ! -f "$work/$name" ]; then
        echo "$name: NOT BUILT"
        return
    fi
    said="$("$work/$name" "$@" 2>&1)"
    code=$?
    echo "$name: exit $code, $(echo "$said" | grep -c '^PASS') PASS, $(echo "$said" | grep -c 'FAIL\|ERROR: \|runtime error') bad, $(echo "$said" | tail -n 1 | cut -c1-90)"
}

real() {
    out="$work/$1"
    program="$2"
    threads="$3"
    shift 3
    rm -rf "$out"
    mkdir -p "$out"
    "$bin/$program" --mode known --fixed-names 1 --word-points 1 "$@" -p 1 -j "$threads" -d "$out" "$base/tiny" \
        $(ls -S "$base"/new/benign_tgz/*.tgz | awk 'NR > 30 && NR % 12 == 0') $(ls -d "$base"/new/renamed_malware/* | awk 'NR % 8 == 0') \
        $(ls -d "$HOME"/pg-curve/test/new_mal_stream/* | awk 'NR % 20 == 0') 2> "$out.log"
    echo "$(basename "$out"): exit $?, $(ls "$out" | wc -l) reports, $(grep -c 'ERROR: \|WARNING: ThreadSanitizer\|runtime error' "$out.log") findings"
}

case "${1:?usage: checks.sh all|new|older|scan|real|hostile}" in
all)
    shift
    mkdir -p "$bin"
    for what in scanner sanitizers threads; do
        bash experiments/v20/scripts/build.sh "$what" "$bin" "$xz" || exit 1
    done
    for step in ${@:-new older scan real hostile}; do
        echo "STEP $step"
        bash experiments/v20/scripts/checks.sh "$step"
    done
    echo "ALL STEPS DONE"
    ;;
new)
    files="$(ls tests/js_parse_test/*.js tests/clean_js_test/*.js)"
    one string_token_test/string_token_check.c "" &
    one normalise_js_ex_test/normalise_js_ex_check.c "" &
    one ast_js_ex_test/ast_js_ex_check.c "" &
    wait
    one word_points_find_test/word_points_find_check.c "" &
    one read_calibration_test/read_calibration_check.c "" tests/read_calibration_test &
    one count_model_score_test/count_model_score_check.c experiments/v15/src/context_model.c &
    wait
    for seed in 3 5 7; do
        cp tests/plain_length_test/plain_length_check.c "$work/plain_$seed.c"
        $cc -o "$work/plain_$seed" "$work/plain_$seed.c" $rest "$xz/lib/liblzma.a" -lm
        "$work/plain_$seed" "$seed" 200 $files 2>&1 | tail -n 2 | tr '\n' ' ' &
    done
    wait
    echo
    ;;
older)
    bash experiments/v19/scripts/older_tests.sh "$bin/san" "$xz/lib/liblzma.a" "$bin/packguard" "$work/older"
    ;;
scan)
    python3 -B experiments/v20/scripts/scan_tests.py "$bin/packguard" --work "$work/scan" --at-once 3
    python3 -B experiments/v20/scripts/scan_tests.py "$bin/packguard_san" --work "$work/scan_san" --at-once 3 parse_args_test write_package_test
    ;;
real)
    real real_san packguard_san 1 &
    real real_san_clean packguard_san 1 --clean both &
    real real_tsan packguard_tsan 2 &
    wait
    ;;
hostile)
    python3 -B experiments/v20/scripts/hostile.py "$bin/packguard_san" "$work/hostile_san" 600 &
    python3 -B experiments/v20/scripts/hostile.py "$bin/packguard" "$work/hostile" 20 &
    wait
    ;;
esac

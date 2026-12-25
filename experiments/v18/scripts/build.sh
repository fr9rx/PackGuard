set -euo pipefail
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
usage="usage: build.sh trial|scanner|sanitizers <output folder> <folder liblzma is installed in>"
what="${1:?$usage}"
out="${2:?$usage}"
xz="${3:?$usage}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$repo"
view="src/ast_view.c src/jsparse.c src/jslex.c src/normalise.c"
model="src/count_model.c src/count_model_data.c src/grammar.c src/grammar_model_data.c src/shape_text.c"
flags="-std=c17 -Wall -Wextra -Wpedantic -Werror -pthread -DLZMA_API_STATIC"
san="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
v15=experiments/v15/src
v18=experiments/v18/src

pids=()
build() {
    gcc $flags "$@" -lm & pids+=($!)
}
finish() {
    for pid in "${pids[@]}"; do wait "$pid"; done
    pids=()
    echo "built without warnings"
}
run_all() {
    for test in "$@"; do "$out/$test" > "$out/$test.log" 2>&1 & pids+=($!); done
    failed=0
    for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
    pids=()
    for test in "$@"; do echo "$test: $(grep -c '^PASS' "$out/$test.log") passed, $(tail -n 1 "$out/$test.log")"; done
    return "$failed"
}

case "$what" in
trial)
    build -O2 -o "$out/tokenise" $v15/tokenise.c $view
    build -O2 -o "$out/count_score" $v15/count_score.c $v15/context_model.c
    build -O2 -o "$out/grammar_score" $v18/grammar_score.c $v18/repair.c
    build $san -o "$out/grammar_score_san" $v18/grammar_score.c $v18/repair.c
    build $san -o "$out/repair_learn_check" tests/repair_learn_test/repair_learn_check.c $v18/repair.c
    finish
    run_all repair_learn_check
    echo "sanitizers and threads, on the repository's own harmless test files:"
    work="$out/check"
    mkdir -p "$work"
    find "$repo/tests/js_parse_test" "$repo/tests/clean_js_test" -name '*.js' | sort | awk '{print NR-1 "\t" $0}' > "$work/js.list"
    awk '{printf "%s", substr("mbs", (NR-1)%3+1, 1)} END {print ""}' "$work/js.list" > "$work/roles"
    awk '{print NR-1}' "$work/js.list" > "$work/groups"
    "$out/tokenise" js "$work/js.list" "$work/a" 3
    settings="60 3 1024 0.1"
    "$out/grammar_score_san" "$work/a" "$work/roles" "$work/groups" "$work/san" 3 $settings
    "$out/grammar_score" "$work/a" "$work/roles" "$work/groups" "$work/one" 1 $settings > "$work/one.log"
    for kind in c rules r60.csv; do cmp "$work/san.$kind" "$work/one.$kind"; done
    echo "no sanitizer finding; same grammar, counts and scores with 1 and 3 threads"
    ;;
scanner)
    build -O2 -I"$xz/include" -o "$out/packguard" src/*.c "$xz/lib/liblzma.a"
    build -O2 -o "$out/time_model" $v18/time_model.c $view $model
    build -O2 -o "$out/print_rules" $v18/print_rules.c $model
    finish
    ;;
sanitizers)
    build $san -I"$xz/include" -o "$out/packguard_san" src/*.c "$xz/lib/liblzma.a"
    build -g -O1 -fsanitize=thread -I"$xz/include" -o "$out/packguard_tsan" src/*.c "$xz/lib/liblzma.a"
    build $san -o "$out/count_model_score_check" tests/count_model_score_test/count_model_score_check.c $model \
        $v15/context_model.c
    build $san -Wno-unused-function -o "$out/grammar_model_check" tests/count_model_score_test/grammar_model_check.c \
        $model $v18/repair.c
    build $san -o "$out/grammar_join_check" tests/grammar_join_test/grammar_join_check.c src/grammar.c \
        src/grammar_model_data.c $v18/repair.c
    build $san -o "$out/shape_text_check" tests/shape_text_test/shape_text_check.c src/shape_text.c src/count_model_data.c
    finish
    run_all count_model_score_check grammar_model_check grammar_join_check shape_text_check
    ;;
*)
    echo "$usage"
    exit 2
    ;;
esac

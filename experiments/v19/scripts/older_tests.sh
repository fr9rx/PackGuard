set -uo pipefail
usage="usage: older_tests.sh <folder with the scanner's objects> <liblzma.a> <packguard program> <work folder>"
objects="$(cd "${1:?$usage}" && pwd)"
lzma="$(cd "$(dirname "${2:?$usage}")" && pwd)/$(basename "$2")"
program="$(cd "$(dirname "${3:?$usage}")" && pwd)/$(basename "$3")"
mkdir -p "${4:?$usage}"
work="$(cd "$4" && pwd)"
cc="${CC:-gcc -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -pthread}"
python="${PYTHON:-python3}"
cd "$(dirname "$0")/../../.."
rest="$(ls "$objects"/*.o | grep -v /main.o)"
v15=experiments/v15/src
v18=experiments/v18/src
export cc objects lzma program work rest

one() {
    source="$1"
    more="$2"
    shift 2
    name="$(basename "$source" .c)"
    $cc -std=c17 -DLZMA_API_STATIC -Isrc -I"$(dirname "$lzma")/../include" -o "$work/$name.exe" "tests/$source" $more $rest "$lzma" -lm \
        2>&1 | grep -E "error|warning: unused" | cut -c1-200
    if [ ! -f "$work/$name.exe" ]; then
        echo "$name: NOT BUILT"
        return
    fi
    said="$("$work/$name.exe" "$@" 2>&1)"
    code=$?
    echo "$name: exit $code, $(echo "$said" | grep -c '^PASS') PASS, $(echo "$said" | grep -c 'FAIL\|ERROR: \|runtime error') bad, $(echo "$said" | tail -n 1 | cut -c1-90)"
}

in_copy() {
    folder="$work/$1"
    script="$2"
    rm -rf "$folder"
    cp -r "tests/$1" "$folder"
    [ -f "$folder/make_inputs.py" ] && (cd "$folder" && "$python" -B make_inputs.py "$program" > /dev/null 2>&1)
    said="$(cd "$folder" && "$python" -B "$script" "$program" 2>&1)"
    echo "$1/$script: exit $?, $(echo "$said" | grep -c 'FAIL') bad, $(echo "$said" | tail -n 1 | cut -c1-90)"
}

{
    one ast_js_test/ast_js_check.c "" &
    one balance_test/balance_check.c $v15/context_model.c &
    one choose_ast_threshold_test/choose_ast_threshold_check.c "" &
    one choose_rule_test/choose_rule_check.c "" &
    wait
    one clean_js_test/clean_js_check.c "" &
    one clean_js_test/clean_mutate_check.c "" 5 400 $(ls tests/js_parse_test/*.js tests/clean_js_test/*.js) &
    one js_parse_test/mutate_check.c "" 5 400 $(ls tests/js_parse_test/*.js tests/clean_js_test/*.js) &
    one js_parse_test/js_parse_check.c "${SMALL_STACK:-}" &
    wait
    one collapse_repeats_test/collapse_repeats_check.c "" &
    one count_model_score_test/grammar_model_check.c $v18/repair.c &
    one find_payloads_test/find_payloads_check.c "" &
    one grammar_join_test/grammar_join_check.c $v18/repair.c &
    wait
    one is_boilerplate_test/is_boilerplate_check.c "" tests/is_boilerplate_test &
    rm -rf "$work/lzjd_digest_test"
    cp -r tests/lzjd_digest_test "$work/lzjd_digest_test"
    one lzjd_digest_test/lzjd_check.c "" "$work/lzjd_digest_test" &
    one lzjd_top_test/lzjd_top_check.c "" &
    one nearest_groups_test/nearest_groups_check.c "" &
    wait
    one normalise_js_test/normalise_js_check.c "" &
    one primitives_scan_test/primitives_scan_check.c "" tests/primitives_scan_test &
    one read_calibration_test/read_calibration_check.c "" tests/read_calibration_test &
    one repair_learn_test/repair_learn_check.c "$v18/repair.c" &
    wait
    one rule_distance_test/rule_distance_check.c "" &
    one score_chunk_test/score_chunk_check.c "" tests/score_chunk_test &
    one score_chunks_without_test/score_chunks_without_check.c "" tests/score_chunks_without_test &
    one shape_text_test/shape_text_check.c "" &
    wait
    one split_buffer_cdc_test/split_buffer_cdc_check.c "" &
    one symbol_probability_test/symbol_probability_check.c $v15/context_model.c &
    one wilson_interval_test/wilson_interval_check.c "" &
    wait
    rm -rf "$work/write_report_test"
    cp -r tests/write_report_test "$work/write_report_test"
    "$python" -B "$work/write_report_test/make_inputs.py" "$work/write_report_test" > /dev/null
    one write_report_test/write_report_check.c "" "$work/write_report_test"
    echo "write_report_test: $("$python" -B "$work/write_report_test/check_reports.py" "$work/write_report_test" 2>&1 | tail -n 1)"
    in_copy calibrate_test check.py &
    in_copy clean_mode_test check.py &
    wait
    in_copy is_bundled_name_test check.py &
    in_copy line_reader_take_test check.py &
    wait
}
echo "OLDER TESTS DONE"

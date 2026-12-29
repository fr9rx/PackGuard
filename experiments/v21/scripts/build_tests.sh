#!/usr/bin/env bash
set -euo pipefail
usage="usage: build_tests.sh <folder of liblzma with include and lib> <output folder>   (SAN=1 adds AddressSanitizer and UBSan)"
xz="$(realpath "${1:?$usage}")"
mkdir -p "${2:?$usage}"
out="$(realpath "$2")"
cd "$(dirname "$0")/../../.."
flags="-std=c17 -g -Wall -Wextra -DLZMA_API_STATIC -pthread -Isrc -I$xz/include"
if [ "${SAN:-0}" = 1 ]; then flags="$flags -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"; else flags="$flags -O2"; fi
mkdir -p "$out/obj" "$out/run"
export flags out
compile() { gcc $flags -c "$1" -o "$out/obj/$(basename "$1" .c).o"; }
export -f compile
ls src/*.c experiments/v21/tables/*.c | xargs -P "${JOBS:-3}" -I{} bash -c 'compile {}'
tables="$(ls experiments/v21/tables/*.c | xargs -n1 basename | sed "s,^,$out/obj/,; s/\.c$/.o/")"
parts="$(ls "$out"/obj/*.o | grep -v /main.o)"
program="$(ls src/*.c | xargs -n1 basename | sed "s,^,$out/obj/,; s/\.c$/.o/")"
gcc $flags -o "$out/packguard" $program "$xz/lib/liblzma.a" -lm
cp models/packguard.model "$out/"
one() {
    local name="$1"
    shift
    gcc $flags -Wno-unused-function -o "$out/run/$name" "$@" $parts "$xz/lib/liblzma.a" -lm
    if "$out/run/$name" > "$out/run/$name.txt" 2>&1; then echo "PASS $name"; else echo "FAIL $name"; grep -v ^PASS "$out/run/$name.txt" | head -5; fi
}
gcc $flags -o "$out/run/export_tables" experiments/v21/src/export_tables.c $parts "$xz/lib/liblzma.a" -lm
"$out/run/export_tables" "$out/run/exported.model"
cmp "$out/run/exported.model" models/packguard.model && echo "PASS the shipped file holds the tables of v20"
one count_model_score_check tests/count_model_score_test/count_model_score_check.c experiments/v15/src/context_model.c &
one grammar_model_check tests/count_model_score_test/grammar_model_check.c experiments/v18/src/repair.c &
one grammar_join_check tests/grammar_join_test/grammar_join_check.c experiments/v18/src/repair.c &
wait
one shape_text_check tests/shape_text_test/shape_text_check.c &
one word_points_find_check tests/word_points_find_test/word_points_find_check.c &
one crc32_bytes_check tests/crc32_bytes_test/crc32_bytes_check.c &
one side_files_join_check tests/side_files_join_test/side_files_join_check.c &
wait
one ast_js_ex_check tests/ast_js_ex_test/ast_js_ex_check.c &
one string_token_check tests/string_token_test/string_token_check.c &
wait

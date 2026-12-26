set -euo pipefail
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
usage="usage: build.sh corpus|scanner|sanitizers|threads <output folder> <folder liblzma is installed in>"
what="${1:?$usage}"
out="${2:?$usage}"
xz="${3:?$usage}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$repo"
flags="-std=c17 -Wall -Wextra -Wpedantic -Werror -pthread -DLZMA_API_STATIC -Isrc -I$xz/include"
san="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
checks="sort_commands_check find_loads_check random_packages list_archive mutate_archive install_scripts_check"

objects() {
    kind="$1"
    shift
    mkdir -p "$out/$kind"
    ls src/*.c | xargs -P 3 -I{} sh -c 'gcc '"$flags $*"' -c "{}" -o "'"$out/$kind"'/$(basename "{}" .c).o"'
}

tool() {
    gcc $flags -O2 -o "$out/$1" "experiments/v19/src/$1.c" $(ls "$out"/fast/*.o | grep -v /main.o) "$xz/lib/liblzma.a" -lm
}

case "$what" in
corpus)
    objects fast -O2
    tool script_symbols
    tool script_kinds
    gcc $flags -O2 -Wno-unused-function -o "$out/write_script_model" experiments/v19/src/write_script_model.c \
        experiments/v15/src/context_model.c -lm
    ;;
scanner)
    objects fast -O2
    gcc -pthread -o "$out/packguard" "$out"/fast/*.o "$xz/lib/liblzma.a" -lm
    tool script_scores
    ;;
sanitizers)
    objects san $san
    gcc $san -pthread -o "$out/packguard_san" "$out"/san/*.o "$xz/lib/liblzma.a" -lm
    rest="$(ls "$out"/san/*.o | grep -v /main.o)"
    pids=()
    for check in $checks; do
        gcc $flags $san -o "$out/$check" tests/*/"$check.c" $rest "$xz/lib/liblzma.a" -lm & pids+=($!)
    done
    gcc $flags $san -o "$out/count_model_score_check" tests/count_model_score_test/count_model_score_check.c \
        experiments/v15/src/context_model.c $rest "$xz/lib/liblzma.a" -lm & pids+=($!)
    for pid in "${pids[@]}"; do wait "$pid"; done
    ;;
threads)
    objects tsan -g -O1 -fsanitize=thread
    gcc -g -fsanitize=thread -pthread -o "$out/packguard_tsan" "$out"/tsan/*.o "$xz/lib/liblzma.a" -lm
    ;;
*)
    echo "$usage"
    exit 2
    ;;
esac
echo "built $what without warnings"

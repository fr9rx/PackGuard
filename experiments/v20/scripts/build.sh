set -euo pipefail
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
usage="usage: build.sh measuring|scanner|sanitizers|threads <output folder> <folder liblzma is installed in>"
what="${1:?$usage}"
out="${2:?$usage}"
xz="${3:?$usage}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$repo"
flags="-std=c17 -Wall -Wextra -Wpedantic -Werror -pthread -DLZMA_API_STATIC -Isrc -I$xz/include"
san="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
v15=experiments/v15/src
v20=experiments/v20/src

objects() {
    kind="$1"
    shift
    mkdir -p "$out/$kind"
    ls src/*.c | grep -v "${SKIP:-nothing}" | xargs -P 3 -I{} sh -c 'gcc '"$flags $*"' -c "{}" -o "'"$out/$kind"'/$(basename "{}" .c).o"'
}

case "$what" in
measuring)
    SKIP="/main.c" objects fast -O2
    pids=()
    gcc $flags -O2 -o "$out/tokenise_fixed" $v20/tokenise_fixed.c "$out"/fast/*.o "$xz/lib/liblzma.a" -lm & pids+=($!)
    gcc $flags -O2 -o "$out/package_words" $v20/package_words.c "$out"/fast/*.o "$xz/lib/liblzma.a" -lm & pids+=($!)
    gcc $flags -D_GNU_SOURCE -Wno-unused-function -O2 -o "$out/measure_views" $v20/measure_views.c \
        $(ls "$out"/fast/*.o | grep -v /calibrate.o) "$xz/lib/liblzma.a" -lm & pids+=($!)
    gcc $flags -O2 -o "$out/count_score" $v15/count_score.c $v15/context_model.c -lm & pids+=($!)
    gcc $flags -O2 -o "$out/write_model" $v20/write_model.c $v15/context_model.c -lm & pids+=($!)
    for pid in "${pids[@]}"; do wait "$pid"; done
    ;;
scanner)
    objects fast -O2
    gcc -pthread -o "$out/packguard" "$out"/fast/*.o "$xz/lib/liblzma.a" -lm
    ;;
sanitizers)
    objects san $san
    gcc $san -pthread -o "$out/packguard_san" "$out"/san/*.o "$xz/lib/liblzma.a" -lm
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

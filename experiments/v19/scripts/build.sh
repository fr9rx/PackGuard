set -euo pipefail
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
usage="usage: build.sh scanner|sanitizers <output folder> <folder liblzma is installed in>"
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

case "$what" in
scanner)
    objects fast -O2
    gcc -pthread -o "$out/packguard" "$out"/fast/*.o "$xz/lib/liblzma.a" -lm
    ;;
sanitizers)
    objects san $san
    gcc $san -pthread -o "$out/packguard_san" "$out"/san/*.o "$xz/lib/liblzma.a" -lm
    rest="$(ls "$out"/san/*.o | grep -v /main.o)"
    pids=()
    for check in $checks; do
        gcc $flags $san -o "$out/$check" tests/*/"$check.c" $rest "$xz/lib/liblzma.a" -lm & pids+=($!)
    done
    for pid in "${pids[@]}"; do wait "$pid"; done
    ;;
*)
    echo "$usage"
    exit 2
    ;;
esac
echo "built $what without warnings"

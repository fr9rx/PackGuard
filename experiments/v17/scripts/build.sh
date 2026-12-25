set -euo pipefail
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
out="${1:?usage: build.sh <output folder> <folder liblzma is installed in>}"
xz="${2:?usage: build.sh <output folder> <folder liblzma is installed in>}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$repo"
flags="-std=c17 -Wall -Wextra -Wpedantic -Werror -pthread -DLZMA_API_STATIC"
san="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"

pids=()
gcc $flags -O2 -I"$xz/include" -o "$out/packguard" src/*.c "$xz/lib/liblzma.a" -lm & pids+=($!)
gcc $flags $san -I"$xz/include" -o "$out/packguard_san" src/*.c "$xz/lib/liblzma.a" -lm & pids+=($!)
gcc $flags $san -o "$out/count_model_score_check" tests/count_model_score_test/count_model_score_check.c \
    src/count_model.c src/count_model_data.c experiments/v15/src/context_model.c -lm & pids+=($!)
for pid in "${pids[@]}"; do wait "$pid"; done
echo "built without warnings"
"$out/count_model_score_check"

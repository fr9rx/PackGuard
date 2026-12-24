set -euo pipefail
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
out="${1:?usage: build.sh <output folder>}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$repo"
view="src/ast_view.c src/jsparse.c src/jslex.c src/normalise.c"
flags="-std=c17 -Wall -Wextra -Wpedantic -Werror -pthread"
san="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
v15=experiments/v15/src

pids=()
gcc $flags -O2 -o "$out/tokenise" $v15/tokenise.c $view -lm & pids+=($!)
gcc $flags -O2 -o "$out/count_score" $v15/count_score.c $v15/context_model.c -lm & pids+=($!)
gcc $flags $san -o "$out/tokenise_san" $v15/tokenise.c $view -lm & pids+=($!)
gcc $flags $san -o "$out/count_score_san" $v15/count_score.c $v15/context_model.c -lm & pids+=($!)
gcc $flags $san -o "$out/symbol_probability_check" \
    tests/symbol_probability_test/symbol_probability_check.c $v15/context_model.c -lm & pids+=($!)
for pid in "${pids[@]}"; do wait "$pid"; done
"$out/symbol_probability_check"

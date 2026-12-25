set -euo pipefail
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
out="${1:?usage: build.sh <output folder> <folder liblzma is installed in>}"
xz="${2:?usage: build.sh <output folder> <folder liblzma is installed in>}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$repo"
view="src/ast_view.c src/jsparse.c src/jslex.c src/normalise.c"
flags="-std=c17 -Wall -Wextra -Wpedantic -Werror -pthread -DLZMA_API_STATIC"
san="-g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
v15=experiments/v15/src
v18=experiments/v18/src

pids=()
gcc $flags -O2 -I"$xz/include" -o "$out/packguard" src/*.c "$xz/lib/liblzma.a" -lm & pids+=($!)
gcc $flags -O2 -o "$out/tokenise" $v15/tokenise.c $view -lm & pids+=($!)
gcc $flags -O2 -o "$out/count_score" $v15/count_score.c $v15/context_model.c -lm & pids+=($!)
gcc $flags -O2 -o "$out/grammar_score" $v18/grammar_score.c $v18/repair.c -lm & pids+=($!)
gcc $flags $san -o "$out/grammar_score_san" $v18/grammar_score.c $v18/repair.c -lm & pids+=($!)
gcc $flags $san -o "$out/repair_learn_check" tests/repair_learn_test/repair_learn_check.c $v18/repair.c & pids+=($!)
for pid in "${pids[@]}"; do wait "$pid"; done
echo "built without warnings"
"$out/repair_learn_check"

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

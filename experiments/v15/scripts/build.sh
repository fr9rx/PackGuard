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
gcc $flags -O2 -o "$out/rule_check" $v15/rule_check.c src/primitives.c & pids+=($!)
gcc $flags $san -o "$out/tokenise_san" $v15/tokenise.c $view -lm & pids+=($!)
gcc $flags $san -o "$out/count_score_san" $v15/count_score.c $v15/context_model.c -lm & pids+=($!)
gcc $flags $san -o "$out/symbol_probability_check" \
    tests/symbol_probability_test/symbol_probability_check.c $v15/context_model.c -lm & pids+=($!)
gcc $flags $san -o "$out/balance_check" tests/balance_test/balance_check.c $v15/context_model.c -lm & pids+=($!)
for pid in "${pids[@]}"; do wait "$pid"; done
echo "built without warnings"
"$out/symbol_probability_check"
"$out/balance_check"

echo "sanitizers and threads, on the repository's own harmless test files:"
work="$out/check"
mkdir -p "$work"
find "$repo/tests/js_parse_test" -name '*.js' | sort | awk '{print NR-1 "\t" $0}' > "$work/js.list"
awk '{printf "%s", substr("mbs", (NR-1)%3+1, 1)} END {print ""}' "$work/js.list" > "$work/roles"
"$out/tokenise_san" js "$work/js.list" "$work/a" 3
"$out/tokenise" js "$work/js.list" "$work/b" 1
cmp "$work/a.symbols" "$work/b.symbols"
"$out/count_score_san" "$work/a" "$work/roles" "$work/a.csv" 3 64 256 1024
"$out/count_score" "$work/b" "$work/roles" "$work/b.csv" 1 64 256 1024 > "$work/b.log"
cmp "$work/a.csv" "$work/b.csv"
echo "no sanitizer finding; same symbols and scores with 1 and 3 threads"

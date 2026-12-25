set -euo pipefail
base="${PG_JS:-$HOME/pg-js}"
bin="${1:?usage: checks.sh <folder with the builds of build.sh>}"
cd "$base"
for model in 0 1 0 1; do
    rm -rf work/time
    mkdir -p work/time
    start=$(date +%s%3N)
    "$bin/packguard" --mode known --count-model $model -p 1 -j 1 -d work/time work/tiny "$HOME"/pg-curve/test/benign/* 2>/dev/null
    echo "600 benign packages, count model $model: $(($(date +%s%3N) - start)) ms"
done
tests=repo/tests/clean_mode_test
for mode in off only both; do
    mkdir -p "work/san_$mode"
    "$bin/packguard_san" --mode known --clean $mode -a 0.45 -p 1 -j 2 -d "work/san_$mode" "$tests/refs" "$tests"/targets/* \
        $(ls -d "$HOME"/pg-ast/realtools/targets/benign-obfuscator/* | awk 'NR%20==0') 2>"work/san_$mode.log"
    echo "sanitizer build, --clean $mode: $(ls "work/san_$mode" | wc -l) reports, $(grep -c 'ERROR: \|runtime error' "work/san_$mode.log" || true) findings"
done
rm -rf work/clean
python3 -I repo/experiments/v17/scripts/clean_check.py --bin "$bin/packguard" --tiny work/tiny \
    --tools "$HOME/pg-ast/realtools/targets" --sets "$HOME/pg-curve/test" --work "$base/work/clean" --out results/clean.json
echo "CHECKS DONE"

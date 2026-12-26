set -uo pipefail
base="${PG_TRACE:-$HOME/pg-install-trace}"
repo="$base/repo"
bin="$base/bin"
work="$base/work/checks"
mkdir -p "$work"
cd "$repo/tests"

run() {
    name="$1"
    shift
    { "$@" > "$work/$name.log" 2>&1; echo "exit $?" >> "$work/$name.log"; } &
}

trace_test() {
    program="$1"
    folder="$work/$2"
    rm -rf "$folder"
    mkdir -p "$folder"
    cp trace_install_test/*.py "$folder"
    cd "$folder" && python3 -B make_inputs.py "$bin/$program" && python3 -B check.py | grep -v '^PASS'
}

case "${1:?usage: checks.sh tests}" in
tests)
    run commands python3 -B sort_commands_test/check.py "$bin/sort_commands_check"
    run loads python3 -B find_loads_test/check.py "$bin/find_loads_check"
    run random1 "$bin/random_packages" 40000 11
    run random2 "$bin/random_packages" 40000 12
    wait
    run archives python3 -B archive_open_tgz_test/check.py "$bin/list_archive"
    run mutated "$bin/mutate_archive" 3000 5 "$work/scratch.bin" archive_open_tgz_test/inputs/*.tgz
    run trace_fast trace_test packguard trace_fast
    wait
    run trace_san trace_test packguard_san trace_san
    wait
    for json in install_scripts_test/*.json; do
        "$bin/install_scripts_check" "$json" "$work/scripts.out" && cmp "$work/scripts.out" "${json%.json}.out" || echo "FAIL $json"
    done > "$work/scripts.log" 2>&1
    echo "exit 0" >> "$work/scripts.log"
    for log in commands loads random1 random2 archives mutated trace_fast trace_san scripts; do
        echo "$log: $(tail -n 2 "$work/$log.log" | tr '\n' ' ')"
    done
    echo "findings: $(grep -l 'ERROR: \|runtime error\|FAIL' "$work"/*.log | tr '\n' ' ')"
    ;;
esac

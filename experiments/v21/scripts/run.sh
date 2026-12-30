set -euo pipefail
usage="usage: run.sh start|run fetch|lists|parts|verify|count|chain [total GB]"
base="$HOME/pg-light"
scripts="$base/repo/experiments/v21/scripts"
v9="$base/repo/experiments/v9/scripts"
how="${1:?$usage}"
what="${2:?$usage}"
total="${3:-15}"
mkdir -p "$base/logs" "$base/run" "$base/raw"
cd "$base/run"

measured='
import resource, subprocess, sys
code = subprocess.call(sys.argv[1:])
group = "/sys/fs/cgroup" + open("/proc/self/cgroup").read().split(":")[-1].strip()
events = dict(line.split() for line in open(group + "/memory.events"))
print("MEMORY cap %s bytes, peak %s bytes, largest process %d KiB, killed at the cap %s, exit %d" % (
    open(group + "/memory.max").read().strip(), open(group + "/memory.peak").read().strip(),
    resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, events["oom_kill"], code), flush=True)
sys.exit(137 if int(events["oom_kill"]) or code < 0 else code)
'

capped() {
    most="$1"
    shift
    bash "$scripts/capped.sh" "$most" python3 -I -c "$measured" "$@"
}

export MALLOC_ARENA_MAX=2
trap 'echo "STEP $what FAILED with status $?"' ERR

if [ "$how" = start ]; then
    tmux new-session -d -s "light-$what" "bash '$scripts/run.sh' run $what $total 2>&1 | tee -a '$base/logs/$what.log'"
    echo "started light-$what"
    exit 0
fi

case "$what" in
fetch)
    capped 700M python3 -I "$v9/fetch_datadog_all.py" --out "$base/raw/datadog" --kinds malicious_intent --max-bytes 1000000000 --threads 16
    capped 700M python3 -I "$v9/fetch_providers.py" npmanalysis --out "$base/raw/npmanalysis"
    capped 700M python3 -I "$v9/fetch_providers.py" malpkg --out "$base/raw/malpkg"
    du -sh "$base"/raw/*
    touch "$base/raw/complete"
    ;;
lists)
    capped 700M python3 -I "$scripts/lists.py"
    ;;
parts)
    for stage in select "malware test" "benign test" "malware check" "benign check" lists "malware count" manifest; do
        capped 1200M python3 -I "$scripts/build_parts.py" $stage
    done
    ;;
verify)
    capped 700M python3 -I "$scripts/verify_light.py" "$base"
    ;;
count)
    capped 1500M prlimit --data=1700000000 python3 -I "$scripts/collect.py" --total-gb "$total"
    ;;
chain)
    steps="fetch lists parts verify count"
    [ ! -e "$base/raw/complete" ] || steps="${steps#fetch }"
    for step in $steps; do
        bash "$scripts/run.sh" run "$step" "$total" 2>&1 | tee -a "$base/logs/$step.log"
    done
    ;;
*)
    echo "$usage"
    exit 2
    ;;
esac
echo "STEP $what DONE"

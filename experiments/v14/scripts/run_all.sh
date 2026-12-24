#!/usr/bin/env bash
set -uo pipefail

export CURVE="${CURVE:-$HOME/pg-curve}"
export WORK="${WORK:-$HOME/pg-deobf}"
BASE="$CURVE/seed20261114/p100"
SMALL="${SMALL:-$CURVE/seed20261114/p010}"
CALIBRATION_OFF="${CALIBRATION_OFF:-$HOME/pg-k-nearest/calibrate/calibration.json}"
ACORN="${ACORN:-$HOME/pg-ast/tools/node_modules/acorn}"
TARGETS="$WORK/realtools/targets"
NEW="$WORK/bin/packguard"
cd "$WORK" || exit 1
mkdir -p logs/done

step() {
    local name="$1"
    shift
    if [ -e "logs/done/$name" ]; then
        echo "$(date -Is) $name skip (done)"
        return 0
    fi
    echo "$(date -Is) $name start"
    if "$@" > "logs/$name.log" 2>&1; then
        touch "logs/done/$name"
        echo "$(date -Is) $name finished: $(tail -n 1 "logs/$name.log" | cut -c1-160)"
        return 0
    fi
    echo "$(date -Is) $name FAILED: $(tail -n 2 "logs/$name.log" | cut -c1-300)"
    return 1
}

limited() {
    systemd-run --scope --quiet -p MemoryMax=3500M -p MemorySwapMax=0 "$@"
}

caught() {
    python3 -I -c '
import json, sys
rules = json.load(open(sys.argv[1], encoding="utf-8"))["rules"]
print(next(r for r in rules if r["rule"] == "R1")["package_recall"]["caught"])
' "$1"
}

with_first_rule() {
    python3 -I -c '
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
print("the calibration chose", data["rule"])
data["rule"] = "R1"
json.dump(data, open(sys.argv[2], "w", encoding="utf-8"), indent=1)
' "$1" "$2"
}

sanitized_scan() {
    local binary="$1" threads="$2" out="$3"
    local packages=()
    for set in malware-v5.12.2-default malware-v2.19.1-default benign-v5.12.2-base64-flat benign-original; do
        mapfile -t -O "${#packages[@]}" packages < <(find "$TARGETS/$set" -mindepth 1 -maxdepth 1 -type d | sort | head -4)
    done
    mkdir -p "$out"
    limited "$binary" scan --mode known -a 0.45 --clean both -j "$threads" -B "$SMALL/benign" -d "$out" \
        "$SMALL/malware" "${packages[@]}" && ls "$out" | wc -l
}

step off60 limited python3 -I scripts/compare_off.py --old-bin bin/packguard-v13 --new-bin "$NEW" \
    --calibration "$CALIBRATION_OFF" --references "$BASE" --sets "$CURVE/test" --out check/off60-final
step solved limited python3 -I scripts/solved_malware.py --references "$BASE" --packguard "$NEW" --out solved.json
step quality limited unshare -n node scripts/quality.js --packguard "$NEW" --acorn "$ACORN" --tools tools \
    --packages "$TARGETS/benign-original" --out quality-final --jobs 3
step asan sanitized_scan bin/packguard-asan 3 check/asan
step tsan sanitized_scan bin/packguard-tsan 3 check/tsan
step calibrate-only env MODE=only bash scripts/run_calibrate.sh || exit 1
mode=only
if [ "$(caught calibrate-only/calibration.json)" -lt 1482 ]; then
    mode=both
    step calibrate-both env MODE=both bash scripts/run_calibrate.sh || exit 1
fi
echo "mode $mode, R1 catches $(caught calibrate-only/calibration.json) of 2000 with only"
echo "$mode" > mode.txt
with_first_rule "calibrate-$mode/calibration.json" "calibrate-$mode/calibration-r1.json"
calibration="$WORK/calibrate-$mode/calibration-r1.json"
step final env MODE="$mode" OUT="$WORK/final" CALIBRATION="$calibration" bash scripts/run_sets.sh
step threads limited python3 -I scripts/compare_off.py --old-bin "$NEW" --new-bin "$NEW" --old-args "--clean $mode" \
    --new-args "--clean $mode" --old-threads 1 --new-threads 3 --calibration "$calibration" --references "$BASE" \
    --sets "$TARGETS" --out check/threads
step cost env MODE="$mode" CALIBRATION_ON="$calibration" bash scripts/run_cost.sh
step tools-off env MODE=off SETS="$TARGETS" OUT="$WORK/realtools/off" CALIBRATION="$CALIBRATION_OFF" EXTRA="-a 0.45" \
    bash scripts/run_sets.sh
step tools-on env MODE="$mode" SETS="$TARGETS" OUT="$WORK/realtools/on" CALIBRATION="$calibration" EXTRA="-a 0.45" \
    bash scripts/run_sets.sh
for side in off on; do
    step "matches-$side" limited python3 -I scripts/tool_matches.py --reports "realtools/$side" --targets "$TARGETS" \
        --references "$BASE" --out "realtools/matches-$side.json"
done
step check limited unshare -n node scripts/quality.js --check --packguard "$NEW" --acorn "$ACORN" --out check/parses \
    --jobs 3 "$BASE/malware" "$BASE/benign" "$TARGETS"/*
echo "EVERYTHING DONE $(date -Is)"

set -uo pipefail
usage="usage: guard.sh stop | daily <time to stop, such as 17:50> <time to go on> <total GB>"
scripts="$(cd "$(dirname "$0")" && pwd)"

stop_collector() {
    pids="$(pgrep -f '^python3 -I [^ ]*/collect\.py --total-gb' || true)"
    [ -z "$pids" ] || kill -TERM $pids
    for _ in $(seq 60); do
        tmux has-session -t light-count 2>/dev/null || break
        sleep 1
    done
    sync
    tmux has-session -t light-count 2>/dev/null && echo "$(date '+%F %T') the collector still runs" || echo "$(date '+%F %T') the collector is stopped, everything is on disk"
}

sleep_until() {
    at="$(date -d "$1" +%s)"
    [ "$at" -gt "$(date +%s)" ] || at="$(date -d "tomorrow $1" +%s)"
    sleep "$((at - $(date +%s)))"
}

case "${1:?$usage}" in
stop)
    stop_collector
    ;;
daily)
    while true; do
        sleep_until "${2:?$usage}"
        stop_collector
        sleep_until "${3:?$usage}"
        bash "$scripts/run.sh" start count "${4:?$usage}"
    done
    ;;
*)
    echo "$usage"
    exit 2
    ;;
esac

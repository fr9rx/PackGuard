set -euo pipefail
base="$HOME/pg-light"
scripts="$base/repo/experiments/v21/scripts"
trap 'echo "MORE FAILED with status $?"' ERR
export MALLOC_ARENA_MAX=2

while tmux has-session -t light-more 2>/dev/null; do sleep 5; done
grep -q "^FETCHED" "$base/logs/more.log" || { echo "MORE FAILED: the download did not finish"; exit 1; }
echo "the harmless collector pauses, so that npm never sees more than 10 connections"
tmux kill-session -t light-count 2>/dev/null || true
sleep 5
free -m | sed -n 2p
bash "$scripts/capped.sh" 1800M python3 -I "$scripts/add_malware.py" mirrors && code=0 || code=$?
bash "$scripts/run.sh" start count 50
[ "$code" = 0 ] || { echo "MORE FAILED with status $code"; exit "$code"; }
echo "MORE DONE"

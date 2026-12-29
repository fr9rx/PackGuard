set -euo pipefail
usage="usage: grow.sh <packguard> <malware.model> <harmless.model so far> <number of a finished batch> <new harmless.model> <work folder>"
program="${1:?$usage}"
malware="${2:?$usage}"
before="${3:?$usage}"
batch="${4:?$usage}"
after="${5:?$usage}"
work="${6:?$usage}"
base="$HOME/pg-light"
scripts="$(cd "$(dirname "$0")" && pwd)"
trap 'echo "GROW FAILED with status $?"' ERR

for _ in $(seq 360); do
    if ! tmux has-session -t light-halves 2>/dev/null && [ -e "$base/manifest/batch_$batch.verified" ]; then
        break
    fi
    sleep 5
done
[ -e "$base/manifest/batch_$batch.verified" ] || { echo "batch $batch has not passed its check"; exit 1; }
if tmux has-session -t light-halves 2>/dev/null; then
    echo "another test is still running"
    exit 1
fi

free -m | sed -n 2p
part="${after%.model}.batch$batch.model"
bash "$scripts/capped.sh" 1100M "$program" light --side harmless -j 2 -o "$part" "$base/parts/count/benign/$batch"
bash "$scripts/capped.sh" 1300M "$program" light --merge -o "$after" "$before" "$part"
bash "$scripts/capped.sh" 1300M python3 "$scripts/halves.py" "$program" "$malware" "$after" "$base/parts/check/malware" "$base/parts/check/benign" --work "$work"
echo "GROW DONE"

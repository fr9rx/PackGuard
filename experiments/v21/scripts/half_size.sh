set -euo pipefail
usage="usage: half_size.sh <packguard> <harmless.model about twice as big as half of the malware> <work folder>"
program="${1:?$usage}"
harmless="${2:?$usage}"
work="${3:?$usage}"
base="$HOME/pg-light"
scripts="$(cd "$(dirname "$0")" && pwd)"
trap 'echo "HALF SIZE FAILED with status $?"' ERR

for _ in $(seq 360); do
    tmux has-session -t light-grow 2>/dev/null || break
    sleep 5
done
if tmux has-session -t light-grow 2>/dev/null; then
    echo "another test is still running"
    exit 1
fi

[ ! -e "$work" ] || { echo "$work is there already"; exit 1; }
mkdir -p "$work/malware"
python3 -I - "$base/parts/count/malware" "$work/malware" <<'END'
import os
import random
import sys

source, target = sys.argv[1:]
names = {}
for file in sorted(os.listdir(source)):
    names.setdefault(file.rsplit("@", 1)[0], []).append(file)
chosen = random.Random(21).sample(sorted(names), len(names) // 2)
for name in chosen:
    for file in names[name]:
        os.symlink(os.path.realpath(os.path.join(source, file)), os.path.join(target, file))
print("names", len(chosen), "of", len(names), "packages", sum(len(names[n]) for n in chosen))
END
free -m | sed -n 2p
bash "$scripts/capped.sh" 1100M "$program" light --side malware -j 2 -o "$work/malware.model" "$work/malware"
bash "$scripts/capped.sh" 1300M python3 "$scripts/halves.py" "$program" "$work/malware.model" "$harmless" "$base/parts/check/malware" "$base/parts/check/benign" --work "$work/halves"
echo "HALF SIZE DONE"

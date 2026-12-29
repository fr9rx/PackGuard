set -euo pipefail
usage="usage: both.sh <packguard> <work folder> <folder of harmless packages>...   (OPTIONS=\"--window 64\" goes to packguard light)"
program="${1:?$usage}"
work="${2:?$usage}"
shift 2
[ "$#" -gt 0 ] || { echo "$usage"; exit 2; }
read -ra options <<< "${OPTIONS:-}"
base="$HOME/pg-light"
scripts="$(cd "$(dirname "$0")" && pwd)"
trap 'echo "BOTH FAILED with status $?"' ERR

mkdir -p "$work"
free -m | sed -n 2p
[ -e "$work/malware.model" ] || bash "$scripts/capped.sh" 1800M "$program" light --side malware "${options[@]}" -j 2 -o "$work/malware.model" "$base/parts/count/malware"
parts=()
for folder in "$@"; do
    part="$work/harmless.part${#parts[@]}.model"
    [ -e "$part" ] || bash "$scripts/capped.sh" 1400M "$program" light --side harmless "${options[@]}" -j 2 -o "$part" "$folder"
    parts+=("$part")
done
if [ "${#parts[@]}" -gt 1 ]; then
    bash "$scripts/capped.sh" 1400M "$program" light --merge -o "$work/harmless.model" "${parts[@]}"
else
    cp "${parts[0]}" "$work/harmless.model"
fi
ls -l "$work"/*.model
bash "$scripts/capped.sh" 1600M python3 "$scripts/halves.py" "$program" "$work/malware.model" "$work/harmless.model" "$base/parts/check/malware" "$base/parts/check/benign" --work "$work/halves"
echo "BOTH DONE"

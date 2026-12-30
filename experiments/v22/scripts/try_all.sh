#!/usr/bin/env bash
set -euo pipefail
usage="usage: try_all.sh <work folder> <packguard> <rules> <packages that rules were weighed on> <folder with not_harmless.txt and found_m.txt> <lists folder>"
[ "$#" -eq 6 ] || { echo "$usage" >&2; exit 2; }
program="$(realpath "$2")" rules="$(realpath "$3")" seen="$(realpath "$4")" models="$(realpath "$5")" lists="$(realpath "$6")"
export program rules
mkdir -p "$1/parts" "$1/answers"
cd "$1"
sha256sum "$program" "$rules" > made_with.txt

mixed() {
    shuf --random-source=<(yes 22) | split -l 1500 -d -a 3 - "parts/$1_"
}

try_part() {
    name="$1" code=0
    [ ! -s "answers/$name.jsonl" ] || return 0
    choom -n 1000 -- nice -n 5 "$program" rules --check "$rules" -j 1 - < "parts/$name" > "answers/$name.partial" || code=$?
    if [ "$code" -gt 1 ] || [ "$(wc -l < "answers/$name.partial")" -ne "$(wc -l < "parts/$name")" ]; then
        echo "STOP: $name ended with $code after $(wc -l < "answers/$name.partial") of $(wc -l < "parts/$name") packages"
        return 255
    fi
    mv "answers/$name.partial" "answers/$name.jsonl"
    echo "$(date +%T) $name $(wc -l < "parts/$name")"
}
export -f try_part

if [ ! -s ready ]; then
    for done in "$HOME"/pg-light/manifest/batch_*.verified; do
        batch="$(basename "$done" .verified)"
        find "$HOME/pg-light/parts/count/benign/${batch#batch_}" -name '*.tgz' | sort
    done | grep -vFf "$models/not_harmless.txt" | { grep -vFf <(cut -c3- "$models/found_m.txt") || true; } | sort > all_h.txt
    sort "$seen" > seen_sorted.txt
    comm -23 all_h.txt seen_sorted.txt > fresh_h.txt
    comm -12 all_h.txt seen_sorted.txt > seen_h.txt
    cut -c3- "$lists/check.txt" | mixed 0_check
    cut -c3- "$lists/late.txt" | mixed 0_late
    cat "$lists/count_m.txt" "$lists/added_m.txt" | cut -c3- | sort -u | mixed 1_malware
    mixed 2_fresh < fresh_h.txt
    mixed 3_seen < seen_h.txt
    cat parts/* | wc -l > ready
fi
echo "$(date +%T) $(cat ready) packages: $(wc -l < fresh_h.txt) fresh and $(wc -l < seen_h.txt) seen harmless"
ls parts | xargs -P 3 -I{} bash -c 'try_part {}'
echo "$(date +%T) all packages tried"

#!/usr/bin/env bash
set -euo pipefail
usage="usage: locked_test.sh <new work folder> <packguard> <harmless file> <rules> <strict malware file> <malware file that ships>"
[ "$#" -eq 6 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
parts="$HOME/pg-light/parts/test"
program="$(realpath "$2")" harmless="$(realpath "$3")" rules="$(realpath "$4")" strict="$(realpath "$5")" ships="$(realpath "$6")"
[ ! -e "$1" ] || { echo "$1 is there already: the locked test is opened only once" >&2; exit 1; }
mkdir -p "$1"
cd "$1"
date +%T
sha256sum "$program" "$harmless" "$strict" "$ships" "$rules" > opened_with.txt
{ find "$parts/malware" -name '*.tgz' | sort | sed 's/^/M /'; find "$parts/benign" -name '*.tgz' | sort | sed 's/^/H /'; } > test.txt
cut -c1 test.txt | sort | uniq -c
for name in strict ships; do
    cut -c3- test.txt | "$here/capped.sh" 2500M "$program" scan --mode light --model "${!name}" --model "$harmless" -j 3 --jobs > "scan_$name.jsonl" 2> "scan_$name.err"
    "$here/capped.sh" 2500M python3 "$here/scan_table.py" "scan_$name.jsonl" test.txt
    date +%T
done
{ grep '^M' test.txt | cut -c3- | "$here/capped.sh" 2500M "$program" rules --check "$rules" -j 3 - || [ $? -eq 1 ]; } > tried.jsonl
"$here/capped.sh" 2500M python3 "$here/groups.py" tried.jsonl test.txt scan_strict.jsonl scan_ships.jsonl
echo "locked test done"

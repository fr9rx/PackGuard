import argparse
import json
import os
import random
import sys
import tarfile
import time

MOST_FILE = 1 << 20
MOST_ALL = 64 << 20
CODE = (".js", ".cjs", ".mjs", ".ts", ".jsx", ".tsx", ".es", ".es6", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".py", ".json", ".gyp")


def read(path):
    """
    Returns {path in the package: content} from a package archive without writing anything to disk. At most 1 MiB of a file is
    read, as Stage 2 does, and at most 64 MiB of a package. Large files that are no code are left out.
    """
    files, room = {}, MOST_ALL
    with tarfile.open(path, "r:gz") as archive:
        for member in archive:
            if not member.isfile() or room <= 0:
                continue
            name = member.name.split("/", 1)[-1]
            if member.size > MOST_FILE and not name.lower().endswith(CODE):
                continue
            files[name] = archive.extractfile(member).read(min(MOST_FILE, room))
            room -= len(files[name])
    return files


def main():
    """
    Writes one JSON line per package of the list: side (M or H), path, probability, whether Stage 2 flags it, seconds, and the
    number of pieces of code it had. Packages that are already in the output are skipped, so a stopped run can go on.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("code", help="the folder that holds stage2_filter.py")
    parser.add_argument("model")
    parser.add_argument("list")
    parser.add_argument("out")
    parser.add_argument("--part", default="0/1", help="which part of the list, as number/of how many")
    parser.add_argument("--first", type=int, default=900, help="how many random harmless packages to read together with the malware, before the others")
    args = parser.parse_args()
    sys.path.insert(0, args.code)
    from pathlib import Path
    from record_builder import package_bytes_to_record
    from stage2_filter import PackGuardStage2Model
    part, parts = map(int, args.part.split("/"))
    done = set()
    if os.path.exists(args.out):
        with open(args.out, encoding="utf-8") as f:
            done = {json.loads(line)["path"] for line in f if line.endswith("\n")}
    model = PackGuardStage2Model(model_dir=Path(args.model), threads=1)
    with open(args.list, encoding="utf-8") as f:
        rows = [line.rstrip("\n").split(" ", 1) for line in f if line.strip()]
    random.Random(22).shuffle(rows)
    harmless = [r for r in rows if r[0] == "H"]
    first = [r for r in rows if r[0] == "M"] + harmless[:args.first]
    random.Random(23).shuffle(first)
    rows = (first + harmless[args.first:])[part::parts]
    with open(args.out, "a", encoding="utf-8", newline="\n") as out:
        for side, path in rows:
            if path in done:
                continue
            start, answer = time.time(), {"side": side, "path": path}
            try:
                record = package_bytes_to_record(os.path.basename(path), read(path))
                model._cache._store.clear()
                _, prob = model.predict_records_batch([record], batch_size=24)[0]
                answer.update(prob=round(float(prob), 6), flagged=bool(prob >= model.threshold), chunks=len(record["chunks"]))
            except Exception as error:
                answer["error"] = "%s: %s" % (type(error).__name__, str(error)[:120])
            answer["seconds"] = round(time.time() - start, 3)
            out.write(json.dumps(answer) + "\n")
            out.flush()


if __name__ == "__main__":
    main()

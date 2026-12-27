import argparse
import importlib.util
import json
import os
import shutil
import statistics

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("cost_v18", os.path.join(HERE, "..", "..", "v18", "scripts", "cost.py"))
v18 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v18)

VARIANTS = {"both off": ["--trace", "0", "--script-model", "0"], "tracing": ["--trace", "1", "--script-model", "0"],
            "model": ["--trace", "0", "--script-model", "1"], "both on": ["--trace", "1", "--script-model", "1"]}
ROUNDS = 3


def main():
    """
    Measures program size, time per package and peak memory with each switch
    off and on, on benign packages with an install script that starts a .js
    file, one thread and one tiny reference, the four variants in turn.
    """
    ap = argparse.ArgumentParser()
    for name in ("before", "bin", "tiny", "packages", "work", "out"):
        ap.add_argument("--" + name, required=True)
    ap.add_argument("--count", type=int, default=100)
    args = ap.parse_args()
    names = sorted(os.listdir(args.packages))
    packages = [os.path.join(args.packages, p) for p in names[::max(1, len(names) // args.count)]]
    packages = [p for p in packages if os.path.getsize(p) < 2000000]
    runs = {name: [] for name in VARIANTS}
    for _ in range(ROUNDS):
        for name, options in VARIANTS.items():
            runs[name].append(v18.run(args.bin, options, args.tiny, packages, os.path.join(args.work, "cost")))
    shutil.rmtree(os.path.join(args.work, "cost"), ignore_errors=True)
    result = {"packages": len(packages), "program_bytes": {"before": os.path.getsize(args.before),
                                                           "now": os.path.getsize(args.bin)}}
    for name, got in runs.items():
        result[name] = {"seconds": [round(s, 2) for s, _ in got],
                        "ms_per_package": round(statistics.median(s for s, _ in got) / len(packages) * 1000, 1),
                        "peak_MiB": round(max(m for _, m in got) / 1024, 1)}
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()

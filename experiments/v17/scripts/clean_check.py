import argparse
import concurrent.futures
import importlib.util
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("measure_v16", os.path.join(HERE, "..", "..", "v16", "scripts", "measure.py"))
v16 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v16)


def main():
    """Counts what the count model alone flags with every --clean mode, on real tools' output and the test sets."""
    ap = argparse.ArgumentParser()
    for name in ("bin", "tiny", "tools", "sets", "work", "out"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    groups = {"tools " + n: os.path.join(args.tools, n) for n in sorted(os.listdir(args.tools))
              if "obfuscator" in n or "original" in n}
    groups.update({"set " + n: os.path.join(args.sets, n) for n in sorted(os.listdir(args.sets))
                   if os.path.isdir(os.path.join(args.sets, n))})

    def flagged(job):
        """Returns how many packages of one group the model flags with one --clean mode, and of how many."""
        (name, folder), mode = job
        out = os.path.join(args.work, mode, name.replace(" ", "_"))
        reports = v16.scan(args.bin, ["--clean", mode, "-p", "1", "-j", "1"], args.tiny, v16.folders(folder), out)
        return name, mode, sum(r["count_flagged"] for r in reports.values()), len(reports)

    result = {name: {} for name in groups}
    with concurrent.futures.ThreadPoolExecutor(3) as ex:
        for name, mode, count, total in ex.map(flagged, [(g, m) for g in groups.items() for m in ("off", "only", "both")]):
            result[name][mode] = "%d of %d" % (count, total)
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()

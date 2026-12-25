import argparse
import csv
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load(version, name):
    """Returns the script name of an earlier experiment as a module."""
    spec = importlib.util.spec_from_file_location("%s_%s" % (name, version),
                                                  os.path.join(HERE, "..", "..", version, "scripts", name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def with_grammar(scan):
    """Returns v16's scan() with --grammar 1 added to its options."""
    return lambda binary, options, *rest: scan(binary, [*options, "--grammar", "1"], *rest)


def as_v17_scores(path, setting, out):
    """Copies the experiment's scores to out with those of the shipped setting in the column v17's comparison reads."""
    column = "o%d_w%d" % (setting["order"], setting["window"])
    with open(path, newline="") as f, open(out, "w", newline="") as g:
        writer = csv.writer(g)
        writer.writerow(["package", "o3_w1024"])
        writer.writerows([r["package"], r[column]] for r in csv.DictReader(f))


def main():
    """
    Measures the scanner with --grammar 1 by v17's own scripts: 'sets' for the
    test sets, the scores of the calibrate sample against the experiment's
    code and the real tools; 'clean' for the same with every --clean mode.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["sets", "clean"])
    for name in ("bin", "sets", "tools", "work", "out"):
        ap.add_argument("--" + name, required=True)
    for name in ("old", "references", "calibration", "calibrated", "disjoint", "packages", "scores", "compared"):
        ap.add_argument("--" + name)
    args = ap.parse_args()
    if args.step == "clean":
        clean = load("v17", "clean_check")
        clean.v16.scan = with_grammar(clean.v16.scan)
        sys.argv = ["clean_check.py", "--bin", args.bin, "--tiny", os.path.join(args.work, "tiny"), "--tools",
                    os.path.join(args.tools, "targets"), "--sets", args.sets, "--work", os.path.join(args.work, "clean"),
                    "--out", args.out]
        clean.main()
        return
    v17 = load("v17", "measure")
    v17.scan = with_grammar(v17.scan)
    v17.COUNT_FIELDS += ("count_grammar", "count_shapes")
    os.makedirs(args.work, exist_ok=True)
    setting = json.load(open(args.compared))["to_ship"]["rules"]
    scores = os.path.join(args.work, "scores.csv")
    as_v17_scores(args.scores, setting, scores)
    args.scores = scores
    result = {}
    old, new, changed = v17.test_sets(args, result)
    v17.compare_scores(args, result)
    v17.real_tools(args, result)
    v17.full_check(args, old, new, changed, result)
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))
    print("DONE")


if __name__ == "__main__":
    main()

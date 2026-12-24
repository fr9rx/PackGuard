import argparse
import csv
import json
import math
import os

ORDERS = (3, 4, 6)
WINDOWS = {"js": (64, 256, 1024), "scripts": (16, 64, 256)}
RUNS = {"js": "js", "scripts": "scripts"}
BUDGET = 0.006
PASS = {"caught": 50, "benign": 19, "script_share": 0.01}


def wilson(k, n):
    """Returns [share, low, high] of k of n with its 95% Wilson interval, or None when n is 0."""
    if n == 0:
        return None
    z, p = 1.959964, k / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round(v, 4) for v in (p, (mid - half) / (1 + z * z / n), (mid + half) / (1 + z * z / n))]


def read_scores(data, corpus, run):
    """Returns {package number: row} of one count_score run."""
    with open(os.path.join(data, "runs", "%s_%s.csv" % (RUNS[corpus], run)), newline="") as f:
        return {int(r["package"]): r for r in csv.DictReader(f)}


def value(row, setting):
    """Returns a package's score under setting, minus infinity when it has none."""
    return float(row["o%d_w%d" % setting]) if row else -math.inf


def choose(corpus, inner, benign, missed):
    """Returns (setting, threshold, caught) from scores inside the counted parts; a score above the threshold is flagged."""
    allowed = int(len(benign) * BUDGET)
    best = None
    for order in ORDERS:
        for window in WINDOWS[corpus]:
            setting = (order, window)
            top = sorted((value(inner.get(i), setting) for i in benign), reverse=True)
            threshold = max(top[allowed], 0.0) if len(top) > allowed else 0.0
            caught = sum(value(inner.get(i), setting) > threshold for i in missed)
            if best is None or caught > best[2]:
                best = (setting, threshold, caught)
    return best


def judge_time(data, packages, missed, calm):
    """
    Returns the result of the check by time: thresholds from the run on the
    older malware, applied to the newest malware and one part of the benign
    packages. Caught is counted over all newest malware that was scored, and
    over those of them that Stage 1 is known to miss.
    """
    result, caught, scored = {}, set(), set()
    for corpus in WINDOWS:
        inner, final = read_scores(data, corpus, "time_threshold"), read_scores(data, corpus, "time_final")
        newer = [i for i in inner if packages[i]["side"] == "malware"]
        setting, threshold, _ = choose(corpus, inner, [i for i in calm[corpus] if i in inner], newer)
        newest = [i for i in final if packages[i]["side"] == "malware"]
        quiet = [i for i in calm[corpus] if i in final]
        flagged = {i for i in final if value(final[i], setting) > threshold}
        caught |= flagged & set(newest)
        scored |= set(newest)
        alarms = len(flagged & set(quiet))
        result[corpus] = {"order": setting[0], "window": setting[1], "threshold": round(threshold, 4),
                          "malware": len(newest), "caught": len(flagged & set(newest)), "benign": len(quiet),
                          "benign_flagged": alarms, "benign_share": wilson(alarms, len(quiet))}
    known = scored & set(missed)
    result["both"] = {"malware": len(scored), "caught": len(caught), "share": wilson(len(caught), len(scored)),
                      "missed_by_stage1": len(known), "missed_caught": len(caught & known)}
    return result


def file_sizes(data, packages):
    """Returns ([path and size of every JavaScript corpus file], {package number: bytes of JavaScript})."""
    files, totals = [], {}
    for line in open(os.path.join(data, "js.list")):
        i, path = line.rstrip("\n").split("\t")
        files.append((path, os.path.getsize(path)))
        totals[int(i)] = totals.get(int(i), 0) + files[-1][1]
    return files, totals


def main():
    """Chooses thresholds inside the counted parts, applies them to the held-out ones and judges the pass rule."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--calibrated", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--whole", action="store_true")
    args = ap.parse_args()
    if args.whole:
        RUNS["scripts"] = "scripts_whole"
    packages = json.load(open(os.path.join(args.data, "packages.json")))
    verdict = {}
    with open(args.calibrated, newline="") as f:
        for r in csv.DictReader(f):
            if r["held_out"] == "name" or r["sample"] == "benign":
                verdict[(r["sample"], r["package"])] = r["R1"] == "1"
    number = {(p["side"], p["folder"]): i for i, p in enumerate(packages)}
    absent = [k for k in verdict if k not in number]
    if absent:
        raise SystemExit("not in the corpus: %s" % absent[:5])
    missed = [number[k] for k, flagged in verdict.items() if k[0] == "malware" and not flagged]
    calm = {"js": [number[k] for k, flagged in verdict.items() if k[0] == "benign" and not flagged],
            "scripts": [i for i, p in enumerate(packages) if p["side"] == "benign_scripts" and p["script"]]}
    all_benign = sum(k[0] == "benign" for k in verdict)
    parts = sorted({p["part"] for p in packages})
    chosen, hits = [], {"js": {}, "scripts": {}}
    for out in parts:
        for corpus in WINDOWS:
            inner = {}
            for other in parts:
                if other != out:
                    rows = read_scores(args.data, corpus, "parts_%d_%d" % tuple(sorted((out, other))))
                    inner.update({i: r for i, r in rows.items() if packages[i]["part"] == other})
            setting, threshold, caught = choose(corpus, inner, [i for i in calm[corpus] if packages[i]["part"] != out],
                                                [i for i in missed if packages[i]["part"] != out])
            chosen.append({"part": out, "model": corpus, "order": setting[0], "window": setting[1],
                           "threshold": round(threshold, 4), "caught_inside": caught})
            rows = read_scores(args.data, corpus, "parts_%d" % out)
            for i in missed + calm[corpus]:
                if packages[i]["part"] == out and value(rows.get(i), setting) > threshold:
                    name = "o%d_w%d" % setting
                    hits[corpus][i] = {"score": value(rows[i], setting), "threshold": round(threshold, 4),
                                       "file": int(rows[i][name + "_file"]), "at": int(rows[i][name + "_at"]),
                                       "window": setting[1]}
    caught = {c: [i for i in missed if i in hits[c]] for c in hits}
    alarms = {c: [i for i in calm[c] if i in hits[c]] for c in hits}
    both = sorted(set(caught["js"]) | set(caught["scripts"]))
    script_only = [i for i in missed if packages[i]["script"] and not packages[i]["js"]]
    share = len(alarms["scripts"]) / len(calm["scripts"])
    result = {
        "missed": len(missed), "missed_script_only": len(script_only),
        "missed_with_script": sum(packages[i]["script"] for i in missed),
        "caught": len(both), "caught_share": wilson(len(both), len(missed)),
        "caught_js": len(caught["js"]), "caught_scripts": len(caught["scripts"]),
        "caught_script_only": len(set(both) & set(script_only)),
        "benign_added": len(alarms["js"]), "benign_added_share": wilson(len(alarms["js"]), all_benign),
        "script_benign": len(calm["scripts"]), "script_benign_flagged": len(alarms["scripts"]),
        "script_benign_share": wilson(len(alarms["scripts"]), len(calm["scripts"])),
        "chosen": chosen,
        "pass": len(both) >= PASS["caught"] and len(alarms["js"]) <= PASS["benign"] and share <= PASS["script_share"]}
    stage1 = {side: sum(k[0] == side and flagged for k, flagged in verdict.items()) for side in ("malware", "benign")}
    sampled = sum(k[0] == "malware" for k in verdict)
    result["stage1_alone"] = {"caught": wilson(stage1["malware"], sampled), "benign": wilson(stage1["benign"], all_benign)}
    result["with_models"] = {"caught": wilson(stage1["malware"] + len(both), sampled),
                             "benign": wilson(stage1["benign"] + len(alarms["js"]), all_benign)}
    files, totals = file_sizes(args.data, packages)
    small = [i for i in caught["js"] if files[hits["js"][i]["file"]][1] <= 65536 and totals[i] <= 131072]
    result["caught_js_of_benign_size"] = len(small)
    texts = {i: open(os.path.join(packages[i]["path"], "install_scripts.txt"), "rb").read() for i in calm["scripts"]}
    alone = [i for i in calm["scripts"]
             if not any(texts[j] == texts[i] and packages[j]["part"] != packages[i]["part"] for j in calm["scripts"])]
    result["script_texts"] = len(set(texts.values()))
    result["script_texts_flagged"] = len({texts[i] for i in alarms["scripts"]})
    result["script_unseen_benign"] = len(alone)
    result["script_unseen_flagged"] = len(set(alone) & set(alarms["scripts"]))
    result["time"] = judge_time(args.data, packages, missed, calm)
    details = {kind: {c: [dict(hits[c][i], package=packages[i]["folder"], number=i) for i in found[c]] for c in found}
               for kind, found in (("caught", caught), ("alarms", alarms))}
    os.makedirs(args.out, exist_ok=True)
    json.dump(result, open(os.path.join(args.out, "result.json"), "w"), indent=1)
    json.dump(details, open(os.path.join(args.out, "details.json"), "w"), indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()

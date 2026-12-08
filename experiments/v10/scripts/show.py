import argparse
import json
import os
import subprocess


def clip(text, limit):
    """Returns text cut to limit characters, with a marker when it was cut."""
    text = text.replace("\r", "")
    return text if len(text) <= limit else text[:limit] + " [...%d more]" % (len(text) - limit)


def normalised(normview, path, start, length):
    """Returns the normalised slice of path that normview prints, or an error note."""
    try:
        out = subprocess.run([normview, path, str(start), str(length)], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "<normview failed: %s>" % e
    if out.returncode != 0:
        return "<normview: %s>" % out.stderr.decode("utf-8", "replace").strip()
    return out.stdout.decode("utf-8", "replace").strip()


def raw_text(path, start, limit):
    """Returns up to limit bytes of the file at path from byte start, decoded as UTF-8."""
    try:
        with open(path.split("#", 1)[0], "rb") as f:
            f.seek(start)
            return f.read(limit).decode("utf-8", "replace")
    except OSError as e:
        return "<%s>" % e


def show(entry, args):
    """Prints the flagging chunks of one triage entry: scores, the benign text that was scored and,
    when the reference set is still on disk, the matched malware text. Output stays on the server."""
    pid = entry["package"]
    print("=" * 100)
    s = entry["summary"]
    print("%s  runs=%s  proposed=%s (%s)" % (pid, s["runs"], s["proposed_cause"], s["proposed_reason"]))
    print("files: %s" % s["files"])
    for run in entry["runs"]:
        chunks = sorted(entry["chunks"][run], key=lambda c: c["ncd"])
        if run != entry["runs"][0] and [c["match_file"] for c in chunks] == [
                c["match_file"] for c in sorted(entry["chunks"][entry["runs"][0]], key=lambda c: c["ncd"])]:
            print("-- %s: same %d flagging matches as %s" % (run, len(chunks), entry["runs"][0]))
            continue
        print("-- %s: %d flagging chunks" % (run, len(chunks)))
        for c in chunks[:args.chunks]:
            print("  [%s] %s @%d len %d ncd %.4f benign %.4f -> %s | benign: %s" % (
                c["view"], c["file"], c["start"], c["length"], c["ncd"],
                c["benign_ncd"] if c["gap"] is not None else -1, c["match_file"], c["benign_match"]))
            bpath = os.path.join(args.test, pid, c["file"])
            mpath = os.path.join(args.curve, run, "malware", c["match_file"])
            if c["view"] == "raw":
                print("    BENIGN: " + clip(c["text"], args.limit).replace("\n", "\n            "))
                start = c.get("match_start") or 0
                mal = raw_text(mpath, start, args.limit) if os.path.exists(mpath.split("#", 1)[0]) else None
            else:
                print("    BENIGN: " + clip(normalised(args.normview, bpath, c["start"], c["length"]), args.limit))
                mal = normalised(args.normview, mpath, 0, 0) if os.path.exists(mpath.split("#", 1)[0]) else None
            if mal is None:
                print("    MALWARE: <reference not on disk>")
            else:
                print("    MALWARE: " + clip(mal, args.limit).replace("\n", "\n             "))
        if len(chunks) > args.chunks:
            print("  ... %d more flagging chunks" % (len(chunks) - args.chunks))


def main():
    """Prints the flagging chunks of the named packages (or all) from triage_detail.json for reading by hand."""
    ap = argparse.ArgumentParser()
    ap.add_argument("packages", nargs="*")
    ap.add_argument("--detail", default="~/pg-fa-triage/out/triage_detail.json")
    ap.add_argument("--curve", default="~/pg-curve/seed20261114")
    ap.add_argument("--test", default="~/pg-curve/test/benign")
    ap.add_argument("--normview", default="~/pg-fa-triage/bin/normview")
    ap.add_argument("--chunks", type=int, default=6)
    ap.add_argument("--limit", type=int, default=400)
    ap.add_argument("--cause", type=int)
    args = ap.parse_args()
    for name in ("detail", "curve", "test", "normview"):
        setattr(args, name, os.path.expanduser(getattr(args, name)))
    with open(args.detail, encoding="utf-8") as f:
        detail = json.load(f)
    for entry in detail:
        if args.packages and entry["package"] not in args.packages:
            continue
        if args.cause is not None and entry["summary"]["proposed_cause"] != args.cause:
            continue
        show(entry, args)


if __name__ == "__main__":
    main()

import argparse
import json
import math
import os
import re
import sys
from pathlib import Path

MOST_FILE = 1 << 20
MOST_CODE = 4 << 20


def claim_stdout():
    """Returns a private handle to standard output and sends every other print to standard error."""
    answers = os.fdopen(os.dup(1), "w", encoding="utf-8", newline="\n")
    os.dup2(2, 1)
    sys.stdout = sys.stderr
    return answers


def whole_files(report):
    """
    Returns the report with one chunk per file. The scanner cuts a file into chunks that overlap by half, and the model would
    read most code twice, with cuts in it. Offsets are in bytes; where a file is no valid UTF-8 a seam can be off by a few.
    """
    files = {}
    for chunk in sorted(report.get("chunks") or [], key=lambda chunk: chunk.get("start") or 0):
        first, code = files.setdefault((chunk.get("file"), chunk.get("kind")), (chunk, bytearray()))
        code[chunk.get("start") or 0:] = (chunk.get("text") or "").encode("utf-8", "surrogatepass")
    chunks = [{**first, "start": 0, "text": code.decode("utf-8", "replace")} for first, code in files.values()]
    return {**report, "chunks": chunks}


def read_first(report):
    """
    Returns what Stage 2 reads of a report with whole files, and whether that is only a part: at most MOST_FILE characters of a
    file and MOST_CODE in all, so that a large package cannot fill the memory. Install scripts and the files they start come
    first, then the others in the order of record_builder.py. No file is left out for its name, as that file does with a
    readme.js, because malware could hide there.
    """
    from record_builder import RE_SCRIPT_TARGET_FILE, _file_priority_key

    files = report["chunks"]
    scripts = "\n".join(chunk["text"] for chunk in files if chunk.get("kind") == "install_script")
    started = {name.removeprefix("./") for name in RE_SCRIPT_TARGET_FILE.findall(scripts)}
    files.sort(key=lambda chunk: (chunk.get("kind") != "install_script", _file_priority_key(chunk["file"], len(chunk["text"]), started)))
    chunks, room = [], MOST_CODE
    for chunk in files:
        text = chunk["text"][:min(MOST_FILE, room)]
        room -= len(text)
        if text:
            chunks.append({**chunk, "text": text})
    is_part = MOST_CODE - room < sum(len(chunk["text"]) for chunk in files)
    return {**report, "chunks": chunks}, is_part


def score(model, report):
    """Scores one report as stage2_filter.py --reports does for a folder that holds only it."""
    if model._cache is not None:
        model._cache._store.clear()
    _, prob = model.predict_records_batch([report], batch_size=24)[0]
    if not math.isfinite(float(prob)):
        raise ValueError(f"the model gave no number: {prob}")
    return round(float(prob), 6), bool(prob >= model.threshold)


def main():
    """Loads the model once, then answers one JSON line for every report line on standard input."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-dir", required=True)
    args = parser.parse_args()
    answers = claim_stdout()

    def answer(value):
        """Writes one answer line and sends it on."""
        answers.write(json.dumps(value) + "\n")
        answers.flush()

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from stage2_filter import PackGuardStage2Model

    model = PackGuardStage2Model(model_dir=Path(args.model_dir))
    answer({"ready": True, "threshold": model.threshold})
    for line in sys.stdin.buffer:
        head = re.match(rb'\{"id":(\d+),', line)
        ident = int(head.group(1)) if head else None
        try:
            request = json.loads(line.decode("utf-8"))
            report, is_part = read_first(whole_files(request["report"]))
            del line, request
            prob, flagged = score(model, report)
            answer({"id": ident, "prob": prob, "flagged": flagged, "threshold": model.threshold, "is_part": is_part})
        except Exception as error:
            answer({"id": ident, "error": f"{type(error).__name__}: {error}"})


if __name__ == "__main__":
    main()

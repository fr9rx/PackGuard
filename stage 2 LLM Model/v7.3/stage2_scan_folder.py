"""
PackGuard Stage 2 v7.1 — Standalone Folder / Archive Scanner.
Drop-in parity with Stage 2 v7 `stage2_scan_folder.py`.
"""

import argparse
import csv
import json
import os
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple

V71_DIR = Path(__file__).resolve().parent
if str(V71_DIR) not in sys.path:
    sys.path.insert(0, str(V71_DIR))

from record_builder import package_dir_to_record
from stage2_filter import PackGuardStage2Model

ARCHIVE_EXT = (".tgz", ".tar.gz")


def find_package_root(extracted: Path) -> Path:
    entries = list(extracted.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return extracted


def iter_package_records(packages_dir: Path) -> Iterator[Tuple[str, Dict[str, Any]]]:
    for entry in sorted(packages_dir.iterdir()):
        if entry.is_dir():
            record = package_dir_to_record(entry)
            record["package"] = entry.name
            yield entry.name, record
        elif entry.is_file() and entry.name.endswith(ARCHIVE_EXT):
            with tempfile.TemporaryDirectory(prefix="pg-stage2-v71-") as tmp:
                try:
                    with tarfile.open(entry, "r:gz") as tar:
                        try:
                            tar.extractall(tmp, filter="data")
                        except TypeError:
                            tar.extractall(tmp)
                except (tarfile.TarError, OSError) as exc:
                    yield entry.name, {"package": entry.name, "chunks": [], "error": str(exc)}
                    continue
                record = package_dir_to_record(find_package_root(Path(tmp)))
                record["package"] = entry.name
                yield entry.name, record


def main() -> None:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Run PackGuard Stage 2 v7.3 on every package in a folder.")
    parser.add_argument("--packages", default="~/pg-scan/packages")
    parser.add_argument("--out-dir", default="~/pg-scan/stage2_v7_3")
    parser.add_argument("--model-dir", default=str(here / "model_int8"))
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--threads", type=int, default=min(8, os.cpu_count() or 4))
    parser.add_argument("--batch-size", type=int, default=24)
    parser.add_argument("--adaptive-passes", action="store_true")
    parser.add_argument("--audit-borderline", action="store_true")
    args = parser.parse_args()

    packages_dir = Path(os.path.expanduser(args.packages)).resolve()
    out_dir = Path(os.path.expanduser(args.out_dir)).resolve()
    if not packages_dir.is_dir():
        raise SystemExit(f"Package folder not found: {packages_dir}")
    out_dir.mkdir(parents=True, exist_ok=True)

    model = PackGuardStage2Model(Path(args.model_dir), threshold=args.threshold, threads=args.threads)

    entries = sorted(
        e for e in packages_dir.iterdir()
        if e.is_dir() or (e.is_file() and e.name.endswith(ARCHIVE_EXT))
    )
    n_entries = len(entries)
    if args.adaptive_passes and n_entries > 0:
        n_passes = 2 if n_entries <= 4000 else (3 if n_entries <= 10000 else (4 if n_entries <= 25000 else 6))
    else:
        n_passes = 1
    pass_size = max(1, (n_entries + n_passes - 1) // n_passes)

    rows: List[Dict[str, Any]] = []
    borderline_queue: List[Tuple[int, Dict[str, Any]]] = []
    batch: List[Tuple[str, Dict[str, Any]]] = []
    started = time.perf_counter()

    def flush() -> None:
        if not batch:
            return
        t0 = time.perf_counter()
        verdicts = model.predict_records_batch([rec for _, rec in batch], batch_size=args.batch_size)
        per_pkg_ms = (time.perf_counter() - t0) * 1000.0 / len(batch)
        for (name, rec), (flagged, prob) in zip(batch, verdicts):
            row = {
                "package": name,
                "stage2_flagged": flagged,
                "stage2_prob": round(prob, 6),
                "chunks": len(rec.get("chunks") or []),
                "ms": round(per_pkg_ms, 2),
                "error": rec.get("error", ""),
            }
            row_idx = len(rows)
            rows.append(row)
            if args.audit_borderline and (not flagged) and (0.25 <= prob < model.threshold) and row["chunks"] > 0:
                borderline_queue.append((row_idx, rec))
            verdict = "MALICIOUS" if flagged else "BENIGN"
            note = "  (no JS or install scripts)" if not row["chunks"] else ""
            print(f"{verdict:<9} {prob:.4f}  {name}{note}", flush=True)
        batch.clear()

    for p_idx in range(n_passes):
        chunk_entries = entries[p_idx * pass_size : (p_idx + 1) * pass_size]
        if n_passes > 1 and chunk_entries:
            print(f"Pass {p_idx + 1}/{n_passes} ({len(chunk_entries)} packages)", flush=True)
        for entry in chunk_entries:
            if entry.is_dir():
                record = package_dir_to_record(entry)
                record["package"] = entry.name
                batch.append((entry.name, record))
            else:
                with tempfile.TemporaryDirectory(prefix="pg-stage2-v73-") as tmp:
                    try:
                        with tarfile.open(entry, "r:gz") as tar:
                            try:
                                tar.extractall(tmp, filter="data")
                            except TypeError:
                                tar.extractall(tmp)
                        record = package_dir_to_record(find_package_root(Path(tmp)))
                        record["package"] = entry.name
                    except (tarfile.TarError, OSError) as exc:
                        record = {"package": entry.name, "chunks": [], "error": str(exc)}
                    batch.append((entry.name, record))
            if len(batch) >= args.batch_size:
                flush()
        flush()

    borderline_audit: List[Dict[str, Any]] = []
    if args.audit_borderline and borderline_queue:
        orig_k = model.max_k_beast
        model.max_k_beast = max(12, orig_k)
        try:
            for row_idx, rec in borderline_queue:
                det = model.predict_record_detailed(rec, batch_size=args.batch_size)
                rows[row_idx]["stage2_flagged"] = bool(det["flagged"])
                rows[row_idx]["stage2_prob"] = round(float(det["prob"]), 6)
                borderline_audit.append({
                    "package": rows[row_idx]["package"],
                    "audited_flagged": bool(det["flagged"]),
                    "audited_prob": round(float(det["prob"]), 6),
                    "verdict_band": det.get("verdict_band", ""),
                    "tier_used": det.get("tier_used", ""),
                })
        finally:
            model.max_k_beast = orig_k

    total_seconds = time.perf_counter() - started
    flagged_count = sum(1 for r in rows if r["stage2_flagged"])
    summary: Dict[str, Any] = {
        "model": model.onnx_path.name,
        "packages": len(rows),
        "flagged": flagged_count,
        "flagged_rate": (flagged_count / len(rows)) if rows else 0.0,
        "empty_packages": sum(1 for r in rows if not r["chunks"]),
        "threshold": model.threshold,
        "passes": n_passes,
        "seconds": round(total_seconds, 2),
        "results": rows,
    }
    if args.audit_borderline:
        summary["borderline_audit"] = borderline_audit
    (out_dir / "results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    with (out_dir / "results.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["package", "stage2_flagged", "stage2_prob", "chunks", "ms", "error"])
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()

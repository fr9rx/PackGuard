import argparse
import copy
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = {"malware": ROOT / "data" / "from-instance" / "combined", "benign": ROOT / "data" / "from-instance" / "benign"}
NAMES = ROOT / "data" / "reference-sets"
LOCAL_HEADER = 30


def wanted_names(size, kind):
    path = NAMES / f"{size}-{kind}.txt"
    return set(path.read_text(encoding="utf-8").split("\n")) - {""} if path.exists() else None


def copy_entries(source_path, target_path, names):
    """Copies the entries of the named packages as they are, still compressed and encrypted."""
    packages = set()
    with zipfile.ZipFile(source_path) as source, zipfile.ZipFile(target_path, "w") as target:
        for info in source.infolist():
            package = info.filename.split("/")[0]
            if info.is_dir() or (names is not None and package not in names):
                continue
            source.fp.seek(info.header_offset)
            header = source.fp.read(LOCAL_HEADER)
            rest = int.from_bytes(header[26:28], "little") + int.from_bytes(header[28:30], "little")
            data = header + source.fp.read(rest + info.compress_size)
            entry = copy.copy(info)
            entry.header_offset = target.fp.tell()
            target.fp.write(data)
            target.filelist.append(entry)
            target.NameToInfo[entry.filename] = entry
            packages.add(package)
        target.start_dir = target.fp.tell()
        target._didModify = True
    return packages


def main():
    parser = argparse.ArgumentParser(
        description="Makes the full and half reference sets of the app from the encrypted zips in data/from-instance. "
                    "Nothing is decrypted or unpacked. The malware zips hold live malware: do not unpack them on Windows.")
    parser.add_argument("target", type=Path, nargs="?", default=ROOT / "build" / "references")
    parser.add_argument("--set", choices=["full", "half"], action="append", help="default: both")
    args = parser.parse_args()
    for size in args.set or ["full", "half"]:
        for kind, folder in SOURCES.items():
            names = wanted_names(size, kind)
            target = args.target / size / kind
            target.mkdir(parents=True, exist_ok=True)
            found = set()
            for path in sorted(folder.glob("*.zip")):
                found |= copy_entries(path, target / path.name, names)
            if names is not None and found != names:
                sys.exit(f"{size} {kind}: {len(names - found)} packages are not in {folder}")
            print(f"{target}: {len(found)} packages")


if __name__ == "__main__":
    main()

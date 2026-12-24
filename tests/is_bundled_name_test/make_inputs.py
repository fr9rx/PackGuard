import io
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CODE = b"module.exports = function add(a, b) { return a + b; };\n" * 8
ARCHIVES = {
    "plain.tgz": ["package.json", "index.js", "lib/node_modules.js"],
    "bundled.tgz": [
        "package.json",
        "index.js",
        "node_modules/a/package.json",
        "node_modules/a/index.js",
        "node_modules/a/README.md",
        "lib/node_modules/b.cjs",
        "node_modules/@s/c/node_modules/d/install_scripts.txt",
    ],
}


def main():
    folder = HERE / "inputs"
    folder.mkdir(exist_ok=True)
    for name, files in ARCHIVES.items():
        with tarfile.open(folder / name, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
            for file in files:
                data = b'{"name":"x","version":"1.0.0"}' if file.endswith(".json") else CODE
                info = tarfile.TarInfo("package/" + file)
                info.size = len(data)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(data))


if __name__ == "__main__":
    main()

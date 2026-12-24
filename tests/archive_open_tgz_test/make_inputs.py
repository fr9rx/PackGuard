import gzip
import io
import json
import struct
import tarfile
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ZIPS = HERE.parent / "archive_open_zips_test" / "inputs"
TARS = HERE / "inputs"
CODE = b"module.exports = function add(a, b) { return a + b; };\n"
BAD = "error"


def header(name, size=0, kind=b"0", magic=b"ustar\x0000", prefix=b"", raw_size=None, checksum=None, link=None,
           mode=b"0000644\0", last_prefix_byte=0, sum_text=b"%06o\0 "):
    name = name if isinstance(name, bytes) else name.encode()
    link = link if link is not None else b"package/target.js" if kind in b"12" else b""
    block = bytearray(512)
    block[0:len(name)] = name
    block[100:108] = mode
    block[157:157 + len(link)] = link
    block[475] = last_prefix_byte
    block[124:136] = raw_size if raw_size is not None else b"%011o\0" % size
    block[136:148] = b"00000000000\0"
    block[156:157] = kind
    block[257:265] = magic
    block[345:345 + len(prefix)] = prefix
    block[148:156] = b" " * 8
    total = sum(block) if checksum is None else checksum
    block[148:156] = sum_text % total
    return bytes(block)


def entry(name, data=b"", kind=b"0", **more):
    return header(name, len(data), kind, **more) + data + b"\0" * (-len(data) % 512)


def pax(records, kind=b"x"):
    body = b""
    for key, value in records:
        text = b" " + key.encode() + b"=" + value + b"\n"
        size = len(text) + 1
        while len(str(size)) + len(text) != size:
            size = len(str(size)) + len(text)
        body += str(size).encode() + text
    return entry("PaxHeader", body, kind)


END = b"\0" * 1024
MANIFEST = b'{"name":"x","scripts":{"postinstall":"node setup.js"}}'
LONG = "/".join(["a-rather-long-folder-name"] * 9) + "/index.js"

TAR_CASES = {
    "plain": (entry("package/index.js", CODE) + entry("package/package.json", MANIFEST) + END,
              {"index.js": CODE, "package.json": MANIFEST}),
    "no_end": (entry("package/index.js", CODE), {"index.js": CODE}),
    "last_wins": (entry("package/index.js", b"first") + entry("other/index.js", CODE) + END, {"index.js": CODE}),
    "top_level_left_out": (entry("package/package.json", MANIFEST) + entry("package.json", b"{}") + END,
                           {"package.json": MANIFEST}),
    "dot_folder": (entry("./package/index.js", CODE) + END, {"package/index.js": CODE}),
    "long_link_between_path": (pax([("path", b"package/index.js")]) + entry("K", b"zz\0", b"K")
                               + entry("package/x.txt", b"", b"2") + entry("package/a.js", CODE) + END, {"a.js": CODE}),
    "empty_long_name": (entry("L", b"", b"L") + entry("package/index.js", CODE) + END, {"index.js": CODE}),
    "pax_link_path": (pax([("linkpath", b"a/b.js")]) + entry("package/l.js", b"", b"2") + entry("package/a.js", CODE)
                      + END, {"a.js": CODE}),
    "pax_odd_value": (pax([("SCHILY.xattr.x", b"\x01\0\xff\nzz\n")]) + entry("package/a.js", CODE) + END,
                      {"a.js": CODE}),
    "negative_owner": (entry("package/a.js", CODE, mode=b"\xff" * 7 + b"\xfe") + END, {"a.js": CODE}),
    "case_of_code": (entry("package/A.js", CODE) + entry("package/a.js", b"x") + END, {"A.js": CODE, "a.js": b"x"}),
    "links_left_out": (entry("package/a.js", b"", b"1") + entry("package/b.js", b"", b"2")
                       + entry("package/c.js", CODE) + END, {"c.js": CODE}),
    "old_file_types": (entry("package/a.js", CODE, b"\0") + entry("package/b.js", CODE, b"7") + END,
                       {"a.js": CODE, "b.js": CODE}),
    "folder_with_size": (header("package/lib/", 512, b"5") + entry("package/lib/a.js", CODE) + END,
                         {"lib/a.js": CODE}),
    "folder_as_file": (header("package/lib/", 512, b"0") + entry("package/lib/a.js", CODE) + END,
                       {"lib/a.js": CODE}),
    "prefix": (entry("index.js", CODE, prefix=b"package/lib") + END, {"lib/index.js": CODE}),
    "no_prefix_in_old_format": (entry("package/index.js", CODE, magic=b"ustar  \0", prefix=b"zzz") + END,
                                {"index.js": CODE}),
    "pax_path": (pax([("path", b"package/" + LONG.encode())]) + entry("package/short.js", CODE) + END, {LONG: CODE}),
    "pax_size": (pax([("size", str(len(CODE)).encode())]) + header("package/a.js", 0) + CODE
                 + b"\0" * (-len(CODE) % 512) + END, {"a.js": CODE}),
    "pax_comment": (pax([("comment", b"0123456789")], b"g") + entry("package/a.js", CODE) + END, {"a.js": CODE}),
    "gnu_long_name": (entry("././@LongLink", b"package/" + LONG.encode() + b"\0", b"L")
                      + entry("package/short", CODE) + END, {LONG: CODE}),
    "binary_size": (header("package/a.js", raw_size=b"\x80" + len(CODE).to_bytes(11, "big")) + CODE
                    + b"\0" * (-len(CODE) % 512) + END, {"a.js": CODE}),
    "one_zero_block": (entry("package/a.js", CODE) + b"\0" * 512 + entry("package/b.js", CODE) + END,
                       {"a.js": CODE, "b.js": CODE}),
    "empty_file": (entry("package/a.js") + END, {"a.js": b""}),
    "unknown_type": (entry("package/a.js", CODE, b"V") + entry("package/b.js", CODE) + END, {"b.js": CODE}),
    "file_and_folder": (entry("package/a", CODE) + entry("package/a/b.js", CODE) + END, {"a": CODE, "a/b.js": CODE}),
    "bad_parent": (entry("package/../../a.js", CODE) + END, BAD),
    "bad_checksum": (header("package/a.js", checksum=1) + END, BAD),
    "bad_cut_in_file": (entry("package/a.js", CODE * 50)[:900], BAD),
    "bad_cut_in_header": (entry("package/a.js", CODE)[:300], BAD),
    "bad_after_end": (entry("package/a.js", CODE) + END + entry("package/evil.js", CODE), BAD),
    "bad_huge_size": (header("package/a.js", raw_size=b"\x80" + b"\xff" * 11) + END, BAD),
    "bad_large_size": (header("package/a.js", raw_size=b"77777777777\0") + END, BAD),
    "bad_size_text": (header("package/a.js", raw_size=b"12x\0\0\0\0\0\0\0\0\0") + END, BAD),
    "bad_global_path": (pax([("path", b"package/b.js")], b"g") + entry("package/a.js", CODE) + END, BAD),
    "bad_pax_length": (entry("PaxHeader", b"99 path=package/b.js\n", b"x") + entry("package/a.js", CODE) + END, BAD),
    "bad_pax_zero": (pax([("path", b"package/a.js\0b")]) + entry("package/a.js", CODE) + END, BAD),
    "bad_pax_size": (pax([("size", b"-1")]) + entry("package/a.js", CODE) + END, BAD),
    "bad_empty": (END, BAD),
    "bad_not_a_tar": (CODE * 40, BAD),
}

INNER = entry("package/index.js", CODE)
PLAIN = entry("package/x.txt", CODE)
VOLUME = entry("v", CODE, b"V")

MISREAD_CASES = {
    "name_after_zero": entry(b"a\0\n" + b"index.js".rjust(97, b"/"), CODE),
    "manifest_after_zero": entry(b"a\0\n" + b"package.json".rjust(97, b"/"), MANIFEST),
    "long_name_after_zero": entry("L", b"a\0\n/index.js", b"L") + PLAIN,
    "long_name_too_long": entry("L", b"package/" + b"a" * 4096 + b".js\0", b"L") + PLAIN,
    "long_name_zero_only": entry("L", b"\0", b"L") + PLAIN,
    "link_name_on_file": entry("package/readme.txt", INNER, link=b"x"),
    "link_without_name": entry("package/readme.txt", INNER, b"2", link=b""),
    "mode": entry("package/readme.txt", INNER, mode=b"\x81" + b"0" * 7),
    "mode_large": entry("package/readme.txt", INNER, mode=b"\x80" + b"\xff" * 7),
    "mode_shadow": INNER + entry("package/index.js", b"", mode=b"\x81" + b"0" * 7),
    "empty_name": entry("", INNER),
    "empty_name_with_prefix": entry("", CODE, prefix=b"package/index.js"),
    "sum_without_end": entry("package/readme.txt", INNER, sum_text=b"%08o"),
    "long_link_after_path": pax([("path", b"package/index.js")]) + entry("K", b"zz\0", b"K") + PLAIN,
    "long_link_after_name": entry("L", b"package/index.js\0", b"L") + entry("K", b"zz\0", b"K") + PLAIN,
    "pax_in_comment": pax([("comment", b"x\n25 path=package/index.js")]) + PLAIN,
    "pax_path_line_end": pax([("path", b"package/x\n.txt")]) + INNER,
    "pax_after_zero": entry("PaxHeader", b"\0\n25 path=package/index.js\n", b"x") + PLAIN,
    "pax_bad_text": pax([("path", b"package/\xff.txt")]) + INNER,
    "pax_empty_path": pax([("path", b"")]) + INNER,
    "pax_leading_zero": entry("PaxHeader", b"026 path=package/index.js\n", b"x") + PLAIN,
    "pax_size_before_note": pax([("size", b"0")]) + entry("L", b"package/index.js\0", b"L") + PLAIN,
    "pax_size_before_volume_name": pax([("size", b"0"), ("path", b"package/index.js")]) + entry("", b"", b"V") + INNER,
    "pax_link_on_file": INNER + pax([("linkpath", b"../../x")]) + entry("package/index.js", b"x"),
    "pax_global_link": pax([("linkpath", b"../../x")], b"g") + INNER,
    "slash_on_type_7": entry("package/index.js/", VOLUME, b"7"),
    "empty_prefix": entry("package.json", MANIFEST, last_prefix_byte=1),
    "drive_folder": entry("package/c:/package.json", MANIFEST),
    "drive": entry("package/c:package.json", MANIFEST),
    "drive_after_slashes": entry("package///C:/index.js", CODE),
    "case_of_manifest": entry("package/package.json", b"{}") + entry("package/Package.json", MANIFEST),
    "deep": INNER + pax([("path", b"package/" + b"./" * 1100 + b"index.js")]) + entry("package/x", b"x"),
    "backslash": entry("package/lib\\index.js", CODE),
    "backslash_top": entry("package\\index.js", CODE),
}
TAR_CASES.update({f"bad_npm_{name}": (data + END, BAD) for name, data in MISREAD_CASES.items()})

FOLDER_CASES = {
    "pax_folder_name": (pax([("path", b"package/x.txt/")]) + header("package/x.txt", len(INNER)) + INNER,
                        {"index.js": CODE}),
    "pax_file_name": (pax([("path", b"package/index.js")]) + entry("package/x/", VOLUME), {"index.js": VOLUME}),
    "pax_size_not_for_volume": (pax([("size", str(len(INNER)).encode())]) + entry("package/v", b"", b"V") + INNER,
                                {"index.js": CODE}),
    "pax_folder_over_file": (INNER + pax([("path", b"package/index.js/")]) + entry("package/index.js"),
                             {"index.js": CODE}),
}
TAR_CASES.update({name: (data + END, files) for name, (data, files) in FOLDER_CASES.items()})


def real_tar():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in REAL_FILES.items():
            info = tarfile.TarInfo("package/" + name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


NOISE = bytes((i * i * 31 + i // 7) % 251 for i in range(150000))
REAL_FILES = {"index.js": CODE * 3000, "lib/noise.js": NOISE, "lib/größe.js": CODE, LONG: CODE, "a.js": b"x", "README.md": CODE}


def flat_deflate(data, level):
    packer = zlib.compressobj(level, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


def write_tars():
    TARS.mkdir(exist_ok=True)
    expected = {}
    for name, (data, files) in TAR_CASES.items():
        (TARS / f"{name}.tar").write_bytes(data)
        (TARS / f"{name}.tgz").write_bytes(gzip.compress(data, mtime=0))
        expected[f"{name}.tar"] = expected[f"{name}.tgz"] = files
    whole = real_tar()
    crc_size = struct.pack("<II", zlib.crc32(whole), len(whole))
    plain_head = b"\x1f\x8b\x08\0\0\0\0\0\0\xff"
    extra_head = b"\x1f\x8b\x08\x1e\0\0\0\0\0\xff" + b"\x03\0abc" + b"name.tar\0" + b"a comment\0" + b"\0\0"
    good = {
        "level_0": plain_head + flat_deflate(whole, 0) + crc_size,
        "level_1": plain_head + flat_deflate(whole, 1) + crc_size,
        "level_9": plain_head + flat_deflate(whole, 9) + crc_size,
        "gzip_fields": extra_head + flat_deflate(whole, 6) + crc_size,
        "two_members": gzip.compress(whole[:70000], mtime=0) + gzip.compress(whole[70000:], mtime=0),
        "zeros_after": gzip.compress(whole, mtime=0) + b"\0" * 100,
    }
    bad = {
        "bad_gzip_crc": plain_head + flat_deflate(whole, 6) + struct.pack("<II", 1, len(whole)),
        "bad_gzip_size": plain_head + flat_deflate(whole, 6) + struct.pack("<II", zlib.crc32(whole), 1),
        "bad_gzip_cut": gzip.compress(whole, mtime=0)[:len(gzip.compress(whole, mtime=0)) // 2],
        "bad_gzip_no_trailer": gzip.compress(whole, mtime=0)[:-8],
        "bad_gzip_garbage": gzip.compress(whole, mtime=0) + b"more",
        "bad_gzip_header": plain_head[:3] + b"\xe0" + plain_head[4:] + flat_deflate(whole, 6) + crc_size,
        "bad_gzip_head_only": plain_head,
    }
    for name, data in good.items():
        (TARS / f"{name}.tgz").write_bytes(data)
        expected[f"{name}.tgz"] = REAL_FILES
    for name, data in bad.items():
        (TARS / f"{name}.tgz").write_bytes(data)
        expected[f"{name}.tgz"] = BAD
    return expected


def crypt(data, password=b"infected"):
    keys = [0x12345678, 0x23456789, 0x34567890]
    table = []
    for i in range(256):
        for _ in range(8):
            i = 0xEDB88320 ^ (i >> 1) if i & 1 else i >> 1
        table.append(i)

    def update(byte):
        keys[0] = table[(keys[0] ^ byte) & 255] ^ (keys[0] >> 8)
        keys[1] = ((keys[1] + (keys[0] & 255)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = table[(keys[2] ^ (keys[1] >> 24)) & 255] ^ (keys[2] >> 8)

    for byte in password:
        update(byte)
    out = bytearray()
    for byte in data:
        t = (keys[2] | 2) & 0xFFFF
        out.append(byte ^ (((t * (t ^ 1)) >> 8) & 255))
        update(byte)
    return bytes(out)


def make_zip(files, comment=b"", method=8, locked=False, late_crc=False, flags=0, entries=None, shown_method=None,
             wrong_crc=False, wrong_size=0):
    out = bytearray()
    listing = bytearray()
    for name, data in files:
        raw = name if isinstance(name, bytes) else name.encode()
        packed = flat_deflate(data, 6) if method == 8 else data
        crc = zlib.crc32(data) ^ (1 if wrong_crc else 0)
        flag = flags | (1 if locked else 0) | (8 if late_crc else 0)
        time = 0x6A21
        if locked:
            check = time >> 8 if late_crc else crc >> 24
            packed = crypt(bytes(range(11)) + bytes([check]) + packed)
        shown = method if shown_method is None else shown_method
        size = len(data) + wrong_size
        fields = struct.pack("<HHHHIII", flag, shown, time, 0x5000, crc, len(packed), size)
        at = len(out)
        out += b"PK\3\4" + struct.pack("<H", 20) + fields + struct.pack("<HH", len(raw), 0) + raw + packed
        listing += b"PK\1\2" + struct.pack("<HH", 20, 20) + fields
        listing += struct.pack("<HHHHHII", len(raw), 0, 0, 0, 0, 0, at) + raw
    count = len(files) if entries is None else entries
    end = b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, count, count, len(listing), len(out), len(comment)) + comment
    return bytes(out + listing + end)


def write_zips():
    ZIPS.mkdir(parents=True, exist_ok=True)
    files = [("b/index.js", CODE * 400), ("a/", b""), ("a.js", CODE), ("a/z.js", NOISE[:5000]), ("a/empty.js", b"")]
    listed = {name: data for name, data in files if not name.endswith("/")}
    good = {
        "deflated": make_zip(files),
        "stored": make_zip(files, method=0),
        "locked": make_zip(files, locked=True),
        "locked_stored": make_zip(files, method=0, locked=True),
        "locked_late_crc": make_zip(files, locked=True, late_crc=True),
        "comment": make_zip(files, comment=b"PK\5\6 not the end record"),
    }
    cases = {name: (data, listed) for name, data in good.items()}
    cases["last_wins"] = (make_zip([("a.js", b"first"), ("a.js", CODE)]), {"a.js": CODE})
    cases["empty"] = (make_zip([]), {})
    locked = make_zip([("a.js", CODE)], locked=True)
    head = 30 + len("a.js")
    body = b"\0" * 12 + flat_deflate(CODE, 6)
    cases["bad_password"] = (locked[:head] + crypt(body, b"other") + locked[head + len(body):], BAD)
    cases["bad_method"] = (make_zip(files, shown_method=12), BAD)
    cases["bad_aes"] = (make_zip(files, shown_method=99), BAD)
    cases["bad_strong"] = (make_zip(files, flags=0x40), BAD)
    cases["bad_parent"] = (make_zip([("a/../../b.js", CODE)]), BAD)
    cases["bad_absolute"] = (make_zip([("/etc/a.js", CODE)]), BAD)
    cases["bad_drive"] = (make_zip([("C:/a.js", CODE)]), BAD)
    cases["bad_zero_in_name"] = (make_zip([(b"a\0b.js", CODE)]), BAD)
    cases["bad_crc"] = (make_zip(files, wrong_crc=True), BAD)
    cases["bad_size"] = (make_zip(files, wrong_size=5), BAD)
    cases["bad_size_small"] = (make_zip([("a.js", CODE * 9)], wrong_size=-5), BAD)
    cases["bad_count_high"] = (make_zip(files, entries=9), BAD)
    cases["bad_count_low"] = (make_zip(files, entries=2), BAD)
    cases["bad_zip64"] = (make_zip(files, entries=0xFFFF), BAD)
    cases["bad_cut"] = (make_zip(files)[:-30], BAD)
    cases["bad_front_missing"] = (make_zip(files)[10:], BAD)
    cases["bad_not_a_zip"] = (CODE, BAD)
    expected = {}
    for name, (data, want) in cases.items():
        (ZIPS / f"{name}.zip").write_bytes(data)
        expected[f"{name}.zip"] = want
    return expected


def as_lines(files):
    if files == BAD:
        return BAD
    order = sorted(files, key=lambda name: [part.encode() for part in name.split("/")])
    return [f"{name} {len(files[name])} {zlib.crc32(files[name]):08x}" for name in order]


def main():
    for folder, expected in ((TARS, write_tars()), (ZIPS, write_zips())):
        lines = {name: as_lines(files) for name, files in sorted(expected.items())}
        text = json.dumps(lines, indent=1, ensure_ascii=False) + "\n"
        (folder.parent / "expected.json").write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

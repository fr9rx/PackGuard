import base64
import collections
import concurrent.futures
import contextlib
import ctypes
import gzip
import hashlib
import http.client
import json
import os
import queue
import re
import sqlite3
import sys
import tarfile
import threading
import time
import urllib.parse
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
for folder in ("v2", "v9", "v19", "v20"):
    sys.path.insert(0, os.path.join(HERE, "..", "..", folder, "scripts"))

import build_refs
import fetch_benign_registry as registry
from fetch_new import PLACEHOLDER

BASE = os.path.expanduser("~/pg-light")
TESTS = os.path.expanduser("~/pg-curve/test")
ALL_NAMES = os.path.expanduser("~/pg-install-trace/random/names.json")
SEEDS = {"test": 21001, "check": 21002, "count": 21003}
UNPACKED_LIMIT = 200 * 1000 * 1000
AGE_CUTOFF = "2026-06-29"
LONG_TAIL = (50, 2000)
CODE = (".js", ".cjs", ".mjs")
MIN_SHARED = 64
CONNECTIONS = 10
SPACE = re.compile(rb"\s+")
REGISTRY = "registry.npmjs.org"
API = "api.npmjs.org"
LARGE_FILE = 20 * 1000 * 1000
ONE_LARGE = threading.Lock()
LARGE_DOC = 2 * 1000 * 1000
HUGE_DOC = 8 * 1000 * 1000
DOC_LIMIT = 60 * 1000 * 1000
GAP = {API: 1.0}
WORKERS = 12

norm = build_refs.norm_name


class TooLarge(Exception):
    """A package above the unpacked or download limit, or one that npm has too much to say about."""


class Npm:
    """At most CONNECTIONS open connections to npm; a 429 pauses every request to that host."""

    def __init__(self):
        """Opens no connection yet."""
        self.slots = queue.LifoQueue()
        for _ in range(CONNECTIONS):
            self.slots.put([None, None])
        self.pause = collections.defaultdict(float)
        self.turn = collections.defaultdict(float)
        self.refused = collections.Counter()
        self.seen = collections.Counter()
        self.lock = threading.Lock()

    def wait_turn(self, host):
        """Sleeps until a request may go to host: after a pause, and at most one per GAP where a host has one."""
        while True:
            with self.lock:
                now = time.time()
                at = max(now, self.pause[host], self.turn[host])
                self.turn[host] = at + GAP.get(host, 0)
            time.sleep(at - now)
            if self.pause[host] <= time.time():
                return

    def count(self, what):
        """Adds one to a request counter."""
        with self.lock:
            self.seen[what] += 1

    def once(self, host, path, limit, into):
        """Sends one request on a free connection. Returns (status, headers, body or None)."""
        slot = self.slots.get()
        try:
            if slot[0] != host:
                if slot[1]:
                    slot[1].close()
                slot[0], slot[1] = host, http.client.HTTPSConnection(host, timeout=60)
            headers = {"User-Agent": "dataset-fetcher/1.0"}
            if into is None:
                headers["Accept-Encoding"] = "gzip"
            slot[1].request("GET", path, headers=headers)
            reply = slot[1].getresponse()
            body = None
            if reply.status == 200 and into is not None:
                size = 0
                with open(into, "wb") as f:
                    while True:
                        chunk = reply.read(1 << 20)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > limit:
                            raise TooLarge()
                        f.write(chunk)
                if reply.length:
                    raise http.client.IncompleteRead(b"")
            else:
                body = reply.read(DOC_LIMIT + 1)
                if reply.headers.get("Content-Encoding") == "gzip":
                    unpack = zlib.decompressobj(wbits=31)
                    body = unpack.decompress(body, DOC_LIMIT + 1)
                    if len(body) <= DOC_LIMIT and not unpack.eof:
                        raise http.client.IncompleteRead(b"")
                if len(body) > DOC_LIMIT:
                    raise TooLarge()
                if reply.length:
                    raise http.client.IncompleteRead(b"")
            return reply.status, reply.headers, body
        except BaseException:
            if slot[1]:
                slot[1].close()
            slot[0], slot[1] = None, None
            raise
        finally:
            self.slots.put(slot)

    def get(self, host, path, into=None, limit=UNPACKED_LIMIT):
        """
        Returns the body of a path (True when saved to the file into), or None
        when the registry says there is no such thing. A 429 is waited out,
        however long it takes; other errors are retried and raised after the
        last try.
        """
        error = None
        attempt = 0
        while attempt < 7:
            self.wait_turn(host)
            try:
                status, headers, body = self.once(host, path, limit, into)
            except TooLarge:
                raise
            except Exception as e:
                error = e
                attempt += 1
                time.sleep(min(2 ** attempt, 30))
                continue
            self.count(host)
            if status != 429:
                self.refused[host] = 0
            if status == 200:
                return True if into is not None else body
            if status in (400, 404, 405, 410):
                return None
            error = IOError("HTTP %d" % status)
            if status == 429:
                self.count("429 from " + host)
                after = headers.get("Retry-After", "")
                with self.lock:
                    now = time.time()
                    if self.pause[host] <= now:
                        self.refused[host] += 1
                        delay = min(15 * 2 ** (self.refused[host] - 1), 600)
                        self.pause[host] = now + max(delay, int(after) if after.isdigit() else 0)
            else:
                attempt += 1
                time.sleep(min(2 ** attempt, 30))
        raise error

    def downloads(self, name):
        """Returns the downloads of last month of one name, or None when npm records none."""
        body = self.get(API, "/downloads/point/last-month/" + urllib.parse.quote(name, safe="@"))
        return json.loads(body).get("downloads") if body else None

    def bulk_downloads(self, names):
        """Returns {name: downloads of last month} for up to 128 names without a scope."""
        if not names:
            return {}
        if len(names) == 1:
            return {names[0]: self.downloads(names[0])}
        body = self.get(API, "/downloads/point/last-month/" + ",".join(urllib.parse.quote(n, safe="") for n in names))
        if body is None:
            half = len(names) // 2
            return dict(self.bulk_downloads(names[:half]), **self.bulk_downloads(names[half:]))
        found = json.loads(body)
        return {n: (found.get(n) or {}).get("downloads") for n in names}


def sha256_file(path):
    """Returns the SHA-256 of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_intact(path, dist):
    """
    Returns True when the file has the checksum that the registry gives for it,
    as fetch_benign_packages.is_intact() does, without holding the file in memory.
    """
    integrity = dist.get("integrity") or ""
    new = integrity.startswith("sha512-")
    digest = hashlib.sha512() if new else hashlib.sha1()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    if new:
        return base64.b64encode(digest.digest()).decode() == integrity.split()[0][7:]
    return digest.hexdigest() == dist.get("shasum")


def inspect(path):
    """
    Reads a .tgz in memory and returns its unpacked bytes, bytes of JavaScript
    and the hashes (whitespace ignored) of its code files and install scripts of
    MIN_SHARED bytes or more. Links and node_modules are not read.
    """
    unpacked, js, hashes, members = 0, 0, set(), 0

    def note(data):
        """Keeps the hash of one text when it is long enough to be compared."""
        bare = SPACE.sub(b"", data)
        if len(bare) >= MIN_SHARED:
            hashes.add(hashlib.sha256(bare).hexdigest())

    with tarfile.open(path, mode="r|gz") as t:
        while True:
            member = t.next()
            if member is None:
                break
            t.members.clear()
            members += 1
            unpacked += max(member.size, 0)
            if unpacked > UNPACKED_LIMIT or members > 100000:
                raise TooLarge()
            parts = member.name.split("/")
            if not member.isfile() or ".." in parts or "node_modules" in parts:
                continue
            code = member.name.endswith(CODE)
            manifest = len(parts) == 2 and parts[1] == "package.json"
            scripts = parts[-1] == build_refs.SCRIPTS_FILE
            if code or manifest or scripts:
                data = t.extractfile(member).read()
                if code:
                    js += len(data)
                note(build_refs.install_scripts(data) if manifest else data)
    return {"unpacked": unpacked, "js_bytes": js, "hashes": sorted(hashes)}


class Held:
    """The names and files of the parts built so far, kept on disk, which a later part may not share."""

    def __init__(self):
        """Opens the file, made when it is not there."""
        os.makedirs(os.path.join(BASE, "work"), exist_ok=True)
        self.db = sqlite3.connect(os.path.join(BASE, "work", "held.db"))
        self.db.execute("create table if not exists names (name text, part text, primary key (name, part)) without rowid")
        self.db.execute("create table if not exists files (hash blob, part text, primary key (hash, part)) without rowid")

    def add(self, part, name, hashes):
        """Holds one package of a part."""
        self.db.execute("insert or ignore into names values (?, ?)", (norm(name), part))
        self.db.executemany("insert or ignore into files values (?, ?)", ((bytes.fromhex(h), part) for h in hashes))

    def has(self, table, column, value, parts):
        """Returns True when one of the parts holds the value."""
        marks = ",".join("?" * len(parts))
        found = self.db.execute("select 1 from %s where %s = ? and part in (%s) limit 1" % (table, column, marks),
                                (value,) + tuple(parts))
        return found.fetchone() is not None

    def clash(self, name, hashes, parts):
        """Returns "name" or "file" when a package shares one with the parts, else None."""
        if not parts:
            return None
        if self.has("names", "name", norm(name), parts):
            return "name"
        if any(self.has("files", "hash", bytes.fromhex(h), parts) for h in hashes):
            return "file"
        return None


def memory():
    """Returns the resident memory of this process now and at its highest, as text."""
    with open("/proc/self/status") as f:
        found = dict(line.split(":", 1) for line in f)
    return "memory %d MB, at most %d MB" % (int(found["VmRSS"].split()[0]) // 1000,
                                            int(found["VmHWM"].split()[0]) // 1000)


def latest_of(npm, name, body):
    """
    Returns (latest version, its manifest, the day it was published) from a
    registry document. A huge one is not parsed: the manifest is asked for on
    its own and the day is found in the text.
    """
    if len(body) > HUGE_DOC:
        manifest = json.loads(npm.get(REGISTRY, "/%s/latest" % urllib.parse.quote(name, safe="@")) or b"{}")
        latest = manifest.get("version")
        day = latest and re.search(rb'"%s"\s*:\s*"(\d{4}-\d{2}-\d{2})T' % re.escape(latest.encode()), body)
        return latest, manifest or None, day.group(1).decode() if day else None
    with ONE_LARGE if len(body) > LARGE_DOC else contextlib.nullcontext():
        doc = json.loads(body)
        latest = (doc.get("dist-tags") or {}).get("latest")
        manifest = (doc.get("versions") or {}).get(latest)
        day = ((doc.get("time") or {}).get(latest) or "")[:10] or None
        del doc
    return latest, manifest, day


def test_set_names():
    """Returns the compared names of the packages in the six test sets."""
    names = set()
    for part in os.listdir(TESTS):
        folder = os.path.join(TESTS, part)
        if os.path.isdir(folder):
            names |= {norm(d.rsplit("@", 1)[0]) for d in os.listdir(folder)}
    return names


def banned_names():
    """Returns {compared name: why a harmless package may not have it}."""
    with open(os.path.join(BASE, "lists", "malware_names.json")) as f:
        banned = {norm(n): "malware name" for n in json.load(f)}
    banned.update({n: "name in a test set" for n in test_set_names()})
    return banned


def journal(path):
    """Yields the rows of a JSON lines file, after cutting off a line that a stop left half written."""
    if not os.path.exists(path):
        return
    with open(path, "rb+") as f:
        end = 0
        for line in f:
            if not line.endswith(b"\n"):
                f.truncate(end)
                return
            end += len(line)
            yield json.loads(line)


def row_of(index, name, part, reason):
    """Returns the manifest row of a harmless package before anything is known about it."""
    return {"i": index, "name": name, "version": None, "source": "npm", "published": None, "side": "benign",
            "part": part, "sha256": None, "unpacked": None, "js_bytes": None, "reason": reason}


def judge(npm, row, staged, popular=None, downloads=None):
    """
    Looks up the latest version of row's package and downloads it to staged.
    With popular, the "Benign means" rule applies. Returns the row, with a
    reason when the package is left out, and its hashes when it is not.
    """
    def left(reason):
        """Records why the package is left out."""
        row["reason"] = reason
        return row

    name = row["name"]
    try:
        body = npm.get(REGISTRY, "/" + urllib.parse.quote(name, safe="@"))
        if body is None:
            return left("not in the registry")
        latest, manifest, published = latest_of(npm, name, body)
        del body
        if not manifest:
            return left("no latest version")
        row["version"] = latest
        row["published"] = published
        about = "%s %s" % (manifest.get("description"), manifest.get("repository"))
        if PLACEHOLDER.search(latest) or "security holding package" in about or "npm/security-holder" in about:
            return left("placeholder of removed malware")
        if popular is not None:
            if manifest.get("deprecated"):
                return left("deprecated")
            if not row["published"] or row["published"] > AGE_CUTOFF:
                return left("younger than 6 months or no date")
            if name.startswith("@") and name not in popular:
                downloads = npm.downloads(name)
                reason = downloads_reason(name, downloads, popular)
                if reason:
                    return left(reason)
        dist = manifest.get("dist") or {}
        if (dist.get("unpackedSize") or 0) > UNPACKED_LIMIT:
            return left("over the size limit")
        url = urllib.parse.urlsplit(dist.get("tarball") or "")
        if url.netloc != REGISTRY:
            return left("no package file")
        if not build_refs.valid_folder(build_refs.flat_folder(name, latest)):
            return left("name not usable as a file name")
        if not npm.get(REGISTRY, url.path, into=staged):
            return left("package file not there")
        large = os.path.getsize(staged) > LARGE_FILE or (dist.get("unpackedSize") or 0) > 3 * LARGE_FILE
        with ONE_LARGE if large else contextlib.nullcontext():
            if not is_intact(staged, dist):
                return left("wrong checksum")
            row.update(inspect(staged))
        row["sha256"] = sha256_file(staged)
    except TooLarge:
        return left("over the size limit")
    except (tarfile.TarError, EOFError, gzip.BadGzipFile, ValueError) as e:
        return left("unreadable: %s" % type(e).__name__)
    except Exception as e:
        return left("failed: %s" % type(e).__name__)
    return row


def downloads_reason(name, downloads, popular):
    """Returns why the download rule of "Benign means" leaves name out, or None."""
    if name in popular:
        return None
    if downloads is None:
        return "no recorded downloads"
    if downloads < LONG_TAIL[0]:
        return "under 50 downloads a month"
    if downloads > LONG_TAIL[1]:
        return "over 2000 downloads a month and not on the popular list"
    return None


def drawn_rows(npm, names, part, staging, popular=None, start=0, workers=WORKERS, scoped_every=1):
    """
    Yields one row per name of the iterator names, in its order, the first
    numbered start. Each row's package file is staging/<number>.tgz. With
    popular, the "Benign means" rule applies. Then npm answers how often a name
    with a scope is downloaded only one name at a time and 45 times a minute,
    so scoped_every looks at only one in so many of them, chosen by the name.
    """
    os.makedirs(staging, exist_ok=True)
    for old in os.listdir(staging):
        os.remove(os.path.join(staging, old))
    banned = banned_names()
    pool = concurrent.futures.ThreadPoolExecutor(workers)
    bulk = concurrent.futures.ThreadPoolExecutor(2)
    pending = collections.deque()
    index, more = start, True
    size, least = (1280, 600) if popular is not None else (100, 100)
    given = 0
    try:
        while pending or more:
            while more and len(pending) < least:
                block = []
                for name in names:
                    block.append((index, name))
                    index += 1
                    if len(block) == size:
                        break
                more = len(block) == size
                counts = {}
                if popular is not None:
                    plain = [n for _, n in block if not n.startswith("@") and n not in popular and norm(n) not in banned]
                    for found in bulk.map(npm.bulk_downloads, [plain[a:a + 128] for a in range(0, len(plain), 128)]):
                        counts.update(found)
                for i, name in block:
                    reason = banned.get(norm(name))
                    if not reason and popular is not None and not name.startswith("@"):
                        reason = downloads_reason(name, counts.get(name), popular)
                    if not reason and popular is not None and name.startswith("@") and name not in popular and zlib.crc32(name.encode("utf-8", "surrogatepass")) % scoped_every:
                        reason = "name with a scope, passed over to save questions about downloads"
                    row = row_of(i, name, part, reason)
                    if reason:
                        pending.append(row)
                    else:
                        staged = os.path.join(staging, "%d.tgz" % i)
                        pending.append(pool.submit(judge, npm, row, staged, popular))
            if not pending:
                break
            row = pending.popleft()
            given += 1
            if given % 500 == 0:
                ctypes.CDLL(None).malloc_trim(0)
            yield row if isinstance(row, dict) else row.result()
    finally:
        bulk.shutdown(cancel_futures=True)
        pool.shutdown(cancel_futures=True)

import base64
import os
import re
import shutil

HERE = os.path.dirname(os.path.abspath(__file__))
REFS = os.path.join(HERE, "refs")
BENIGN = os.path.join(HERE, "benign")
PAIRS = os.path.join(HERE, "pairs")
TARGETS = os.path.join(HERE, "targets")
FILES = os.path.join(HERE, "files")
SAMPLE = os.path.join(HERE, "obfuscated_sample.js")

COLLECTOR = """const notes = [
    'The build team of the example project keeps its nightly diagnostics free of any personal data at all.',
    'https://example.invalid/diagnostics/v3/upload?channel=nightly&region=eu-central&format=compact-json',
    'configuration/defaults.properties;configuration/overrides.properties;resources/certificates/bundle.pem',
    'application/vnd.example.diagnostics+json; charset=utf-8; boundary=7f3a9c1e5b2d4086a1c7e9f3b5d20864',
    'resources/translations/messages_en.txt|messages_de.txt|messages_fr.txt|messages_pt.txt|messages_ja.txt',
    'Scheduled maintenance window: Sundays between 02:00 and 04:30 UTC, unless the release board says no.',
    'quartz umbrella lantern orchard voyage meadow copper falcon ember glacier harbor juniper walnut prism',
    'var/lib/example-application/state/checkpoints/2026-12/segment-000417.journal (rotated every six hours)'
];
console.log(notes.join('\\n'));
"""
HIDDEN_WORDS = ("example project", "resources/certificates/bundle.pem", "walnut prism")

WORKER = """class Queue {
    constructor(limit) {
        this.limit = limit;
        this.items = [];
    }
    push(item) {
        if (this.items.length >= this.limit) {
            throw new RangeError('the queue is full');
        }
        this.items.push(item);
        return this;
    }
    async drain(handler) {
        while (this.items.length > 0) {
            const item = this.items.shift();
            await handler(item);
        }
    }
}

module.exports = { Queue, createQueue: (limit = 16) => new Queue(limit) };
"""

CUTTER = """const childName = 'chi' + 'ld_' + 'process';
const runner = require(childName);
const greeting = ['ec', 'ho ', 'hel', 'lo'].join('');
const folder = 'tem'.concat('por', 'ary-', 'folder');
function announce(times) {
    for (let index = 0; index < times; index++) {
        runner.exec(greeting + ' ' + folder, (error, stdout) => {
            if (error) {
                return console.error('the gree' + 'ting failed');
            }
            console.log(stdout.trim(), index);
        });
    }
}
module.exports = announce;
"""

PARSER = """function parseLine(line) {
    const match = /^([a-z]+)=(.*)$/.exec(line);
    if (!match) {
        return null;
    }
    return { key: match[1], value: match[2] };
}

function parseFile(text) {
    const result = {};
    for (const line of text.split(/\\r?\\n/)) {
        const pair = parseLine(line.trim());
        if (pair !== null) {
            result[pair.key] = pair.value;
        }
    }
    return result;
}

module.exports = parseFile;
"""

PLAIN = """function toFahrenheit(celsius) {
    return celsius * 9 / 5 + 32;
}

function toCelsius(fahrenheit) {
    return (fahrenheit - 32) * 5 / 9;
}

const table = [];
for (let degrees = -40; degrees <= 100; degrees += 20) {
    table.push({ celsius: degrees, fahrenheit: toFahrenheit(degrees), back: toCelsius(toFahrenheit(degrees)) });
}
console.table(table);
module.exports = { toFahrenheit, toCelsius };
"""

LABELS = """const labels = {
    save: 'Save the changes of this document',
    close: 'Close the window without asking again',
    print: 'Send the current page to the printer',
    export: 'Export the table as comma separated values',
    language: 'Choose the language of the menus and dialogs',
    zoom: 'Make the text larger or smaller on this screen',
    history: 'Show the last versions and who changed them'
};
module.exports = (name) => labels[name] || 'This label has no text yet';
"""

BENIGN_PACKAGES = {
    "colors@1.0.0": """const codes = { red: 31, green: 32, yellow: 33, blue: 34, magenta: 35, cyan: 36 };
function paint(name, text) {
    const code = codes[name];
    return code === undefined ? text : '\\u001b[' + code + 'm' + text + '\\u001b[0m';
}
module.exports = Object.keys(codes).reduce((all, name) => {
    all[name] = (text) => paint(name, text);
    return all;
}, {});
""",
    "dates@1.0.0": """const pad = (value) => String(value).padStart(2, '0');
function isoDay(date) {
    return date.getFullYear() + '-' + pad(date.getMonth() + 1) + '-' + pad(date.getDate());
}
function addDays(date, days) {
    const copy = new Date(date.getTime());
    copy.setDate(copy.getDate() + days);
    return copy;
}
module.exports = { isoDay, addDays };
""",
    "events@1.0.0": """class Emitter {
    constructor() { this.listeners = new Map(); }
    on(event, listener) {
        const list = this.listeners.get(event) || [];
        list.push(listener);
        this.listeners.set(event, list);
        return () => this.off(event, listener);
    }
    off(event, listener) {
        const list = this.listeners.get(event) || [];
        this.listeners.set(event, list.filter((item) => item !== listener));
    }
    emit(event, ...values) {
        for (const listener of this.listeners.get(event) || []) {
            listener(...values);
        }
    }
}
module.exports = Emitter;
""",
}

PAYLOAD_CODE = ("const parts = ['alpha', 'beta', 'gamma'];\n"
                "console.log(parts.map((part) => part.toUpperCase()).join(', '));\n")
EVALUATED_CODE = "const total = [1, 2, 3].reduce((left, right) => left + right, 0); console.log(total);"
LITERAL_CODE = "const answer = 6 * 7; console.log(answer);"
SCRIPTS = '{"name": "pieces", "scripts": {"postinstall": "node index.js"}}\n'
PACKAGES = ("plain", "hidden", "friendly", "pieces", "cut", "evaluated", "literal", "mixed")


def write(path, data):
    """Writes str data with LF line endings, or bytes as they are, creating the folders."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data.encode("utf-8") if isinstance(data, str) else data)


def cut(text, size):
    """Returns text in pieces of at most size characters."""
    return [text[i:i + size] for i in range(0, len(text), size)]


def hide(source):
    """Returns source with every string literal of 4 characters or more rewritten as an expression that builds it."""
    count = [0]

    def rewrite(match):
        """Returns the next hiding form of one literal."""
        text = match.group(1)
        if len(text) < 4:
            return match.group(0)
        count[0] += 1
        form = count[0] % 6
        if form == 0:
            return " + ".join("'%s'" % p for p in cut(text, 3))
        if form == 1:
            return "[%s].join('')" % ", ".join("'%s'" % p for p in cut(text, 3))
        if form == 2:
            return "'%s'.split('').reverse().join('')" % text[::-1]
        return "String.fromCharCode(%s)" % ", ".join(str(ord(c)) for c in text)

    return re.sub(r"'([^'\\\n]*)'", rewrite, source)


def cut_payload(code):
    """Returns a file that runs code from base64 text joined from pieces too short for the payload search."""
    text = base64.b64encode(code.encode("utf-8")).decode("ascii")
    return "const data = %s;\neval(Buffer.from(data, 'base64').toString());\n" % " +\n    ".join(
        "'%s'" % p for p in cut(text, 12))


def sample():
    """Returns the bytes of the obfuscated sample."""
    with open(SAMPLE, "rb") as f:
        return f.read()


def package(name):
    """Returns the folder of one target package."""
    return os.path.join(TARGETS, name + "@1.0.0")


def write_references():
    """Writes the malware and the benign references; one of each side changes when it is cleaned."""
    for group, name, code in (("groupA", "collector", COLLECTOR), ("groupB", "worker", WORKER),
                              ("groupC", "cutter", CUTTER), ("groupD", "parser", PARSER)):
        write(os.path.join(REFS, group, name + "@1.0.0", "index.js"), code)
    for name, code in BENIGN_PACKAGES.items():
        write(os.path.join(BENIGN, name, "index.js"), code)
    write(os.path.join(BENIGN, "labels@1.0.0", "index.js"), hide(LABELS))


def write_pairs():
    """Writes references that match each other only once they are cleaned, and one that changes but matches nothing."""
    for group, name, code in (("groupA", "collector", COLLECTOR), ("groupB", "reporter", hide(COLLECTOR)),
                              ("groupC", "worker", WORKER), ("groupD", "loader", cut_payload(WORKER)),
                              ("groupE", "cutter", CUTTER)):
        write(os.path.join(PAIRS, group, name + "@1.0.0", "index.js"), code)


def write_targets():
    """Writes one package per thing cleaning does, and one that mixes solved, unsolved and unchanged files."""
    write(os.path.join(package("plain"), "index.js"), PLAIN)
    write(os.path.join(package("hidden"), "index.js"), hide(COLLECTOR))
    write(os.path.join(package("friendly"), "index.js"), LABELS)
    write(os.path.join(package("pieces"), "index.js"), CUTTER)
    write(os.path.join(package("pieces"), "util.js"), PARSER)
    write(os.path.join(package("pieces"), "package.json"), SCRIPTS)
    write(os.path.join(package("cut"), "index.js"), cut_payload(PAYLOAD_CODE))
    head, tail = EVALUATED_CODE[:30], EVALUATED_CODE[30:]
    write(os.path.join(package("evaluated"), "index.js"), "eval('%s' + '%s');\n" % (head, tail))
    write(os.path.join(package("literal"), "index.js"), "eval('%s');\n" % LITERAL_CODE)
    write(os.path.join(package("mixed"), "tool.js"), sample())
    write(os.path.join(package("mixed"), "broken.js"), sample() + b"\nfunction (;\n")
    write(os.path.join(package("mixed"), "pieces.js"), CUTTER)
    write(os.path.join(package("mixed"), "plain.js"), PLAIN)


def write_files():
    """Writes the single files for packguard clean: line endings, a BOM and bytes that are not UTF-8."""
    crlf = PLAIN.replace("\n", "\r\n").encode("utf-8")
    write(os.path.join(FILES, "plain.js"), PLAIN)
    write(os.path.join(FILES, "crlf.js"), crlf)
    write(os.path.join(FILES, "bom.js"), b"\xef\xbb\xbf" + crlf)
    write(os.path.join(FILES, "bytes.js"), b"var raw = '\xff\xfe\x80 caf\xe9';\r\nconsole.log(raw);")
    write(os.path.join(FILES, "bom_join.js"),
          b"\xef\xbb\xbfvar a = 'chi' + 'ld';\r\nvar b = '\xff\xfe';\r\nconsole.log(a, b);\r\n")
    write(os.path.join(FILES, "empty.js"), b"")


def main():
    """Writes refs/, benign/, pairs/, targets/ and files/ next to this script."""
    for folder in (REFS, BENIGN, PAIRS, TARGETS, FILES):
        shutil.rmtree(folder, ignore_errors=True)
    write_references()
    write_pairs()
    write_targets()
    write_files()


if __name__ == "__main__":
    main()

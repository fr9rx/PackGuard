'use strict';

const fs = require('fs');
const path = require('path');

const args = process.argv.slice(2);
const both = args.includes('--both');
const ranges = args.includes('--ranges');
const folder = args.find((a) => !a.startsWith('--'));
if (!folder) {
    process.stderr.write('usage: node acorn_types.js <acorn folder> [--both] [--ranges] < paths\n');
    process.exit(2);
}
const acorn = require(path.resolve(folder));

const FIRST_KEYS = ['imported', 'key', 'meta', 'local', 'exported'];
const SKIP_KEYS = new Set(['type', 'start', 'end', 'loc', 'range']);

// Returns the child nodes of node in source order, leaving out array holes.
function childrenOf(node) {
    const found = [];
    const add = (value) => {
        if (value && typeof value.type === 'string') {
            found.push(value);
        }
    };
    const visit = (key) => {
        const value = node[key];
        if (Array.isArray(value)) {
            value.forEach(add);
        } else {
            add(value);
        }
    };
    for (const key of FIRST_KEYS) {
        if (Object.prototype.hasOwnProperty.call(node, key)) {
            visit(key);
        }
    }
    for (const key of Object.keys(node)) {
        if (!SKIP_KEYS.has(key) && !FIRST_KEYS.includes(key)) {
            visit(key);
        }
    }
    return found.sort((a, b) => a.start - b.start);
}

// Returns a function from a position in text to the same position in its UTF-8 bytes.
function byteOffsets(text) {
    if (Buffer.byteLength(text) === text.length) {
        return (at) => at;
    }
    const offsets = new Uint32Array(text.length + 1);
    let bytes = 0;
    for (let i = 0; i < text.length; i++) {
        offsets[i] = bytes;
        const code = text.charCodeAt(i);
        const half = code >= 0xd800 && code <= 0xdfff;
        bytes += code < 0x80 ? 1 : code < 0x800 || half ? 2 : 3;
    }
    offsets[text.length] = bytes;
    return (at) => offsets[at];
}

// Returns the node type names of the tree of text under root in pre-order, without recursion, with byte ranges if asked.
function typeLine(root, text) {
    const names = [];
    const stack = [root];
    const at = ranges ? byteOffsets(text) : null;
    while (stack.length > 0) {
        const node = stack.pop();
        names.push(at ? `${node.type}:${at(node.start)}:${at(node.end)}` : node.type);
        const children = childrenOf(node);
        for (let i = children.length - 1; i >= 0; i--) {
            stack.push(children[i]);
        }
    }
    return names.join(' ');
}

// Parses text in one source type and returns its type line, or null when acorn rejects it.
function attempt(text, sourceType, awaitOutside = true) {
    try {
        return typeLine(acorn.parse(text, {
            ecmaVersion: 'latest',
            sourceType,
            allowHashBang: true,
            allowReturnOutsideFunction: true,
            allowAwaitOutsideFunction: awaitOutside,
            allowImportExportEverywhere: false,
        }), text);
    } catch (error) {
        return null;
    }
}

// Returns the output line of one file: module first, then script, or both when asked and different.
// A script that fails is read once more with await as a plain name, which the first try forbids.
function lineFor(file) {
    let text;
    try {
        text = fs.readFileSync(file, 'utf8');
    } catch (error) {
        return file + '\tUNREADABLE';
    }
    const asModule = attempt(text, 'module');
    if (asModule !== null && !both) {
        return file + '\t' + asModule;
    }
    const asScript = attempt(text, 'script') ?? attempt(text, 'script', false);
    const lines = [asModule, asScript].filter((line) => line !== null);
    if (lines.length === 0) {
        return file + '\tREJECTED';
    }
    if (lines.length === 2 && lines[0] === lines[1]) {
        lines.pop();
    }
    return file + '\t' + lines.join('\t');
}

// Reads paths from stdin one by one and prints a line for each, waiting when stdout is full.
async function main() {
    const paths = fs.readFileSync(0, 'utf8').split('\n').map((p) => p.replace(/\r$/, ''));
    for (const file of paths) {
        if (file === '') {
            continue;
        }
        if (!process.stdout.write(lineFor(file) + '\n')) {
            await new Promise((resolve) => process.stdout.once('drain', resolve));
        }
    }
}

main();

"use strict";

const fs = require("fs");
const path = require("path");

const NODE = {
  network: ["net", "dgram", "dns", "dns/promises", "tls", "http", "https", "http2"],
  files: ["fs", "fs/promises"],
  commands: ["child_process", "cluster", "process"],
  computer: ["os"],
  code: ["vm", "module", "worker_threads", "inspector", "wasi", "node:ffi"],
  encoding: ["buffer", "zlib", "crypto", "string_decoder", "querystring", "punycode"],
};
const BROWSER = {
  network: ["XMLHttpRequest", "WebSocket", "WebSocketStream", "WebTransport", "EventSource", "RTCPeerConnection",
    "RTCDataChannel", "Request", "Response", "Headers", "FormData", "ServiceWorkerContainer"],
  files: ["Storage", "CookieStore", "File", "FileReader", "Blob", "FileSystemHandle", "FileSystemFileHandle",
    "FileSystemDirectoryHandle", "FileSystemWritableFileStream", "Clipboard", "IDBFactory", "CacheStorage"],
  computer: ["Navigator", "NavigatorUAData", "NetworkInformation", "Screen", "Geolocation", "BatteryManager", "MediaDevices"],
  code: ["Worker", "SharedWorker", "WebAssembly"],
  encoding: ["TextEncoder", "TextDecoder", "Crypto", "SubtleCrypto", "CompressionStream", "DecompressionStream"],
};
const BROWSER_GLOBALS = {
  network: ["fetch", "fetchLater"],
  files: ["localStorage", "sessionStorage", "indexedDB", "caches", "cookieStore"],
  computer: ["navigator", "clientInformation", "screen", "location"],
  encoding: ["crypto"],
};
const DOCUMENT = { files: ["cookie"], code: ["writeln", "execCommand"] };
const LANGUAGE = {
  code: { globals: ["eval", "Function"], members: [] },
  encoding: {
    globals: ["atob", "btoa", "escape", "unescape", "encodeURI", "decodeURI", "encodeURIComponent", "decodeURIComponent"],
    members: ["fromCharCode", "fromCodePoint", "charCodeAt", "codePointAt"],
  },
};
const WITH_VALUES = new Set(["process", "os", "Navigator", "NavigatorUAData", "NetworkInformation"]);
const GENERAL_MODULES = ["events", "stream", "stream/promises", "stream/consumers", "timers", "timers/promises", "util", "path",
  "assert", "console", "url"];
const GENERAL_INTERFACES = ["EventTarget", "Event", "Node", "Element", "HTMLElement"];
const PASSED_ON = new Set(["TextEncoder", "TextDecoder"]);
const NAMED_BY_SPEC = new Set(["exec", "hostname"]);
const NODE_PROGRAMS = ["node", "npm", "npx", "corepack"];

/* Returns the parsed name lists of every computer they were read on. */
function readLists(folder) {
  return ["names_windows.json", "names_linux.json"].map((name) => JSON.parse(fs.readFileSync(path.join(folder, name), "utf8")));
}

/*
 * Returns the names that the language or a module or interface for general
 * use defines. TextEncoder and TextDecoder are left aside, because util only
 * passes them on and they belong to encoding.
 */
function generalNames(lists) {
  const general = new Set();
  const add = (table) => Object.keys(table || {}).forEach((name) => PASSED_ON.has(name) || general.add(name));
  for (const list of lists) {
    Object.values(list.language).forEach(add);
    for (const id of GENERAL_MODULES) {
      const found = list.node.modules[id];
      if (!found) continue;
      add(found.members);
      for (const [name, table] of Object.entries(found.below)) if (!PASSED_ON.has(name)) add(table);
    }
    for (const id of GENERAL_INTERFACES) add(list.browser && list.browser.window.below[id]);
  }
  return general;
}

/*
 * Collects {name: {kinds, isGlobal, from}}, before the general names are taken
 * out, for the kinds that the spec lists. What is chosen by hand are whole
 * holders, never single names of them: the modules of Node, the interfaces and
 * globals of the browser, and of its document the cookies and the ways to run
 * text as code. Functions and classes count; values do only for the holders in
 * WITH_VALUES, which describe the computer or the process.
 */
function candidates(lists) {
  const found = new Map();
  const add = (name, kind, from, isGlobal) => {
    if (!/^[A-Za-z][A-Za-z0-9]+$/.test(name)) return;
    if (!found.has(name)) found.set(name, { kinds: new Set(), from: new Set(), isGlobal: false });
    const entry = found.get(name);
    entry.kinds.add(kind);
    entry.from.add(from);
    entry.isGlobal = entry.isGlobal || isGlobal;
  };
  const addTable = (table, kind, from, withValues) => {
    for (const [name, type] of Object.entries(table || {}))
      if (type === "function" || withValues) add(name, kind, from, false);
  };
  for (const list of lists) {
    for (const [kind, ids] of Object.entries(NODE))
      for (const id of ids) {
        const holder = list.node.modules[id];
        if (!holder) continue;
        addTable(holder.members, kind, id, WITH_VALUES.has(id));
        for (const [name, table] of Object.entries(holder.below))
          if (holder.members[name] === "function") addTable(table, kind, id + "." + name, false);
      }
    if (!list.browser) continue;
    const page = list.browser.window;
    for (const [kind, ids] of Object.entries(BROWSER))
      for (const id of ids) {
        if (!(id in page.members)) throw new Error("the browser has no " + id);
        add(id, kind, "window", true);
        addTable(page.below[id], kind, id, WITH_VALUES.has(id));
      }
    for (const [kind, names] of Object.entries(BROWSER_GLOBALS))
      for (const name of names) {
        if (!(name in page.members)) throw new Error("the browser has no " + name);
        add(name, kind, "window", true);
      }
  }
  for (const [kind, names] of Object.entries(DOCUMENT)) for (const name of names) add(name, kind, "document", false);
  for (const [kind, own] of Object.entries(LANGUAGE)) {
    own.globals.forEach((name) => add(name, kind, "language", true));
    own.members.forEach((name) => add(name, kind, "language", false));
  }
  for (const list of lists) for (const [name, entry] of found) if (name in list.node.globals) entry.isGlobal = true;
  return found;
}

/*
 * Returns [name, entry] of every name that stays visible, sorted. A name that
 * is also a general one stays hidden and goes to dropped, with two exceptions:
 * exec and hostname, which the spec names itself although the text search and
 * the URL have them too, and the language's own names for encoding.
 */
function chooseNames(lists, dropped) {
  const general = generalNames(lists);
  return [...candidates(lists)].filter(([name, entry]) => {
    if (!general.has(name) || NAMED_BY_SPEC.has(name) || entry.from.has("language")) return true;
    dropped.push(name);
    return false;
  }).sort((a, b) => (a[0] < b[0] ? -1 : 1));
}

/* Returns the names of Node's built-in modules in byte order; those that need "node:" keep it. */
function chooseModules(lists) {
  const all = new Set();
  for (const list of lists) for (const id of list.node.builtin) if (!id.startsWith("_")) all.add(id);
  return [...all].sort();
}

/* Returns the programs that a fresh Debian, a fresh Windows and Node bring, in lower case and byte order. */
function choosePrograms(folder) {
  const all = new Set(NODE_PROGRAMS);
  for (const name of ["programs_debian.txt", "programs_windows.txt"])
    for (const line of fs.readFileSync(path.join(folder, name), "utf8").split(/\r?\n/)) {
      const program = line.trim().toLowerCase();
      if (/^[a-z][a-z0-9._+-]+$/.test(program)) all.add(program);
    }
  return [...all].sort();
}

/* Returns one C array of strings, several to a line, and its length. */
function cArray(name, words) {
  const lines = [];
  let line = "   ";
  for (const word of words) {
    const next = ' "' + word + '",';
    if (line.length + next.length > 118) {
      lines.push(line);
      line = "   ";
    }
    line += next;
  }
  return "const char *const " + name + "[] = {\n" + lines.concat(line).join("\n") + "\n};\n"
    + "const size_t " + name.replace(/s$/, "") + "_count = sizeof " + name + " / sizeof " + name + "[0];\n";
}

/* choose_names.js <folder of the lists> <out.c> <out.csv>: writes the C data and a table of the names for reading. */
function main() {
  const [folder, source, table] = process.argv.slice(2);
  if (!table) throw new Error("usage: choose_names.js <folder of the lists> <out.c> <out.csv>");
  const lists = readLists(folder);
  const dropped = [];
  const names = chooseNames(lists, dropped);
  const modules = chooseModules(lists);
  const programs = choosePrograms(folder);
  const globals = names.filter(([, entry]) => entry.isGlobal).map(([name]) => name);
  fs.writeFileSync(source, '#include "platform_names.h"\n\n' + [
    cArray("platform_names", names.map(([name]) => name)),
    cArray("platform_globals", globals),
    cArray("platform_modules", modules),
    cArray("platform_programs", programs),
  ].join("\n"));
  fs.writeFileSync(table, "name,kinds,global,from\n" + names.map(([name, entry]) =>
    [name, [...entry.kinds].sort().join(" "), entry.isGlobal ? 1 : 0, [...entry.from].sort().join(" ")].join(",")).join("\n") + "\n");
  const longest = names.reduce((most, [name]) => Math.max(most, name.length), 0);
  console.log(`${names.length} names (${globals.length} global, longest ${longest}), ${modules.length} modules, ${programs.length} programs`);
  console.log("left out as general: " + dropped.sort().join(" "));
}

main();

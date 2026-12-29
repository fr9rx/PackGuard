"use strict";

const childProcess = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const CHROME = [
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "/usr/bin/chromium",
  "/usr/bin/google-chrome",
];

/*
 * Describes the own properties of a value as {name: kind}, where kind is
 * "function", "value" or "getter". Nothing is called and no getter is read.
 */
function members(value) {
  const found = {};
  for (const name of Object.getOwnPropertyNames(value)) {
    const own = Object.getOwnPropertyDescriptor(value, name);
    found[name] = own.get || own.set ? "getter" : typeof own.value === "function" ? "function" : "value";
  }
  return found;
}

/*
 * Describes a holder of names, a module or the global object: its own members
 * and, for every class or object among them, the members of that.
 */
function describe(holder) {
  const result = { members: members(holder), below: {} };
  for (const name of Object.getOwnPropertyNames(holder)) {
    const own = Object.getOwnPropertyDescriptor(holder, name);
    const value = own.value;
    if (value === holder || value === null || value === undefined) continue;
    if (typeof value === "function") {
      const all = Object.assign({}, value.prototype ? members(value.prototype) : {}, members(value));
      for (const extra of ["length", "name", "prototype", "arguments", "caller", "constructor"]) delete all[extra];
      if (Object.keys(all).length > 0) result.below[name] = all;
    } else if (typeof value === "object") {
      result.below[name] = members(value);
    }
  }
  return result;
}

/*
 * Removes from described what lies below the objects of a module, because in
 * process and module they hold the state of this computer, such as the names of
 * its environment variables and the paths of loaded files.
 */
function dropState(described) {
  for (const name of Object.keys(described.below)) if (described.members[name] !== "function") delete described.below[name];
}

/* Returns the names of Node's built-in modules and of its global object. */
function nodeNames() {
  const modules = {};
  const listed = require("module").builtinModules.filter((id) => !id.startsWith("_") && !id.includes("/_"));
  for (const id of listed) {
    try {
      modules[id] = describe(require(id));
    } catch {
      modules[id] = { members: {}, below: {} };
    }
  }
  modules.process = describe(process);
  for (const id of ["process", "module"]) dropState(modules[id]);
  for (let up = Object.getPrototypeOf(process); up && up !== Object.prototype; up = Object.getPrototypeOf(up))
    Object.assign(modules.process.members, members(up));
  return { version: process.version, modules, builtin: require("module").builtinModules, globals: members(globalThis) };
}

/* Returns the names of the global object of a browser window, read in a real one without a network. */
function browserNames() {
  const program = CHROME.find((file) => fs.existsSync(file));
  if (!program) return null;
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "names-"));
  const page = path.join(folder, "page.html");
  fs.writeFileSync(page, `<!doctype html><pre id="out"></pre><script>${members}\n${describe}
document.getElementById("out").textContent = JSON.stringify({ version: navigator.userAgent.match(/Chrome\\/(\\d+)/)[1],
  secure: isSecureContext, window: describe(window) });</script>`);
  const text = childProcess.execFileSync(program, ["--headless=new", "--disable-gpu", "--no-first-run",
    "--disable-extensions", "--host-resolver-rules=MAP * ~NOTFOUND", "--user-data-dir=" + path.join(folder, "profile"),
    "--dump-dom", "file:///" + page.replace(/\\/g, "/")], { encoding: "utf8", maxBuffer: 1 << 26, timeout: 60000 });
  const json = text.match(/<pre id="out">([^]*?)<\/pre>/)[1];
  return JSON.parse(json.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&"));
}

/* Returns the names that the language itself defines, as {holder: {name: kind}}. */
function languageNames() {
  const holders = ["Object", "Function", "Array", "String", "Number", "Boolean", "Symbol", "BigInt", "Math", "JSON", "Date",
    "RegExp", "Map", "Set", "WeakMap", "WeakSet", "WeakRef", "Promise", "Reflect", "Proxy", "Error", "AggregateError",
    "ArrayBuffer", "SharedArrayBuffer", "DataView", "Atomics", "Intl", "Iterator", "FinalizationRegistry"];
  const found = {};
  for (const name of holders) {
    const value = globalThis[name];
    if (value === undefined) continue;
    found[name] = Object.assign({}, value.prototype ? members(value.prototype) : {}, members(value));
  }
  const typed = Object.getPrototypeOf(Uint8Array);
  found.TypedArray = Object.assign({}, members(typed.prototype), members(typed), members(Uint8Array.prototype));
  found.iterators = members(Object.getPrototypeOf(function* () {}).prototype);
  return found;
}

/*
 * node list_names.js <out.json> [node]: writes every name that this Node and,
 * unless "node" is given, a headless browser on this computer define. It reads
 * no package and needs no network.
 */
const result = { node: nodeNames(), language: languageNames() };
if (process.argv[3] !== "node") result.browser = browserNames();
fs.writeFileSync(process.argv[2], JSON.stringify(result, null, 1) + "\n");
console.log("node", result.node.version, "modules", Object.keys(result.node.modules).length, "browser",
  result.browser ? result.browser.version : "not read");

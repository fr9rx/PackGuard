"use strict";

const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");
const { Worker, isMainThread, parentPort, workerData, threadId } = require("worker_threads");

const VERSIONS = ["5.12.2", "4.1.1", "2.19.1", "2.18.1"];
const SETTINGS = {
  "default": {},
  "base64": { stringArrayEncoding: ["base64"] },
  "rc4": { stringArrayEncoding: ["rc4"] },
  "default-flat": { controlFlowFlattening: true },
};
const JS_NAME = /\.(js|cjs|mjs)$/;
const TABLE_LOOP = /(?:\[\s*'push'\s*\]|\.push)\s*\(\s*[\w$]+\s*(?:\[\s*'shift'\s*\]|\.shift)\s*\(/g;
const SUMMARY = /^packguard: .*: (?:un)?changed, (.*); tables (\d+), strings (\d+), .*calls left (\d+)\r?$/m;
const FIELDS = ["files", "strings", "visible", "placed", "back", "joined", "hidden", "hidden_back", "tables",
  "table_gone", "decoder_gone", "rotation_gone", "all_gone", "lookups", "lookups_left", "parsed", "broken", "solved",
  "unsolved", "calls_left", "tool_failed", "clean_failed"];

/* Returns the value of --name in argv, or fallback when it is not given. */
function option(name, fallback) {
  const at = process.argv.indexOf("--" + name);
  return at < 0 ? fallback : process.argv[at + 1];
}

/* Returns the JavaScript files below dir that the scanner would read, as sorted relative paths. */
function jsFiles(dir) {
  const found = [];
  const walk = (rel) => {
    for (const entry of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
      const next = rel ? rel + "/" + entry.name : entry.name;
      if (entry.isDirectory() && entry.name !== "node_modules") walk(next);
      else if (entry.isFile() && JS_NAME.test(entry.name)) found.push(next);
    }
  };
  walk("");
  return found.sort();
}

/* Returns why a step failed, in one line without anything quoted, so that no package code is stored. */
function failure(e) {
  const line = String((e && e.message) || e).split("\n")[0].replace(/(['"`]).*?\1/g, "?").replace(/['"`].*$/, "?");
  return ((e && e.name) || "Error") + ": " + line.slice(0, 80);
}

/* Returns the syntax tree of code, read as a script or else as a module, or null when acorn accepts neither. */
function parse(acorn, code) {
  for (const sourceType of ["script", "module"]) {
    try {
      return acorn.parse(code, { ecmaVersion: "latest", sourceType, allowHashBang: true,
        allowReturnOutsideFunction: sourceType === "script" });
    } catch (e) {
      if (e instanceof RangeError) return null;
    }
  }
  return null;
}

/* Calls visit(node, parent) on node and everything below it, without recursion; visit returns the children to skip. */
function walk(root, visit) {
  const stack = [[root, null]];
  while (stack.length) {
    const [node, parent] = stack.pop();
    const skip = visit(node, parent) || [];
    for (const key of Object.keys(node)) {
      const value = node[key];
      for (const child of Array.isArray(value) ? value : [value]) {
        if (child && typeof child.type === "string" && !skip.includes(child)) stack.push([child, node]);
      }
    }
  }
}

/* Returns the text of a string literal or of a template without expressions, else null. */
function constant(node) {
  if (node.type === "Literal" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateLiteral" && node.expressions.length === 0) return node.quasis[0].value.cooked ?? null;
  return null;
}

/*
 * Returns the strings of 4 characters or more that the obfuscator may move, each
 * marked when it names a member as in a["text"] or { ["text"]: 1 }, the member
 * names written as a.text, the plain keys and the text around the expressions of
 * templates. Directives, import and export sources, plain keys and the nodes of
 * without are not among the strings.
 */
function strings(tree, without = new Set()) {
  const found = [];
  const names = [];
  const keys = new Set();
  const parts = [];
  walk(tree, (node) => {
    if (without.has(node)) return Object.values(node).flat();
    if (node.type === "ExpressionStatement" && node.directive !== undefined) return [node.expression];
    if (/^(ImportDeclaration|ExportNamedDeclaration|ExportAllDeclaration)$/.test(node.type)) return [node.source];
    if (/^(ImportSpecifier|ExportSpecifier)$/.test(node.type)) return [node.imported, node.exported, node.local];
    const isMember = node.type === "MemberExpression";
    if (isMember || /^(Property|MethodDefinition|PropertyDefinition)$/.test(node.type)) {
      const key = isMember ? node.property : node.key;
      if (!node.computed) {
        if (isMember) names.push(key.name);
        else keys.add(String(key.name ?? key.value));
        return [key];
      }
      const text = constant(key);
      if (text === null) return null;
      if (text.length >= 4) found.push({ text, member: true });
      return [key];
    }
    if (node.type === "TemplateLiteral" && node.expressions.length > 0) {
      parts.push(...node.quasis.map((q) => q.value.cooked));
    }
    const text = constant(node);
    if (text !== null && text.length >= 4) found.push({ text, member: false });
    return null;
  });
  return { found, names, keys, parts };
}

/* Returns a map from each item of list to how often it occurs. */
function tally(list) {
  const counts = new Map();
  for (const item of list) counts.set(item, (counts.get(item) || 0) + 1);
  return counts;
}

/*
 * Returns, for every string of original, whether it is in the other file's
 * strings, each occurrence used once. A string that names a member is only looked
 * for among those that do, where a.text counts too: the obfuscator writes every
 * a.text as a["text"], which says nothing about the other strings.
 */
function matched(original, other) {
  const literals = tally(other.found.filter((s) => !s.member).map((s) => s.text));
  const members = tally([...other.found.filter((s) => s.member).map((s) => s.text), ...other.names]);
  return original.found.map((s) => {
    const counts = s.member ? members : literals;
    const left = counts.get(s.text) || 0;
    if (left > 0) counts.set(s.text, left - 1);
    return left > 0;
  });
}

/*
 * Marks in back the strings of original that the cleaner joined to a longer one,
 * as 'some' + 'text' becomes 'sometext', and returns how many it marked. A joined
 * string is one that neither the original nor the obfuscated file has. Each of
 * its characters is used once, by the longest strings first.
 */
function markJoined(original, obfuscated, cleaned, back) {
  const texts = (s) => [...s.found.map((f) => f.text), ...s.names];
  const known = new Set([...texts(original), ...original.parts, ...texts(obfuscated)]);
  const joined = texts(cleaned).filter((text) => !known.has(text));
  const missing = original.found.map((s, i) => [s.text, i]).filter(([, i]) => !back[i]);
  let count = 0;
  for (const [text, i] of missing.sort((a, b) => b[0].length - a[0].length)) {
    const at = joined.findIndex((longer) => longer.includes(text));
    if (at < 0) continue;
    joined[at] = joined[at].replace(text, () => "\0");
    back[i] = true;
    count++;
  }
  return count;
}

/*
 * Returns the names of the string tables in obfuscated code, a function that
 * replaces itself or a top-level array, their array nodes, the names of the
 * top-level functions that read them, and the lookup objects: every key has five
 * letters and is none of keys, those of the original.
 */
function toolNames(tree, keys) {
  const tables = new Set();
  const arrays = new Set();
  const lookups = new Set();
  const isTable = (node) => node && node.type === "ArrayExpression" && node.elements.length > 0 &&
    node.elements.every((e) => e && e.type === "Literal" && typeof e.value === "string");
  const isLookup = (node) => node && node.type === "ObjectExpression" && node.properties.length > 0 &&
    node.properties.every((p) => {
      const key = p.type === "Property" && !p.computed ? String(p.key.name ?? p.key.value) : "";
      return /^[A-Za-z]{5}$/.test(key) && !keys.has(key);
    });
  walk(tree, (node, parent) => {
    if (node.type === "VariableDeclarator" && /^_0x/.test(node.id.name || "") && isLookup(node.init)) {
      lookups.add(node.init);
    }
    if (node.type === "FunctionDeclaration" && node.id) {
      let array = null;
      let replaced = false;
      walk(node.body, (inner) => {
        if (inner.type === "VariableDeclarator" && isTable(inner.init)) array = inner.init;
        if (inner.type === "AssignmentExpression" && inner.left.name === node.id.name) replaced = true;
      });
      if (array && replaced) {
        tables.add(node.id.name);
        arrays.add(array);
      }
    }
    if (node.type === "VariableDeclaration" && parent && parent.type === "Program") {
      for (const d of node.declarations) {
        if (/^_0x/.test(d.id.name || "") && isTable(d.init)) {
          tables.add(d.id.name);
          arrays.add(d.init);
        }
      }
    }
  });
  const decoders = new Set();
  const reads = (body) => {
    let hit = false;
    walk(body, (inner) => {
      if (inner.type === "Identifier" && tables.has(inner.name)) hit = true;
    });
    return hit;
  };
  for (const statement of tree.body) {
    const functions = statement.type === "FunctionDeclaration" ? [statement] :
      statement.type === "VariableDeclaration" ?
        statement.declarations.filter((d) => d.init && /Function/.test(d.init.type)) : [];
    for (const f of functions) {
      const name = f.id && f.id.name;
      if (name && !tables.has(name) && /^_0x/.test(name) && reads(f)) decoders.add(name);
    }
  }
  return { tables, decoders, arrays, lookups };
}

/* Returns how many loops that rotate an array code holds. */
function rotations(code) {
  return (code.match(TABLE_LOOP) || []).length;
}

/* Returns the names of all identifiers in a tree. */
function identifiers(tree) {
  const found = new Set();
  walk(tree, (node) => {
    if (node.type === "Identifier") found.add(node.name);
  });
  return found;
}

/*
 * Returns what the summary line of "packguard clean" on standard error says:
 * whether a tool's output was solved or left unsolved, the reason when one is
 * given, and the counts. Returns null when there is no such line.
 */
function summary(text) {
  const match = SUMMARY.exec(text);
  if (!match) return null;
  const [, result, tables, texts, calls] = match;
  const colon = result.indexOf(": ");
  return {
    solved: result === "solved" || result.startsWith("solved in part") ? 1 : 0,
    unsolved: /(^|, )unsolved: /.test(result) ? 1 : 0,
    reason: colon < 0 ? "" : result.slice(colon + 2),
    tables: Number(tables),
    strings: Number(texts),
    calls_left: Number(calls),
  };
}

/* Runs "packguard clean" on file and returns the cleaned bytes and the summary, or an error. Nothing is printed. */
function clean(file) {
  const run = spawnSync(workerData.packguard, ["clean", file],
    { maxBuffer: 1 << 29, timeout: workerData.limitMs, killSignal: "SIGKILL" });
  if (run.error) return { error: run.error.code === "ETIMEDOUT" ? "time limit" : String(run.error.code) };
  if (run.status !== 0) return { error: "exit status " + (run.status ?? run.signal) };
  const stats = summary(run.stderr.toString("utf8"));
  if (!stats) return { error: "no summary line" };
  return { bytes: run.stdout, stats };
}

/* Adds what the cleaner says about one file to the counts. */
function countStats(row, stats) {
  row.solved += stats.solved ? 1 : 0;
  row.unsolved += stats.unsolved ? 1 : 0;
  row.calls_left += stats.calls_left || 0;
}

/*
 * Obfuscates one original file with one version and setting, cleans the result
 * and adds to row which strings came back, whether the tool's table, decoder and
 * rotation are gone and whether the result still parses. A string that is only
 * in a table or a lookup object is not in place.
 */
function measure(acorn, tool, options, original, row, report) {
  let code;
  try {
    code = tool.obfuscate(original.source, { ...options, seed: 1 }).getObfuscatedCode();
  } catch (e) {
    row.tool_failed++;
    report("tool_failed", failure(e));
    return;
  }
  const temp = path.join(workerData.work, threadId + ".js");
  fs.writeFileSync(temp, code);
  const result = clean(temp);
  fs.rmSync(temp, { force: true });
  if (result.error) {
    row.clean_failed++;
    report("clean_failed", result.error);
    return;
  }
  const text = result.bytes.toString("utf8");
  const before = parse(acorn, code);
  const after = parse(acorn, text);
  row.files++;
  countStats(row, result.stats);
  if (!before) {
    report("tool_output", "the tool's own output does not parse");
    return;
  }
  row.parsed++;
  if (!after) {
    row.broken++;
    report("broken", "the cleaned code does not parse");
  }
  const none = { found: [], names: [] };
  const { keys } = original.strings;
  const tool_names = toolNames(before, keys);
  const tool_left = after ? toolNames(after, keys) : { arrays: new Set(), lookups: new Set() };
  const obfuscated = strings(before);
  const cleaned = after ? strings(after, new Set([...tool_left.arrays, ...tool_left.lookups])) : none;
  const present = matched(original.strings, obfuscated);
  const placed = matched(original.strings, strings(before, new Set([...tool_names.arrays, ...tool_names.lookups])));
  const back = matched(original.strings, cleaned);
  row.joined += markJoined(original.strings, obfuscated, cleaned, back);
  row.lookups += tool_names.lookups.size;
  row.lookups_left += after ? tool_left.lookups.size : tool_names.lookups.size;
  row.strings += back.length;
  row.visible += present.filter(Boolean).length;
  row.placed += placed.filter(Boolean).length;
  row.back += back.filter(Boolean).length;
  row.hidden += placed.filter((s) => !s).length;
  row.hidden_back += back.filter((b, i) => b && !placed[i]).length;
  const own = rotations(original.source);
  if (tool_names.tables.size === 0 && rotations(code) <= own) return;
  const left = after ? identifiers(after) : null;
  const gone = (set) => left !== null && [...set].every((name) => !left.has(name));
  const rotation = after !== null && rotations(text) <= own;
  row.tables++;
  row.table_gone += gone(tool_names.tables) ? 1 : 0;
  row.decoder_gone += gone(tool_names.decoders) ? 1 : 0;
  row.rotation_gone += rotation ? 1 : 0;
  row.all_gone += gone(tool_names.tables) && gone(tool_names.decoders) && rotation ? 1 : 0;
}

/* Returns a row of counts, all zero. */
function emptyRow() {
  return Object.fromEntries(FIELDS.map((f) => [f, 0]));
}

/* Measures every version and setting on every file of one original package. */
function measurePackage(acorn, tools, job) {
  const rows = {};
  const notes = [];
  let skipped = 0;
  for (const file of jsFiles(job.dir)) {
    const source = fs.readFileSync(path.join(job.dir, file), "utf8");
    if (source.trim() === "") continue;
    const tree = parse(acorn, source);
    if (!tree) {
      skipped++;
      continue;
    }
    const original = { source, strings: strings(tree) };
    for (const version of workerData.versions) {
      for (const [setting, options] of Object.entries(SETTINGS)) {
        const key = version + " " + setting;
        rows[key] ||= emptyRow();
        measure(acorn, tools[version], options, original, rows[key],
          (kind, why) => notes.push({ kind, row: key, package: job.name, file, why }));
      }
    }
  }
  return { rows, notes, skipped };
}

/* Cleans every file of one package and records what changed, what was solved and what no longer parses. */
function checkPackage(acorn, job) {
  const out = { files: 0, changed: [], solved: [], unsolved: [], broken: [], failed: [] };
  for (const file of jsFiles(job.dir)) {
    const full = path.join(job.dir, file);
    const name = job.name + "/" + file;
    const result = clean(full);
    out.files++;
    if (result.error) {
      out.failed.push({ file: name, why: result.error });
      continue;
    }
    if (result.stats.solved) out.solved.push(name);
    if (result.stats.unsolved) out.unsolved.push({ file: name, why: result.stats.reason });
    const bytes = fs.readFileSync(full);
    if (bytes.equals(result.bytes)) continue;
    out.changed.push(name);
    if (parse(acorn, bytes.toString("utf8")) && !parse(acorn, result.bytes.toString("utf8"))) out.broken.push(name);
  }
  return out;
}

/* Worker thread: loads acorn and the tools once, then handles the packages it is sent. */
function runWorker() {
  const acorn = require(workerData.acorn);
  const tools = {};
  for (const version of workerData.versions) {
    tools[version] = require(path.join(workerData.tools, "v" + version, "node_modules", "javascript-obfuscator"));
  }
  parentPort.on("message", (job) => {
    try {
      const value = workerData.check ? checkPackage(acorn, job) : measurePackage(acorn, tools, job);
      parentPort.postMessage({ ok: true, value });
    } catch (e) {
      parentPort.postMessage({ ok: false, error: failure(e) });
    }
  });
}

/* Runs job on slot's worker and resolves with its answer; a worker over the time limit is stopped and replaced. */
function runJob(slot, job, data, limitMs) {
  if (!slot.worker) slot.worker = new Worker(__filename, { workerData: data });
  const worker = slot.worker;
  return new Promise((resolve) => {
    const finish = async (answer, broken) => {
      clearTimeout(timer);
      worker.off("message", onMessage);
      worker.off("error", onError);
      if (broken) {
        slot.worker = null;
        await worker.terminate();
      }
      resolve(answer);
    };
    const onMessage = (answer) => finish(answer, false);
    const onError = (e) => finish({ ok: false, error: failure(e) }, true);
    const timer = setTimeout(() => finish({ ok: false, error: "time limit" }, true), limitMs);
    worker.on("message", onMessage);
    worker.on("error", onError);
    worker.postMessage(job);
  });
}

/* Handles every package of folder on jobs workers and returns the answers in the packages' order. */
async function runFolder(folder, data, jobs, limitMs) {
  const names = fs.readdirSync(folder).sort().filter((n) => fs.statSync(path.join(folder, n)).isDirectory());
  const answers = [];
  let next = 0;
  const slots = Array.from({ length: jobs }, () => ({ worker: null }));
  await Promise.all(slots.map(async (slot) => {
    while (next < names.length) {
      const at = next++;
      const job = { name: names[at], dir: path.join(folder, names[at]) };
      answers[at] = { name: names[at], ...(await runJob(slot, job, data, limitMs)) };
      if ((at + 1) % 100 === 0) console.log("  " + (at + 1) + " of " + names.length + " packages");
    }
    if (slot.worker) await slot.worker.terminate();
  }));
  return answers;
}

/* Returns part of whole in percent with two decimals, or a dash when there is no whole. */
function percent(part, whole) {
  return whole ? (100 * part / whole).toFixed(2) + "%" : "-";
}

/* Measures the strings and the tool's code over every version and setting, and writes quality.json. */
async function quality(data, jobs, limitMs, out) {
  const answers = await runFolder(path.resolve(option("packages")), data, jobs, limitMs);
  const rows = {};
  const total = emptyRow();
  const notes = [];
  let skipped = 0;
  for (const a of answers) {
    if (!a.ok) {
      notes.push({ kind: "package_failed", package: a.name, why: a.error });
      continue;
    }
    skipped += a.value.skipped;
    notes.push(...a.value.notes);
    for (const [key, row] of Object.entries(a.value.rows)) {
      rows[key] ||= emptyRow();
      for (const f of FIELDS) {
        rows[key][f] += row[f];
        total[f] += row[f];
      }
    }
  }
  const result = { versions: data.versions, settings: SETTINGS, packages: answers.length,
    files_acorn_rejects: skipped, rows, total, notes };
  fs.writeFileSync(path.join(out, "quality.json"), JSON.stringify(result, null, 1) + "\n");
  for (const [key, r] of [...Object.entries(rows), ["total", total]]) {
    console.log(key.padEnd(22) + " files " + r.files + " | strings " + r.strings + ", present " + r.visible +
      ", in place " + r.placed + ", back " + r.back + " (" + percent(r.back, r.strings) + ") | tool gone " +
      r.all_gone + "/" + r.tables +
      " | broken " + r.broken + " | tool failed " + r.tool_failed + ", clean failed " + r.clean_failed);
  }
  return total.broken + total.clean_failed === 0 && answers.every((a) => a.ok);
}

/* Cleans every file of the given folders and writes check.json; fails when cleaned code no longer parses. */
async function check(folders, data, jobs, limitMs, out) {
  const result = {};
  let fine = true;
  for (const folder of folders) {
    const label = path.resolve(folder).split(/[\\/]/).slice(-2).join("/");
    console.log(label);
    const set = { packages: 0, files: 0, changed: [], solved: [], unsolved: [], broken: [], failed: [], reasons: {} };
    for (const a of await runFolder(path.resolve(folder), data, jobs, limitMs)) {
      set.packages++;
      if (!a.ok) {
        set.failed.push({ file: a.name, why: a.error });
        continue;
      }
      set.files += a.value.files;
      for (const key of ["changed", "solved", "unsolved", "broken", "failed"]) set[key].push(...a.value[key]);
    }
    for (const u of set.unsolved) set.reasons[u.why] = (set.reasons[u.why] || 0) + 1;
    result[label] = set;
    fine &&= set.broken.length + set.failed.length === 0;
    console.log(label + ": " + set.packages + " packages, " + set.files + " files, " + set.changed.length +
      " changed, " + set.solved.length + " solved, " + set.unsolved.length + " unsolved, " + set.broken.length +
      " no longer parse, " + set.failed.length + " failed");
    console.log("  unsolved by reason:", set.reasons);
  }
  fs.writeFileSync(path.join(out, "check.json"), JSON.stringify(result, null, 1) + "\n");
  return fine;
}

/*
 * Measures the cleaning of obfuscated packages, or with --check cleans whole folders of packages as they are:
 * quality.js --packguard P --acorn A --tools T --packages DIR --out OUT
 * quality.js --check --packguard P --acorn A --out OUT DIR...
 */
async function main() {
  const isCheck = process.argv.includes("--check");
  const out = path.resolve(option("out", "quality"));
  const jobs = Number(option("jobs", "2"));
  const limitMs = 1000 * Number(option("limit", "600"));
  const data = {
    check: isCheck,
    packguard: path.resolve(option("packguard", "bin/packguard")),
    acorn: path.resolve(option("acorn", "tools/node_modules/acorn")),
    tools: path.resolve(option("tools", "tools")),
    versions: isCheck ? [] : option("versions", VERSIONS.join(",")).split(","),
    work: path.join(out, "work"),
    limitMs: 1000 * Number(option("clean-limit", "60")),
  };
  fs.mkdirSync(data.work, { recursive: true });
  let fine;
  if (isCheck) {
    const folders = [];
    const args = process.argv.slice(2);
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "--check") continue;
      if (args[i].startsWith("--")) i++;
      else folders.push(args[i]);
    }
    if (folders.length === 0) throw new Error("--check needs at least one folder of packages");
    fine = await check(folders, data, jobs, limitMs, out);
  } else {
    fine = await quality(data, jobs, limitMs, out);
  }
  fs.rmSync(data.work, { recursive: true, force: true });
  process.exitCode = fine ? 0 : 1;
}

if (isMainThread) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
} else {
  runWorker();
}

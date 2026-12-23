"use strict";

const fs = require("fs");
const path = require("path");
const { execFile } = require("child_process");

const LIMIT_MS = 10000;
const MAX_OUTPUT = 16 * 1024 * 1024;
const CUT_OFF = "timeout or too much output";
const LOOKALIKES = ["p44.js"];
const DECODER = new RegExp(
  /(?:function\s+(_0x\w+)\s*\(|\b(_0x\w+)\s*=\s*function\s*\()/.source
    + /\s*(_0x\w+)\s*(?:,\s*_0x\w+\s*)?\)\s*\{\s*\3\s*=\s*\3\s*[-+]/.source, "g");

/* Returns the value of --name in argv, or fallback when it is not given. */
function option(name, fallback) {
  const at = process.argv.indexOf("--" + name);
  return at < 0 ? fallback : process.argv[at + 1];
}

/*
 * Loaded with -r into every program that is run: an error nothing caught is
 * printed without file paths, line numbers or source, which differ between the
 * original, obfuscated and cleaned copy of a program.
 */
function hideErrorPlaces() {
  const report = (error) => {
    const text = error instanceof Error ? error.name + ": " + error.message : String(error);
    process.stderr.write("Uncaught " + text + "\n");
    process.exitCode = 1;
  };
  process.on("uncaughtException", report);
  process.on("unhandledRejection", report);
}

/* Runs a command and resolves with its standard output, standard error and exit status. */
function run(command, args, cwd) {
  const settings = { cwd, encoding: "buffer", timeout: LIMIT_MS, maxBuffer: MAX_OUTPUT, killSignal: "SIGKILL" };
  return new Promise((resolve) => {
    execFile(command, args, settings, (error, stdout, stderr) => {
      let status = 0;
      if (error) status = String(error.code ?? error.signal);
      if (error && (error.killed || error.code === "ERR_CHILD_PROCESS_STDIO_MAXBUFFER")) status = CUT_OFF;
      resolve({ stdout, stderr, status });
    });
  });
}

/*
 * Returns the parts in which two runs differ, joined by commas, or an empty
 * string. A run that was cut off is like no other: the rest is not known.
 */
function difference(a, b) {
  const parts = [];
  if (!a.stdout.equals(b.stdout)) parts.push("stdout");
  if (!a.stderr.equals(b.stderr)) parts.push("stderr");
  if (a.status !== b.status || b.status === CUT_OFF) parts.push("status " + a.status + " / " + b.status);
  return parts.join(", ");
}

/* Returns the names of the string decoders, their aliases and the string tables of obfuscated code. */
function toolNames(code) {
  const decoders = new Set();
  const tables = new Set();
  for (const match of code.matchAll(DECODER)) {
    decoders.add(match[1] || match[2]);
    const around = code.slice(Math.max(0, match.index - 200), match.index + 400);
    for (const use of around.matchAll(/=\s*(_0x\w+)\s*(?:\(\)|\[)/g)) {
      const name = use[1];
      const asFunction = "function\\s+" + name + "\\s*\\(\\)\\s*\\{\\s*(?:const|var|let)\\s+_0x\\w+\\s*=\\s*\\[";
      const asVariable = "(?:const\\s|var\\s|let\\s|,)\\s*" + name + "\\s*=\\s*\\[";
      if (new RegExp(asFunction + "|" + asVariable).test(code)) tables.add(name);
    }
  }
  let grown = decoders.size > 0;
  while (grown) {
    grown = false;
    for (const match of code.matchAll(/\b(_0x\w+)\s*=\s*(_0x\w+)(?![\w$(\[.])/g)) {
      if (decoders.has(match[2]) && !decoders.has(match[1])) {
        decoders.add(match[1]);
        grown = true;
      }
    }
  }
  return { decoders, tables };
}

/* Says whether cleaned code still calls a decoder or still names a table of the obfuscated code. */
function leftOver(obfuscated, cleaned) {
  const { decoders, tables } = toolNames(obfuscated);
  const called = new Set();
  for (const match of cleaned.matchAll(/(?<!function\s)\b(_0x\w+)\s*\(/g)) called.add(match[1]);
  const named = new Set(cleaned.match(/\b_0x\w+/g) || []);
  return {
    seen: decoders.size > 0,
    calls: [...decoders].some((name) => called.has(name)),
    table: [...tables].some((name) => named.has(name)),
  };
}

/*
 * Runs "packguard clean" on file and stores what it prints at target; returns a
 * reason when that failed or when an obfuscated file was not solved. Only the
 * programs of LOOKALIKES turn a list of their own that is no string table.
 */
async function clean(settings, file, target) {
  const script = /\.[cm]?js$/.test(settings.packguard);
  const command = script ? process.execPath : settings.packguard;
  const args = (script ? [settings.packguard] : []).concat("clean", file);
  const result = await run(command, args, settings.out);
  fs.writeFileSync(target, result.stdout);
  const unsolved = /unsolved: [^;]*/.exec(result.stderr.toString());
  if (result.status === 0 && unsolved && !LOOKALIKES.includes(path.basename(file))) return unsolved[0];
  if (result.status === 0) return "";
  return "clean failed (" + result.status + "): " + result.stderr.toString().trim().slice(0, 200);
}

/* Runs one program with node. */
function execute(settings, file) {
  return run(process.execPath, ["-r", __filename, file], settings.out);
}

/*
 * Cleans one file, runs the cleaned code and compares it with what the original
 * printed. When the obfuscator itself already changed the behaviour, cleaned
 * code that does the same as the obfuscated copy is right too. For an original
 * program file is the program itself.
 */
async function checkFile(settings, group, name, file, expected) {
  const row = { group, name, obfuscatorChanged: false, difference: "", left: null };
  const target = path.join(settings.out, group, name);
  let obfuscated = expected;
  if (group !== "original") {
    obfuscated = await execute(settings, file);
    row.obfuscatorChanged = difference(expected, obfuscated) !== "";
  }
  row.difference = await clean(settings, file, target);
  if (!row.difference) {
    const cleaned = await execute(settings, target);
    row.difference = difference(expected, cleaned) && difference(obfuscated, cleaned);
  }
  if (group !== "original") row.left = leftOver(fs.readFileSync(file, "utf8"), fs.readFileSync(target, "utf8"));
  return row;
}

/* Calls work on every item, at most jobs of them at a time, and returns the results in order. */
async function inParallel(items, jobs, work) {
  const results = [];
  let next = 0;
  const slot = async () => {
    while (next < items.length) {
      const at = next++;
      results[at] = await work(items[at]);
    }
  };
  await Promise.all(Array.from({ length: jobs }, slot));
  return results;
}

/* Prints one line per group of files and returns how many files behave differently. */
function report(rows, groups, missing) {
  console.log("group                  files  same  different  obfuscator-changed  missing  calls-left  table-left");
  let different = 0;
  for (const group of groups) {
    const own = rows.filter((row) => row.group === group);
    const count = (test) => own.filter(test).length;
    const bad = count((row) => row.difference !== "");
    different += bad;
    const cells = [
      [own.length, 5],
      [own.length - bad, 6],
      [bad, 11],
      [count((row) => row.obfuscatorChanged), 20],
      [missing.filter((m) => m.group === group).length, 9],
      [count((row) => row.left && row.left.calls), 12],
      [count((row) => row.left && row.left.table), 12],
    ];
    console.log(group.padEnd(22) + cells.map(([value, width]) => String(value).padStart(width)).join(""));
  }
  const obfuscated = rows.filter((row) => row.left);
  const seen = obfuscated.filter((row) => row.left.seen).length;
  console.log("a string decoder was recognised in " + seen + " of " + obfuscated.length + " obfuscated files");
  for (const row of rows) {
    if (row.obfuscatorChanged) console.log("obfuscator changed " + row.group + "/" + row.name);
  }
  for (const m of missing) console.log("missing " + m.group + "/" + m.name);
  for (const row of rows) {
    if (row.difference) console.log("DIFFERENT " + row.group + "/" + row.name + ": " + row.difference);
  }
  return different;
}

/*
 * Checks the originals and every folder of obfuscated programs, and exits with
 * 1 on any difference, on an original that fails or prints something else the
 * second time, and on a folder that holds none of the programs.
 */
async function main() {
  const given = ["packguard", "original", "obfuscated", "out"].map((name) => option(name));
  if (given.some((value) => !value)) {
    console.error("usage: node check_behaviour.js --packguard <binary> --original <folder> --obfuscated <folder>"
      + " --out <folder> [--jobs n]");
    process.exit(2);
  }
  const [packguard, original, obfuscated, out] = given.map((value) => path.resolve(value));
  const settings = { packguard, out };
  const jobs = Math.max(1, Number(option("jobs", "3")) || 1);
  const names = fs.readdirSync(original).filter((name) => name.endsWith(".js")).sort();
  const folders = fs.readdirSync(obfuscated, { withFileTypes: true })
    .filter((entry) => entry.isDirectory()).map((entry) => entry.name).sort();
  if (names.length === 0 || folders.length === 0) {
    console.error("no programs or no obfuscated folders");
    process.exit(2);
  }
  const groups = ["original", ...folders];
  for (const group of groups) fs.mkdirSync(path.join(out, group), { recursive: true });
  const expected = new Map();
  const unstable = [];
  await inParallel(names, jobs, async (name) => {
    const file = path.join(original, name);
    expected.set(name, await execute(settings, file));
    const again = difference(expected.get(name), await execute(settings, file));
    if (again) unstable.push(name + ": " + again);
    if (expected.get(name).status !== 0) unstable.push(name + ": status " + expected.get(name).status);
  });
  const work = names.map((name) => ({ group: "original", name, file: path.join(original, name) }));
  const missing = [];
  for (const group of folders) {
    for (const name of names) {
      const file = path.join(obfuscated, group, name);
      if (fs.existsSync(file)) work.push({ group, name, file });
      else missing.push({ group, name });
    }
  }
  const rows = await inParallel(work, jobs, (item) =>
    checkFile(settings, item.group, item.name, item.file, expected.get(item.name)));
  const different = report(rows, groups, missing);
  const empty = folders.filter((group) => !work.some((item) => item.group === group));
  for (const line of unstable.sort()) console.log("BAD ORIGINAL " + line);
  for (const group of empty) console.log("NOTHING CHECKED in " + group);
  fs.writeFileSync(path.join(out, "report.json"), JSON.stringify({ rows, missing, unstable, empty }, null, 1) + "\n");
  console.log(different + " of " + rows.length + " cleaned files behave differently");
  process.exitCode = different > 0 || unstable.length > 0 || empty.length > 0 ? 1 : 0;
}

if (require.main === module) {
  main().catch((e) => {
    console.error(e);
    process.exit(2);
  });
} else {
  hideErrorPlaces();
}

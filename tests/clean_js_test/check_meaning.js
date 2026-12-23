"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const util = require("util");
const vm = require("vm");
const { execFile } = require("child_process");
const cases = [...require("./meaning_cases.js"), ...require("./hiding_cases.js")];

const RUN_LIMIT_MS = 500;
const CLEAN_LIMIT_MS = 10000;

/* Returns the value of --name in argv, or fallback when it is not given. */
function option(name, fallback) {
  const at = process.argv.indexOf("--" + name);
  return at < 0 ? fallback : process.argv[at + 1];
}

/*
 * Runs code in a fresh context and returns a text of what it logged and of the
 * error that ended it. Functions are all alike, since cleaning changes their text.
 */
function record(code) {
  const lines = [];
  const show = (value) => typeof value === "function" ? "[fn]" : util.inspect(value, { depth: 4, breakLength: Infinity });
  const log = (...values) => {
    lines.push(values.map(show).join(", "));
    return values[0];
  };
  try {
    vm.runInNewContext(code, { log, console: { log } }, { timeout: RUN_LIMIT_MS });
  } catch (e) {
    lines.push("THROW " + (e && e.name));
  }
  return lines.join("\n");
}

/* Runs "packguard clean" on file and resolves with what it printed and how it ended. */
function clean(packguard, file) {
  const settings = { encoding: "utf8", timeout: CLEAN_LIMIT_MS, maxBuffer: 16 * 1024 * 1024, killSignal: "SIGKILL" };
  return new Promise((resolve) => {
    execFile(packguard, ["clean", file], settings, (error, stdout, stderr) => {
      resolve({ stdout, stderr, status: error ? String(error.code ?? error.signal) : "" });
    });
  });
}

/*
 * Cleans one case in folder and returns its name, both texts, both records and
 * why it failed, or an empty reason. The word PAYLOAD must never be lost.
 */
async function checkCase(packguard, folder, name, source) {
  const file = path.join(folder, name + ".js");
  fs.writeFileSync(file, source);
  const result = await clean(packguard, file);
  let failure = "";
  if (result.status !== "") failure = "packguard failed (" + result.status + "): " + result.stderr.trim();
  else if (result.stderr.includes("the result did not parse")) failure = "the result did not parse";
  const before = record(source);
  const after = failure ? "" : record(result.stdout);
  if (!failure && before !== after) failure = "behaves differently";
  if (!failure && source.includes("PAYLOAD") && !result.stdout.includes("PAYLOAD")) failure = "hides PAYLOAD";
  return { name, source, cleaned: result.stdout, before, after, failure };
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

/* Checks every case and exits with 1 when one behaves differently or cannot be cleaned. */
async function main() {
  const given = option("packguard");
  if (!given) {
    console.error("usage: node check_meaning.js --packguard <binary> [--jobs n]");
    process.exit(2);
  }
  const packguard = path.resolve(given);
  const jobs = Math.max(1, Number(option("jobs", "3")) || 1);
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "check_meaning-"));
  let rows;
  try {
    rows = await inParallel(cases, jobs, ([name, source]) => checkCase(packguard, folder, name, source));
  } finally {
    fs.rmSync(folder, { recursive: true, force: true });
  }
  const bad = rows.filter((row) => row.failure);
  for (const row of bad) {
    console.log("DIFFERENT " + row.name + ": " + row.failure);
    console.log("source:\n" + row.source + "\ncleaned:\n" + row.cleaned);
    console.log("original record:\n" + row.before + "\ncleaned record:\n" + row.after + "\n");
  }
  const changed = rows.filter((row) => row.cleaned !== row.source).length;
  console.log(bad.length + " of " + rows.length + " cases behave differently, " + changed + " were changed");
  process.exitCode = bad.length > 0 ? 1 : 0;
}

main().catch((e) => {
  console.error(e);
  process.exit(2);
});

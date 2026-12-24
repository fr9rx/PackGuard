"use strict";

const fs = require("fs");
const path = require("path");
const { Worker, isMainThread, parentPort, workerData } = require("worker_threads");

const VARIANTS = [
  { name: "original" },
  { name: "v5.12.2-default", version: "5.12.2", options: {} },
  { name: "v2.19.1-default", version: "2.19.1", options: {} },
  { name: "v5.12.2-base64-flat", version: "5.12.2",
    options: { stringArrayEncoding: ["base64"], controlFlowFlattening: true } },
];
const HIGH = { name: "v5.12.2-high", version: "5.12.2", options: { optionsPreset: "high-obfuscation" } };
const JS_NAME = /\.(js|cjs|mjs)$/;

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

/* Returns a generator of numbers in [0, 1) from a 32-bit seed (mulberry32). */
function seeded(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/* Returns a copy of list in an order drawn with random. */
function shuffled(list, random) {
  const out = list.slice();
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1));
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

/* Returns why a tool failed, in one line without anything quoted, so that no package code reaches the manifest. */
function failure(e) {
  const line = String((e && e.message) || e).split("\n")[0].replace(/(['"`]).*?\1/g, "?").replace(/['"`].*$/, "?");
  return ((e && e.name) || "Error") + ": " + line.slice(0, 80);
}

/* Returns the folder of one version of the obfuscator below the tools folder. */
function toolFolder(tools, version) {
  return path.join(tools, "v" + version, "node_modules", "javascript-obfuscator");
}

/* Returns source as one variant writes it. The code is parsed and printed, never run. */
function rewrite(obfuscators, variant, source) {
  if (!variant.version) return source;
  const options = { ...variant.options, seed: 1 };
  return obfuscators[variant.version].obfuscate(source, options).getObfuscatedCode();
}

/*
 * Rewrites one package below its input folder and writes each of the job's
 * variants to <out>/<side>-<variant>/<package>/. Nothing is written unless
 * every variant handles every file and leaves code in it.
 */
function rewritePackage(obfuscators, job) {
  const outputs = [];
  for (const file of jsFiles(job.dir)) {
    const source = fs.readFileSync(path.join(job.dir, file), "utf8");
    if (source.trim() === "") continue;
    for (const variant of job.variants) {
      const code = rewrite(obfuscators, variant, source);
      if (!code) throw new Error(variant.name + " left a file empty");
      outputs.push([variant.name, file, code]);
    }
  }
  for (const [variant, file, code] of outputs) {
    const target = path.join(job.out, job.side + "-" + variant, job.name, file);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, code);
  }
}

/* Worker thread: loads every version of the obfuscator once, then rewrites the packages it is sent. */
function runWorker() {
  const obfuscators = {};
  for (const version of workerData.versions) obfuscators[version] = require(toolFolder(workerData.tools, version));
  parentPort.on("message", (job) => {
    try {
      rewritePackage(obfuscators, job);
      parentPort.postMessage({ ok: true });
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

/*
 * Rewrites the packages names of folder, in that order and in parallel, until
 * want of them worked with all variants. Returns the chosen names and the
 * failures met on the way; what was written for any other package is removed.
 */
async function rewriteUntil(side, folder, names, variants, want, settings) {
  const data = { tools: settings.tools, versions: settings.versions };
  const answers = [];
  let next = 0;
  const done = () => answers.filter((a) => a && a.ok).length >= want;
  const slots = Array.from({ length: settings.jobs }, () => ({ worker: null }));
  await Promise.all(slots.map(async (slot) => {
    while (next < names.length && !done()) {
      const at = next++;
      const job = { side, name: names[at], dir: path.join(folder, names[at]), out: settings.out, variants };
      answers[at] = await runJob(slot, job, data, settings.limitMs);
    }
    if (slot.worker) await slot.worker.terminate();
  }));
  const chosen = [];
  const failed = [];
  answers.forEach((a, at) => {
    if (a.ok && chosen.length < want) {
      chosen.push(names[at]);
      return;
    }
    if (!a.ok) failed.push({ package: names[at], error: a.error });
    for (const v of variants) {
      fs.rmSync(path.join(settings.out, side + "-" + v.name, names[at]), { recursive: true, force: true });
    }
  });
  return { chosen, failed };
}

/*
 * Draws one side's packages from folder: of those that fit the size limits and
 * that the earlier manifest neither chose nor failed on, in a seeded order. The
 * first high chosen packages also get the high preset.
 */
async function rewriteSide(side, folder, used, settings) {
  const fits = (name) => {
    const dir = path.join(folder, name);
    const bytes = jsFiles(dir).reduce((sum, file) => sum + fs.statSync(path.join(dir, file)).size, 0);
    return bytes >= settings.minBytes && bytes <= settings.maxBytes;
  };
  const fitting = fs.readdirSync(folder).sort().filter(fits);
  const left = fitting.filter((name) => !used.has(name));
  const order = shuffled(left, seeded(settings.seed));
  const main = await rewriteUntil(side, folder, order, VARIANTS, settings.want, settings);
  const high = await rewriteUntil(side, folder, main.chosen, [HIGH], settings.high, settings);
  return { fitting: fitting.length, skipped: fitting.length - left.length, left: left.length,
    chosen: main.chosen, failed: main.failed, high: high.chosen, high_failed: high.failed };
}

/* Returns the packages of one side that the manifest at file chose or failed on. */
function usedPackages(file, side) {
  if (!file) return new Set();
  const earlier = JSON.parse(fs.readFileSync(file, "utf8"))[side];
  return new Set([...earlier.chosen, ...earlier.failed.map((f) => f.package)]);
}

/* Rewrites the malware and the benign sample and writes manifest.json next to the results. */
async function main() {
  const settings = {
    tools: path.resolve(option("tools", "tools")),
    out: path.resolve(option("out", "realtools/targets")),
    want: Number(option("count", "200")),
    high: Number(option("high-count", "100")),
    seed: Number(option("seed", "1")),
    jobs: Number(option("jobs", "2")),
    minBytes: Number(option("min-bytes", "512")),
    maxBytes: Number(option("max-bytes", "65536")),
    limitMs: 1000 * Number(option("limit", "60")),
    versions: [...new Set([...VARIANTS, HIGH].map((v) => v.version).filter(Boolean))],
  };
  const skip = option("skip-manifest");
  if (!skip) throw new Error("--skip-manifest <v13 manifest.json> is needed");
  if (fs.existsSync(settings.out)) throw new Error(settings.out + " exists; not writing into an earlier run");
  const versions = {};
  for (const version of settings.versions) {
    const file = path.join(toolFolder(settings.tools, version), "package.json");
    versions[version] = JSON.parse(fs.readFileSync(file, "utf8")).version;
  }
  const manifest = {
    settings: { want: settings.want, high: settings.high, seed: settings.seed, jobs: settings.jobs,
      minBytes: settings.minBytes, maxBytes: settings.maxBytes, limitMs: settings.limitMs },
    versions,
    variants: [...VARIANTS, HIGH],
  };
  const used = { malware: usedPackages(skip, "malware"), benign: usedPackages(skip, "benign") };
  fs.mkdirSync(settings.out, { recursive: true });
  for (const side of ["malware", "benign"]) {
    const result = await rewriteSide(side, path.resolve(option(side)), used[side], settings);
    manifest[side] = result;
    console.log(side + ": " + result.fitting + " fit, " + result.skipped + " used before, " + result.chosen.length +
      " packages, " + result.failed.length + " failed, high preset on " + result.high.length + " (" +
      result.high_failed.length + " failed)");
  }
  fs.writeFileSync(path.join(settings.out, "..", "manifest.json"), JSON.stringify(manifest, null, 1) + "\n");
}

if (isMainThread) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
} else {
  runWorker();
}

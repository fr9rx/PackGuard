"use strict";

const fs = require("fs");
const path = require("path");
const { Worker, isMainThread, parentPort, workerData } = require("worker_threads");

const VARIANTS = ["original", "terser", "esbuild", "obfuscator", "obfuscator-high"];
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

/* Returns source rewritten by every tool, one entry per variant. The code is parsed and printed, never run. */
async function rewrite(tools, source) {
  const obfuscate = (options) => tools.obfuscator.obfuscate(source, { ...options, seed: 1 }).getObfuscatedCode();
  return {
    original: source,
    terser: (await tools.terser.minify(source, { compress: {}, mangle: {} })).code,
    esbuild: (await tools.esbuild.transform(source, { minify: true, loader: "js", logLevel: "silent" })).code,
    obfuscator: obfuscate({}),
    "obfuscator-high": obfuscate({ optionsPreset: "high-obfuscation" }),
  };
}

/*
 * Rewrites one package below its input folder and writes each variant to
 * <out>/<side>-<variant>/<package>/. Nothing is written unless every tool
 * handles every file and leaves code in it.
 */
async function rewritePackage(tools, job) {
  const outputs = [];
  for (const file of jsFiles(job.dir)) {
    const source = fs.readFileSync(path.join(job.dir, file), "utf8");
    if (source.trim() === "") continue;
    const results = await rewrite(tools, source);
    for (const variant of VARIANTS) {
      if (!results[variant]) throw new Error(variant + " left " + file + " empty");
      outputs.push([variant, file, results[variant]]);
    }
  }
  for (const [variant, file, code] of outputs) {
    const target = path.join(job.out, job.side + "-" + variant, job.name, file);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, code);
  }
}

/* Worker thread: loads the tools once, then rewrites the packages it is sent. */
function runWorker() {
  const load = (name) => require(path.join(workerData.tools, "node_modules", name));
  const tools = { terser: load("terser"), esbuild: load("esbuild"), obfuscator: load("javascript-obfuscator") };
  parentPort.on("message", async (job) => {
    try {
      await rewritePackage(tools, job);
      parentPort.postMessage({ ok: true });
    } catch (e) {
      parentPort.postMessage({ ok: false, error: String(e && e.message).slice(0, 200) });
    }
  });
}

/* Runs job on slot's worker and resolves with its answer; a worker over the time limit is stopped and replaced. */
function runJob(slot, job, tools, limitMs) {
  if (!slot.worker) slot.worker = new Worker(__filename, { workerData: { tools } });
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
    const onError = (e) => finish({ ok: false, error: String(e.message).slice(0, 200) }, true);
    const timer = setTimeout(() => finish({ ok: false, error: "time limit" }, true), limitMs);
    worker.on("message", onMessage);
    worker.on("error", onError);
    worker.postMessage(job);
  });
}

/*
 * Rewrites packages of folder in a seeded order until want of them worked
 * with every tool. Returns the chosen names, the failures met on the way and
 * how many packages fit the size limits.
 */
async function rewriteSide(side, folder, settings) {
  const fits = (name) => {
    const dir = path.join(folder, name);
    const bytes = jsFiles(dir).reduce((sum, file) => sum + fs.statSync(path.join(dir, file)).size, 0);
    return bytes >= settings.minBytes && bytes <= settings.maxBytes;
  };
  const names = fs.readdirSync(folder).sort().filter(fits);
  const order = shuffled(names, seeded(settings.seed));
  const answers = [];
  let next = 0;
  const done = () => answers.filter((a) => a && a.ok).length >= settings.want;
  const slots = Array.from({ length: settings.jobs }, () => ({ worker: null }));
  await Promise.all(slots.map(async (slot) => {
    while (next < order.length && !done()) {
      const at = next++;
      const job = { side, name: order[at], dir: path.join(folder, order[at]), out: settings.out };
      answers[at] = await runJob(slot, job, settings.tools, settings.limitMs);
    }
    if (slot.worker) await slot.worker.terminate();
  }));
  const chosen = [];
  const failed = [];
  answers.forEach((a, at) => {
    if (a.ok && chosen.length < settings.want) {
      chosen.push(order[at]);
      return;
    }
    if (!a.ok) failed.push({ package: order[at], error: a.error });
    for (const v of VARIANTS) {
      fs.rmSync(path.join(settings.out, side + "-" + v, order[at]), { recursive: true, force: true });
    }
  });
  return { fitting: names.length, chosen, failed };
}

/* Rewrites the malware and the benign sample and writes manifest.json next to the results. */
async function main() {
  const settings = {
    tools: path.resolve(option("tools", "tools")),
    out: path.resolve(option("out", "realtools/targets")),
    want: Number(option("count", "200")),
    seed: Number(option("seed", "1")),
    jobs: Number(option("jobs", "2")),
    minBytes: Number(option("min-bytes", "512")),
    maxBytes: Number(option("max-bytes", "65536")),
    limitMs: 1000 * Number(option("limit", "60")),
  };
  if (fs.existsSync(settings.out)) throw new Error(settings.out + " exists; not writing into an earlier run");
  fs.mkdirSync(settings.out, { recursive: true });
  const manifest = { settings: { ...settings, tools: undefined, out: undefined }, variants: VARIANTS };
  for (const side of ["malware", "benign"]) {
    manifest[side] = await rewriteSide(side, path.resolve(option(side)), settings);
    console.log(side + ": " + manifest[side].chosen.length + " packages, " + manifest[side].failed.length + " failed");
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

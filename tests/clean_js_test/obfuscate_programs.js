"use strict";

const fs = require("fs");
const os = require("os");
const path = require("path");
const { Worker, isMainThread, parentPort, workerData } = require("worker_threads");

const VERSIONS = ["v5.12.2", "v4.1.1", "v2.19.1", "v2.18.1"];
const SETTINGS = {
  default: {},
  base64: { stringArrayEncoding: ["base64"] },
  rc4: { stringArrayEncoding: ["rc4"] },
  flat: { controlFlowFlattening: true, controlFlowFlatteningThreshold: 1 },
};
const SEED = 1;

/* Returns the value of --name in argv, or fallback when it is not given. */
function option(name, fallback) {
  const at = process.argv.indexOf("--" + name);
  return at < 0 ? fallback : process.argv[at + 1];
}

/* Obfuscates one program with one version and setting and writes it; a failure leaves no output file. */
function obfuscate(loaded, job) {
  fs.rmSync(job.target, { force: true });
  if (!loaded[job.version]) {
    loaded[job.version] = require(path.join(workerData.tools, job.version, "node_modules", "javascript-obfuscator"));
  }
  const source = fs.readFileSync(job.source, "utf8");
  const options = { ...SETTINGS[job.setting], seed: SEED };
  const code = loaded[job.version].obfuscate(source, options).getObfuscatedCode();
  if (!code) throw new Error("empty output");
  fs.writeFileSync(job.target, code);
}

/* Worker thread: keeps every version it has loaded and answers one message per job. */
function runWorker() {
  const loaded = {};
  parentPort.on("message", (job) => {
    try {
      obfuscate(loaded, job);
      parentPort.postMessage(null);
    } catch (e) {
      parentPort.postMessage(String(e && e.message).split("\n")[0].slice(0, 200));
    }
  });
}

/* Sends jobs one by one to a worker of its own until none is left, and notes those that failed. */
function drain(queue, tools, failed) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(__filename, { workerData: { tools } });
    let job = null;
    const next = () => {
      job = queue.shift();
      if (job) worker.postMessage(job);
      else worker.terminate().then(resolve);
    };
    worker.on("message", (error) => {
      if (error !== null) {
        failed.push({ version: job.version, setting: job.setting, program: path.basename(job.source), error });
      }
      next();
    });
    worker.on("error", reject);
    next();
  });
}

/* Returns one job per version, setting and program, and makes the output folders. */
function listJobs(programs, out) {
  const names = fs.readdirSync(programs).filter((name) => name.endsWith(".js")).sort();
  const jobs = [];
  for (const version of VERSIONS) {
    for (const setting of Object.keys(SETTINGS)) {
      const folder = path.join(out, version + "-" + setting);
      fs.mkdirSync(folder, { recursive: true });
      for (const name of names) {
        jobs.push({ version, setting, source: path.join(programs, name), target: path.join(folder, name) });
      }
    }
  }
  return jobs;
}

/* Obfuscates every program with every version and setting, and lists what a version could not handle. */
async function main() {
  const tools = option("tools");
  const out = option("out");
  if (!tools || !out) {
    console.error("usage: node obfuscate_programs.js --tools <folder> --out <folder> [--jobs n] [--programs <folder>]");
    process.exit(2);
  }
  for (const version of VERSIONS) {
    const module_ = path.join(tools, version, "node_modules", "javascript-obfuscator");
    if (!fs.existsSync(module_)) {
      console.error("no javascript-obfuscator in " + module_);
      process.exit(2);
    }
  }
  const programs = path.resolve(option("programs", path.join(__dirname, "programs")));
  const queue = listJobs(programs, path.resolve(out));
  const total = queue.length;
  const jobs = Math.max(1, Number(option("jobs", String(Math.min(os.cpus().length, 3)))) || 1);
  const failed = [];
  const slots = Array.from({ length: jobs }, () => drain(queue, path.resolve(tools), failed));
  await Promise.all(slots);
  const key = (f) => f.version + "-" + f.setting + "/" + f.program;
  failed.sort((a, b) => key(a).localeCompare(key(b)));
  fs.writeFileSync(path.join(path.resolve(out), "failed.json"), JSON.stringify(failed, null, 1) + "\n");
  for (const f of failed) console.log("failed " + key(f) + ": " + f.error);
  console.log(total - failed.length + " of " + total + " files written, " + failed.length + " failed");
}

if (isMainThread) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
} else {
  runWorker();
}

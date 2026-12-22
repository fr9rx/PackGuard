#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { promisify } = require('util');

const readdir = promisify(fs.readdir);

async function walk(dir, out = []) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) await walk(full, out);
    else out.push(full);
  }
  return out;
}

if (!process.argv[2]) {
  console.error('usage: walk <dir>');
  return;
}

walk(process.argv[2])
  .then((files) => files.filter((f) => f.endsWith('.js')))
  .then((files) => console.log(files.join('\n')))
  .catch((err) => {
    process.exitCode = 1;
    console.error(err && err.message || err);
  });

import fs from 'node:fs/promises';
import * as path from 'node:path';
import config, { defaults as base, "odd name" as odd } from './config.js';
import data from './data.json' with { type: 'json' };
import './side-effect.js';

export * from './util.js';
export * as helpers from './helpers.js';
export { base as "default values", odd };

const here = new URL('.', import.meta.url);
const settings = { ...base, ...config, ...data };

export async function load(name) {
  const file = path.join(here.pathname, `${name}.json`);
  try {
    return JSON.parse(await fs.readFile(file, 'utf8'));
  } catch {
    return (await import('./fallback.js', { with: {} })).default;
  }
}

await load(settings.name ||= 'main');
export let ready = true, attempts = 0;

'use strict';

const ACCENTS = { 'à': 'a', 'á': 'a', 'ä': 'a', 'é': 'e', 'è': 'e', 'ö': 'o', 'ü': 'u', 'ß': 'ss' };

function stripAccents(text) {
  let out = '';
  for (const ch of text) {
    out += ACCENTS[ch] !== undefined ? ACCENTS[ch] : ch;
  }
  return out;
}

function slugify(text, separator) {
  const sep = separator || '-';
  return stripAccents(String(text).toLowerCase())
    .replace(/[^a-z0-9]+/g, sep)
    .replace(new RegExp('^' + sep + '+|' + sep + '+$', 'g'), '');
}

function uniqueSlug(text, taken) {
  const base = slugify(text);
  let slug = base;
  let n = 2;
  while (taken.has(slug)) {
    slug = base + '-' + n;
    n += 1;
  }
  taken.add(slug);
  return slug;
}

module.exports = { stripAccents, slugify, uniqueSlug };

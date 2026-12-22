'use strict';

const STOP_WORDS = new Set(['a', 'an', 'and', 'the', 'of', 'to', 'in', 'is', 'it', 'on']);

function tokenize(text) {
  return String(text)
    .toLowerCase()
    .split(/[^a-z']+/)
    .filter(word => word.length > 0);
}

function wordCounts(text) {
  const counts = new Map();
  for (const word of tokenize(text)) {
    if (STOP_WORDS.has(word)) continue;
    counts.set(word, (counts.get(word) || 0) + 1);
  }
  return counts;
}

function topWords(text, limit) {
  return Array.from(wordCounts(text).entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit || 10)
    .map(([word, count]) => ({ word, count }));
}

function readingMinutes(text, wordsPerMinute) {
  const words = tokenize(text).length;
  return Math.max(1, Math.ceil(words / (wordsPerMinute || 220)));
}

function headline(text) {
  const first = String(text).split(/[.!?]/)[0].trim();
  return first.length > 60 ? first.slice(0, 57) + '...' : first;
}

module.exports = { tokenize, wordCounts, topWords, readingMinutes, headline };

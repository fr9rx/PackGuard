'use strict';

const MONTHS = ['January', 'February', 'March', 'April', 'May', 'June', 'July',
  'August', 'September', 'October', 'November', 'December'];

function isLeapYear(year) {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year, month) {
  if (month === 1) {
    return isLeapYear(year) ? 29 : 28;
  }
  return [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month];
}

function dayOfYear(date) {
  let total = date.getDate();
  for (let m = 0; m < date.getMonth(); m++) {
    total += daysInMonth(date.getFullYear(), m);
  }
  return total;
}

function weekNumber(date) {
  const start = new Date(date.getFullYear(), 0, 1);
  const offset = (start.getDay() + 6) % 7;
  return Math.floor((dayOfYear(date) + offset - 1) / 7) + 1;
}

function monthGrid(year, month) {
  const first = (new Date(year, month, 1).getDay() + 6) % 7;
  const cells = [];
  for (let i = 0; i < first; i++) cells.push(null);
  for (let d = 1; d <= daysInMonth(year, month); d++) cells.push(d);
  const rows = [];
  for (let i = 0; i < cells.length; i += 7) rows.push(cells.slice(i, i + 7));
  return { title: MONTHS[month] + ' ' + year, rows: rows };
}

module.exports = { isLeapYear, daysInMonth, dayOfYear, weekNumber, monthGrid };

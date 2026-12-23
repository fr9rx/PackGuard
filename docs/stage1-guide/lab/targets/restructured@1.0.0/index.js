"use strict";
var R = {standard: .2, reduced: .05, zero: 0}, L = t => {
  var e = Number(t["price"]), r = Number(t["quantity"]);
  if (!Number["isFinite"](e) || !Number["isFinite"](r)) throw new Error("invalid line: " + JSON["stringify"](t));
  return Math.round(e * r * 100) / 100
}, T = t => {
  var e = void 0 !== R[t.band] ? R[t.band] : R["standard"];
  return Math.round(L(t) * e * 100) / 100
}, S = t => {
  var e = 0, r = 0;
  for (var n of t["items"]) e += L(n), r += T(n);
  return e = Math.round(100 * e) / 100, r = Math.round(100 * r) / 100, {
    customer: t.customer, lines: t.items["length"], net: e, tax: r, gross: Math.round((e + r) * 100) / 100
  }
}, F = (t, e) => e + " " + t["toFixed"](2).replace(/\B(?=(\d{3})+(?!\d))/g, ","), P = (t, e) => {
  var r = S(t);
  return console["log"]("Invoice for " + r.customer + " (" + r.lines + " lines)"), console["log"]("  net   " + F(r.net, e)), console["log"]("  tax   " + F(r.tax, e)), console["log"]("  gross " + F(r.gross, e)), r
};
module["exports"] = {lineTotal: L, taxFor: T, summarise: S, formatMoney: F, printSummary: P};

'use strict';

const TAX_RATES = { standard: 0.2, reduced: 0.05, zero: 0 };

function lineTotal(item) {
  const price = Number(item.price);
  const quantity = Number(item.quantity);
  if (!Number.isFinite(price) || !Number.isFinite(quantity)) {
    throw new Error('invalid line: ' + JSON.stringify(item));
  }
  return Math.round(price * quantity * 100) / 100;
}

function taxFor(item) {
  const rate = TAX_RATES[item.band] !== undefined ? TAX_RATES[item.band] : TAX_RATES.standard;
  return Math.round(lineTotal(item) * rate * 100) / 100;
}

function summarise(invoice) {
  let net = 0;
  let tax = 0;
  for (const item of invoice.items) {
    net += lineTotal(item);
    tax += taxFor(item);
  }
  net = Math.round(net * 100) / 100;
  tax = Math.round(tax * 100) / 100;
  return {
    customer: invoice.customer,
    lines: invoice.items.length,
    net: net,
    tax: tax,
    gross: Math.round((net + tax) * 100) / 100
  };
}

function formatMoney(value, currency) {
  return currency + ' ' + value.toFixed(2).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
}

function printSummary(invoice, currency) {
  const s = summarise(invoice);
  console.log('Invoice for ' + s.customer + ' (' + s.lines + ' lines)');
  console.log('  net   ' + formatMoney(s.net, currency));
  console.log('  tax   ' + formatMoney(s.tax, currency));
  console.log('  gross ' + formatMoney(s.gross, currency));
  return s;
}

module.exports = { lineTotal, taxFor, summarise, formatMoney, printSummary };

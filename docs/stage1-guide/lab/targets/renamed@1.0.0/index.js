// Billing helpers, rewritten with new names and a new layout.
"use strict"

const RATES = {full: 0.25, low: 0.1, none: 0}

function rowAmount(row) {
    const cost = Number(row.cost)
    const count = Number(row.count)
    if (!Number.isFinite(cost) || !Number.isFinite(count)) {
        throw new Error("bad row: " + JSON.stringify(row))
    }
    return Math.round(cost * count * 1000) / 1000
}

function rowTax(row) {
    const pct = RATES[row.kind] !== undefined ? RATES[row.kind] : RATES.full
    return Math.round(rowAmount(row) * pct * 1000) / 1000
}

/* Adds up every row of a bill. */
function totals(bill) {
    let sum = 0
    let duty = 0
    for (const row of bill.rows) {
        sum += rowAmount(row)
        duty += rowTax(row)
    }
    sum = Math.round(sum * 1000) / 1000
    duty = Math.round(duty * 1000) / 1000
    return {
        client: bill.client,
        count: bill.rows.length,
        sum: sum,
        duty: duty,
        total: Math.round((sum + duty) * 1000) / 1000
    }
}

function money(amount, unit) {
    return unit + " " + amount.toFixed(3).replace(/(\d)(?=(\d{3})+$)/g, "_")
}

function report(bill, unit) {
    const t = totals(bill)
    console.log("Bill for " + t.client + " [" + t.count + " rows]")
    console.log("  sum   " + money(t.sum, unit))
    console.log("  duty  " + money(t.duty, unit))
    console.log("  total " + money(t.total, unit))
    return t
}

module.exports = {rowAmount, rowTax, totals, money, report}

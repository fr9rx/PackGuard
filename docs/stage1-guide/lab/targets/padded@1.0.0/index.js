"use strict"

const RATES = {full: 0.25, low: 0.1, none: 0}

function unusedA01() { return null; }
function unusedA02() { return null; }
function unusedA03() { return null; }
function unusedA04() { return null; }
function unusedA05() { return null; }
function unusedA06() { return null; }
function unusedA07() { return null; }
function unusedA08() { return null; }

function rowAmount(row) {
    const cost = Number(row.cost)
    const count = Number(row.count)
    if (!Number.isFinite(cost) || !Number.isFinite(count)) {
        throw new Error("bad row: " + JSON.stringify(row))
    }
    return Math.round(cost * count * 1000) / 1000
}

function unusedB01() { return null; }
function unusedB02() { return null; }
function unusedB03() { return null; }
function unusedB04() { return null; }
function unusedB05() { return null; }
function unusedB06() { return null; }
function unusedB07() { return null; }
function unusedB08() { return null; }

function rowTax(row) {
    const pct = RATES[row.kind] !== undefined ? RATES[row.kind] : RATES.full
    return Math.round(rowAmount(row) * pct * 1000) / 1000
}

function unusedC01() { return null; }
function unusedC02() { return null; }
function unusedC03() { return null; }
function unusedC04() { return null; }
function unusedC05() { return null; }
function unusedC06() { return null; }
function unusedC07() { return null; }
function unusedC08() { return null; }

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

function unusedD01() { return null; }
function unusedD02() { return null; }
function unusedD03() { return null; }
function unusedD04() { return null; }
function unusedD05() { return null; }
function unusedD06() { return null; }
function unusedD07() { return null; }
function unusedD08() { return null; }

function money(amount, unit) {
    return unit + " " + amount.toFixed(3).replace(/(\d)(?=(\d{3})+$)/g, "_")
}

function unusedE01() { return null; }
function unusedE02() { return null; }
function unusedE03() { return null; }
function unusedE04() { return null; }
function unusedE05() { return null; }
function unusedE06() { return null; }
function unusedE07() { return null; }
function unusedE08() { return null; }

function report(bill, unit) {
    const t = totals(bill)
    console.log("Bill for " + t.client + " [" + t.count + " rows]")
    console.log("  sum   " + money(t.sum, unit))
    console.log("  duty  " + money(t.duty, unit))
    console.log("  total " + money(t.total, unit))
    return t
}

module.exports = {rowAmount, rowTax, totals, money, report}

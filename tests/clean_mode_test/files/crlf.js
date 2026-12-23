function toFahrenheit(celsius) {
    return celsius * 9 / 5 + 32;
}

function toCelsius(fahrenheit) {
    return (fahrenheit - 32) * 5 / 9;
}

const table = [];
for (let degrees = -40; degrees <= 100; degrees += 20) {
    table.push({ celsius: degrees, fahrenheit: toFahrenheit(degrees), back: toCelsius(toFahrenheit(degrees)) });
}
console.table(table);
module.exports = { toFahrenheit, toCelsius };

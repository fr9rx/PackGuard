function parseLine(line) {
    const match = /^([a-z]+)=(.*)$/.exec(line);
    if (!match) {
        return null;
    }
    return { key: match[1], value: match[2] };
}

function parseFile(text) {
    const result = {};
    for (const line of text.split(/\r?\n/)) {
        const pair = parseLine(line.trim());
        if (pair !== null) {
            result[pair.key] = pair.value;
        }
    }
    return result;
}

module.exports = parseFile;

const config = {
    'first name': 'Ada',
    'last-name': 'Lovelace',
    'born': 1815,
    'class': 'maths',
    'default': true,
    '42': 'answer',
    'with.dot': 'd',
    valid_id: 'v',
    '__proto__x': 'p'
};
console.log(config['first name'] + ' ' + config['last-name']);
console.log(config['born'] + 1, config.born - 1);
console.log(config['class'], config.class, config['default']);
console.log(config[42], config['4' + '2'], config['with.dot']);
console.log(config['valid_id'], config['__proto__x']);
console.log(Object.keys(config).join('|'));
console.log('born' in config, 'died' in config);
config['new key'] = 'n';
config['born'] += 100;
console.log(config['born'], config['new key']);
delete config['new key'];
console.log(Object.keys(config).length, config['new key']);
console.log(JSON.stringify(config));
const nested = { 'a': { 'b': { 'c d': [10, 20, 30] } } };
console.log(nested['a']['b']['c d'][1], nested.a['b']['c d']['length']);
console.log([1, 2, 3]['map']((x) => x * 2)['join'](','));
console.log('abc'['toUpperCase'](), (255)['toString'](16), 1.5['toFixed'](2));

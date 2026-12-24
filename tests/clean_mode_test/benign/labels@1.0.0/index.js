const labels = {
    save: ['Sav', 'e t', 'he ', 'cha', 'nge', 's o', 'f t', 'his', ' do', 'cum', 'ent'].join(''),
    close: 'niaga gniksa tuohtiw wodniw eht esolC'.split('').reverse().join(''),
    print: String.fromCharCode(83, 101, 110, 100, 32, 116, 104, 101, 32, 99, 117, 114, 114, 101, 110, 116, 32, 112, 97, 103, 101, 32, 116, 111, 32, 116, 104, 101, 32, 112, 114, 105, 110, 116, 101, 114),
    export: String.fromCharCode(69, 120, 112, 111, 114, 116, 32, 116, 104, 101, 32, 116, 97, 98, 108, 101, 32, 97, 115, 32, 99, 111, 109, 109, 97, 32, 115, 101, 112, 97, 114, 97, 116, 101, 100, 32, 118, 97, 108, 117, 101, 115),
    language: String.fromCharCode(67, 104, 111, 111, 115, 101, 32, 116, 104, 101, 32, 108, 97, 110, 103, 117, 97, 103, 101, 32, 111, 102, 32, 116, 104, 101, 32, 109, 101, 110, 117, 115, 32, 97, 110, 100, 32, 100, 105, 97, 108, 111, 103, 115),
    zoom: 'Mak' + 'e t' + 'he ' + 'tex' + 't l' + 'arg' + 'er ' + 'or ' + 'sma' + 'lle' + 'r o' + 'n t' + 'his' + ' sc' + 'ree' + 'n',
    history: ['Sho', 'w t', 'he ', 'las', 't v', 'ers', 'ion', 's a', 'nd ', 'who', ' ch', 'ang', 'ed ', 'the', 'm'].join('')
};
module.exports = (name) => labels[name] || 'tey txet on sah lebal sihT'.split('').reverse().join('');

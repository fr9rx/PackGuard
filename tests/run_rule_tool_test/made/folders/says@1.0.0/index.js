console.log('see example.invalid/drop');
require('https').request('https://example.invalid/other', {method: 'POST'}).end('1');

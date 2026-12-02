// M10 census (#580): local npm package, V8 hot loop, worker, HTTP and fs.watch.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const { once } = require('node:events');
const { Worker } = require('node:worker_threads');
// Generous watchdog (not a tight timing ceiling; CLAUDE.md "Tests on a busy host").
const timeout = setTimeout(() => { throw new Error('runtime workload timed out'); }, 600000);
async function main() {
    assert.equal(require('census-local'), 42);
    // () -> i32, exported answer returns 42.
    const { instance } = await WebAssembly.instantiate(new Uint8Array([
        0,97,115,109,1,0,0,0,1,5,1,96,0,1,127,3,2,1,0,
        7,10,1,6,97,110,115,119,101,114,0,0,10,6,1,4,0,65,42,11
    ]));
    assert.equal(instance.exports.answer(), 42);
    function hot(x) { return (x * 3 + 1) | 0; }
    let total = 0;
    for (let i = 0; i < 1000000; i++) total += hot(i);
    assert.equal(total, 1499999500000);
    const worker = new Worker(`require('node:worker_threads').parentPort.postMessage(42)`, { eval: true });
    const exited = once(worker, 'exit');
    assert.deepEqual(await once(worker, 'message'), [42]);
    assert.deepEqual(await exited, [0]);
    const server = http.createServer((req, res) => res.end('census-node'));
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const body = await new Promise((resolve, reject) => {
        http.get(`http://127.0.0.1:${server.address().port}`, res => {
            assert.equal(res.statusCode, 200);
            let data = '';
            res.on('data', chunk => { data += chunk; });
            res.on('error', reject);
            res.on('end', () => resolve(data));
        }).on('error', reject);
    });
    assert.equal(body, 'census-node');
    const closed = once(server, 'close');
    server.close();
    await closed;
    fs.writeFileSync('watched', 'before');
    const watcher = fs.watch('watched');
    const changed = once(watcher, 'change');
    fs.writeFileSync('watched', 'after');
    await changed;
    watcher.close();
    assert.equal(fs.readFileSync('watched', 'utf8'), 'after');
}
main().then(() => clearTimeout(timeout)).catch(err => { console.error(err); process.exit(1); });

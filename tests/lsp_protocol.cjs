const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');

const uri = 'file:///C:/Judecca%20Project/%ED%95%9C%EA%B8%80.jds';
const messages = [
    { id: 1, method: 'initialize', params: { capabilities: {} } },
    { method: 'initialized', params: {} },
    { method: 'textDocument/didOpen', params: {
        textDocument: { uri, version: 1, languageId: 'judecca', text: '// 한글\r\n:main<> -> word {\r\n' },
    } },
    { method: 'textDocument/didChange', params: {
        textDocument: { uri, version: 2 }, contentChanges: [{ text: ':main<> -> word { 0; }\r\n' }],
    } },
    { id: 2, method: 'shutdown' },
    { method: 'exit' },
];
const input = messages.map(message => {
    const json = JSON.stringify({ jsonrpc: '2.0', ...message });
    return `Content-Length: ${Buffer.byteLength(json)}\r\n\r\n${json}`;
}).join('');
const result = spawnSync(process.argv[2], process.argv.slice(3), { input, timeout: 10000 });
assert.ifError(result.error);
assert.equal(result.status, 0, result.stderr.toString());
const replies = [];
let remaining = result.stdout;
while (remaining.length) {
    const end = remaining.indexOf('\r\n\r\n');
    assert.ok(end >= 0, 'missing header terminator');
    const header = /^Content-Length: (\d+)$/.exec(remaining.subarray(0, end).toString('ascii'));
    assert.ok(header, 'stdout must contain only framed protocol messages');
    const length = Number(header[1]);
    remaining = remaining.subarray(end + 4);
    assert.ok(remaining.length >= length, 'truncated JSON payload');
    replies.push(JSON.parse(remaining.subarray(0, length).toString('utf8')));
    remaining = remaining.subarray(length);
}
assert.equal(replies.length, 4);
assert.equal(replies[0].id, 1);
assert.ok(replies[0].result.capabilities);
for (const reply of replies.slice(1, 3)) {
    assert.equal(reply.method, 'textDocument/publishDiagnostics');
    assert.equal(reply.params.uri, uri);
}
assert.ok(replies[1].params.diagnostics.length > 0);
assert.deepEqual(replies[2].params.diagnostics, []);
assert.equal(replies[3].id, 2);
assert.equal(replies[3].result, null);

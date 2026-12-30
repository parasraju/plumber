const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { setTimeout: delay } = require('node:timers/promises');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { StdioClientTransport } = require('@modelcontextprotocol/sdk/client/stdio.js');

test('repository scans report incomplete coverage and allow concurrent MCP requests', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'plumber-scan-'));
  const preload = path.join(root, 'preload.cjs');
  const directory = path.join(root, 'source');
  fs.mkdirSync(directory);
  fs.writeFileSync(path.join(directory, 'blocked.js'), '');
  // Inject portable read failures and hold a read open until the client releases it.
  fs.writeFileSync(preload, `
    const fs = require('node:fs');
    const path = require('node:path');
    const read = fs.readFileSync;
    fs.readFileSync = function(file, ...args) {
      if (path.basename(file) === 'blocked.js') throw Object.assign(new Error('unreadable'), { code: 'EACCES' });
      if (path.basename(file) === 'held.js') {
        fs.writeFileSync('started', '');
        const deadline = Date.now() + 30000;
        const flag = new Int32Array(new SharedArrayBuffer(4));
        while (!fs.existsSync('release')) {
          if (Date.now() >= deadline) throw new Error('read was never released');
          Atomics.wait(flag, 0, 0, 20);
        }
      }
      return read.call(this, file, ...args);
    };
  `);
  const client = new Client({ name: 'scan-test', version: '1' }, { capabilities: {} });
  try {
    await client.connect(new StdioClientTransport({
      command: process.execPath, args: ['--require', preload, path.resolve(__dirname, '../bin/plumber-mcp.js')],
      cwd: root, stderr: 'ignore'
    }));
    const scan = () => client.callTool({ name: 'plumber_scan', arguments: { target: directory } });
    const empty = (await scan()).content[0].text;
    assert.match(empty, /Score: n\/a/);
    assert.match(empty, /Files: 0/);
    assert.match(empty, /Skipped blocked.js \(EACCES\)/);
    fs.writeFileSync(path.join(directory, 'held.js'), 'const healthy = true;');
    const pending = scan();
    const deadline = Date.now() + 30000;
    while (!fs.existsSync(path.join(root, 'started'))) {
      assert.ok(Date.now() < deadline, 'scan reached the held file');
      await delay(20);
    }
    try {
      const rules = await client.callTool({ name: 'plumber_list_rules', arguments: {} });
      assert.match(rules.content[0].text, /pipe\/action-unpinned/);
    } finally {
      fs.writeFileSync(path.join(root, 'release'), '');
    }
    const mixed = (await pending).content[0].text;
    assert.match(mixed, /Files: 1/);
    assert.match(mixed, /Skipped blocked.js \(EACCES\)/);
    assert.match(mixed, /No issues found in the checked files/);
  } finally {
    await client.close();
    fs.rmSync(root, { recursive: true, force: true });
  }
});

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const cli = path.resolve(__dirname, '..', 'bin', 'plumber.js');
function run(...args) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
}
function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'plumber-safety-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}
function write(root, rel, source) {
  const file = path.join(root, rel);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, source);
  return file;
}
function scan(target) {
  const result = run('scan', target, '--format', 'json', '--fail-on', 'high');
  return { ...result, report: JSON.parse(result.stdout) };
}
test('scan checks explicitly selected hidden/build roots but skips excluded children', (t) => {
  const root = fixture(t);
  for (const dir of ['.config', 'dist', 'build']) {
    write(root, dir + '/app.js', '// existing code\n');
    const out = scan(path.join(root, dir));
    assert.equal(out.status, 1);
    assert.equal(out.report.total_files, 1);
    assert.ok(out.report.issues.some((i) => i.rule_id === 'clog/elided-code'));
  }
  const out = scan(root);
  assert.equal(out.status, 0);
  assert.equal(out.report.total_files, 0);
});
test('production filenames containing test/spec substrings are not excluded', (t) => {
  const root = fixture(t);
  for (const name of ['latest.js', 'inspector.js', 'respect.py']) {
    const out = scan(write(root, name, name.endsWith('.py') ? '# existing code\n' : '// existing code\n'));
    assert.equal(out.status, 1, name);
    assert.ok(out.report.issues.some((i) => i.rule_id === 'clog/elided-code'), name);
  }
  const out = scan(write(root, 'app.test.js', '// existing code\n'));
  assert.equal(out.status, 0);
  assert.equal(out.report.issues.some((i) => i.rule_id === 'clog/elided-code'), false);
});
test('clean --write leaves multiline unreachable statements intact and reports manual review', (t) => {
  const root = fixture(t);
  const source = "function demo() {\n  return 1;\n  const unused = {\n    hello: 'world',\n  };\n}\n";
  const file = write(root, 'multiline.js', source);
  assert.equal(spawnSync(process.execPath, ['--check', file]).status, 0);
  const result = run('clean', file, '--write');
  assert.equal(result.status, 0);
  assert.match(result.stdout, /manual review required/);
  assert.equal(fs.readFileSync(file, 'utf8'), source);
  assert.equal(spawnSync(process.execPath, ['--check', file]).status, 0);
});
test('clean --write does not remove declarations or live statements after unbraced returns', (t) => {
  const root = fixture(t);
  for (const [name, source] of [
    ['hoisted.js', 'function demo() {\n  return value;\n  var value;\n}\n'],
    ['conditional.js', 'function demo(flag) {\n  if (flag)\n    return 1;\n    console.log("live");\n}\n']
  ]) {
    const file = write(root, name, source);
    const result = run('clean', file, '--write');
    assert.equal(result.status, 0);
    assert.match(result.stdout, /manual review required/);
    assert.equal(fs.readFileSync(file, 'utf8'), source);
  }
});
test('clean --write still removes a conservative complete unreachable call', (t) => {
  const root = fixture(t);
  const source = 'function demo() {\n  return 1;\n  console.log("dead");\n}\n';
  const file = write(root, 'simple.js', source);
  const dry = run('clean', file);
  assert.match(dry.stdout, /Dry run only/);
  assert.equal(fs.readFileSync(file, 'utf8'), source);
  const result = run('clean', file, '--write');
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Removed 1 line/);
  assert.equal(fs.readFileSync(file, 'utf8'), 'function demo() {\n  return 1;\n}\n');
  assert.equal(spawnSync(process.execPath, ['--check', file]).status, 0);
});

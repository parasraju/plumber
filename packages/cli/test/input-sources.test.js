const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { buffer } = require('node:stream/consumers');
const { gzipSync } = require('node:zlib');
const tar = require('tar-stream');

const cli = path.resolve(__dirname, '../bin/plumber.js');
const workflow = [
  'on: push', 'jobs:', '  check:', '    runs-on: ubuntu-latest',
  '    steps:', '      - uses: example/build@main', '',
].join('\n');
const gitlab = 'include:\n  - remote: https://example.com/build.yml\n';

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'plumber-inputs-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return root;
}

function run(root, args, preload) {
  const flags = preload ? ['--require', preload] : [];
  return spawnSync(process.execPath, [...flags, cli, ...args], { cwd: root, encoding: 'utf8', timeout: 30000 });
}

test('remote archive uses local inspection and exclusions, with JSON alone on stdout', async (t) => {
  const root = fixture(t);
  const repo = path.join(root, 'repo');
  const pack = tar.pack();
  const archive = buffer(pack);
  for (const [name, content] of [
    ['.github/workflows/build.yml', workflow], ['app.js', '// existing code\n'],
    ['dist/bundle.js', '// existing code\n'], ['notes.txt', 'ignored'],
  ]) {
    const file = path.join(repo, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
    pack.entry({ name: 'repo-HEAD/' + name }, content);
  }
  pack.entry({ name: 'repo-HEAD/link.js', type: 'symlink', linkname: 'app.js' });
  pack.finalize();
  fs.writeFileSync(path.join(root, 'archive'), gzipSync(await archive));

  const preload = path.join(root, 'fetch.cjs');
  fs.writeFileSync(preload, "global.fetch = async () => new Response(require('fs').readFileSync('archive'));");
  const options = ['--format', 'json', '--fail-on', 'medium'];
  const local = run(root, ['scan', repo, ...options]);
  const remote = run(root, ['scan', 'example/repo', ...options], preload);
  assert.equal(remote.status, 1, remote.stderr);
  const expected = JSON.parse(local.stdout);
  assert.equal(expected.total_files, 2);
  assert.ok(expected.issues.some((i) => i.rule_id === 'pipe/action-unpinned'));
  assert.deepEqual(JSON.parse(remote.stdout), { ...expected, repo_name: 'example/repo' });

  for (const response of ["new Response(null, { status: 404 })", "new Response('broken archive')"]) {
    fs.writeFileSync(preload, 'global.fetch = async () => ' + response + ';');
    const error = run(root, ['scan', 'example/repo', ...options], preload);
    assert.equal(error.status, 1);
    assert.equal(error.stdout, '');
    assert.match(error.stderr, /Failed to scan/);
  }
});

test('hook inspects indexed workflow blobs in one batch and reports read failures', (t) => {
  const root = fixture(t);
  const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' });
  git('init', '-q');
  const files = [
    ['.github/workflows/build.yml', workflow],
    ['.gitlab-ci.yml', gitlab],
    ['large file.js', '// ' + 'x'.repeat(1100000) + '\n'],
  ];
  for (const [name, content] of files) {
    const file = path.join(root, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
    git('add', '--', name);
    fs.writeFileSync(file, '');
  }
  const trace = path.join(root, 'git-trace');
  const out = spawnSync(process.execPath, [cli, 'hook', '--fail-on', 'medium'], {
    cwd: root, encoding: 'utf8', timeout: 30000, env: { ...process.env, GIT_TRACE: trace },
  });
  assert.equal(out.status, 1, out.stderr);
  assert.match(out.stdout, /Inspected 3 staged file/);
  assert.match(out.stdout, /Unpinned Third-Party Action/);
  assert.match(out.stdout, /Unpinned GitLab CI Include/);
  assert.equal((fs.readFileSync(trace, 'utf8').match(/built-in: git cat-file --batch/g) || []).length, 1);

  const oid = git('rev-parse', ':large file.js').trim();
  fs.unlinkSync(path.join(root, '.git', 'objects', oid.slice(0, 2), oid.slice(2)));
  const error = run(root, ['hook']);
  assert.equal(error.status, 1);
  assert.match(error.stderr, /Staged inspection failed/);
});

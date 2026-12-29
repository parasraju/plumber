// Run from the repository root with: node .github/ci/verify.mjs
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../', import.meta.url));
// Windows doesn't execFile .cmd shims. setup-node's official Windows distribution
// includes npm alongside node.exe; invoke the JS entry point without a shell.
const npm = process.platform === 'win32'
  ? [process.execPath, [path.join(path.dirname(process.execPath), 'node_modules/npm/bin/npm-cli.js')]]
  : ['npm', []];
const packages = ['cli', 'mcp'];
const packageDir = (name) => path.join(root, 'packages', name);
const runNpm = (args, cwd, stdio = 'inherit') =>
  execFileSync(npm[0], [...npm[1], ...args], { cwd, stdio, encoding: 'utf8' });

function runSourceChecks() {
  // Do not treat an empty or entirely skipped Python suite as a successful check.
  // Plumber's Python engine has no dependencies; disable site packages to enforce that.
  execFileSync('python', ['-S', '-c', [
    'import sys, unittest',
    'suite = unittest.defaultTestLoader.discover("tests")',
    'result = unittest.TextTestRunner(verbosity=2).run(suite)',
    'sys.exit(not result.wasSuccessful() or result.testsRun <= len(result.skipped))',
  ].join('\n')], { cwd: root, stdio: 'inherit', env: { ...process.env, PYTHONUTF8: '1' } });
  for (const name of packages) {
    runNpm(['ci', '--ignore-scripts', '--no-fund', '--no-audit'], packageDir(name));
  }
  // Pass actual paths rather than shell wildcards (PowerShell/cmd differ from bash).
  const files = ['packages/cli/test', 'packages/mcp/test', 'functions/_shared'].flatMap((dir) => {
    const tests = fs.readdirSync(path.join(root, dir)).filter((f) => /\.test\.[cm]?js$/.test(f));
    assert.ok(tests.length, 'No tests found in ' + dir);
    return tests.sort().map((file) => path.join(dir, file));
  });
  execFileSync(process.execPath, ['--test', ...files], { cwd: root, stdio: 'inherit' });
}

function installPacked(name, temp, scripts = {}) {
  const cwd = path.join(temp, name);
  fs.mkdirSync(cwd);
  fs.writeFileSync(path.join(cwd, 'package.json'), JSON.stringify({ private: true, scripts }));
  const [packed] = JSON.parse(runNpm(['pack', '--json', '--ignore-scripts', '--pack-destination', cwd],
    packageDir(name), ['ignore', 'pipe', 'inherit']));
  runNpm(['install', '--ignore-scripts', '--no-fund', '--no-audit', '--no-save', './' + packed.filename], cwd);
  return cwd;
}

const workflow = (ref) =>
  ['on: push', 'jobs:', '  check:', '    runs-on: ubuntu-latest', '    steps:', '      - uses: example/build@' + ref, ''].join('\n');
const pinned = 'a'.repeat(40);
const pinRule = 'pipe/action-unpinned';

function checkCli(cwd) {
  const dir = path.join(cwd, '.github', 'workflows');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, 'ci.yml');
  fs.writeFileSync(file, workflow('v1'));
  // Exercise npm's installed executable shims, not files from the checkout.
  const expectBlocked = () => {
    try {
      runNpm(['run', '--silent', 'scan'], cwd, 'pipe');
    } catch (err) {
      assert.equal(err.status, 1, String(err.stderr));
      const issues = JSON.parse(err.stdout).issues;
      assert.ok(issues.some((i) => i.rule_id === pinRule && i.severity === 'MEDIUM'));
      return;
    }
    assert.fail('Installed plumber did not enforce --fail-on medium');
  };
  expectBlocked();
  fs.writeFileSync(file, workflow(pinned));
  const clean = JSON.parse(runNpm(['run', '--silent', 'scan-alias'], cwd, 'pipe'));
  assert.equal(clean.total_files, 1);
  assert.deepEqual(clean.issues, []);
}

async function checkMcp(cwd) {
  // Client only: use the already-locked SDK from the source test environment.
  // The server is a separate Node process launched from the consumer's install.
  const fromTests = createRequire(path.join(packageDir('mcp'), 'package.json'));
  const { Client } = fromTests('@modelcontextprotocol/sdk/client/index.js');
  const { StdioClientTransport } = fromTests('@modelcontextprotocol/sdk/client/stdio.js');
  const installed = path.join(cwd, 'node_modules/@parasraju/plumber-mcp');
  const manifest = JSON.parse(fs.readFileSync(path.join(installed, 'package.json'), 'utf8'));
  assert.ok(fs.existsSync(path.join(cwd, 'node_modules/.bin', process.platform === 'win32' ? 'plumber-mcp.cmd' : 'plumber-mcp')));
  const serverBin = path.resolve(installed, manifest.bin['plumber-mcp']);
  const transport = new StdioClientTransport({ command: process.execPath, args: [serverBin], cwd, stderr: 'inherit' });
  const client = new Client({ name: 'packed-consumer', version: '1' }, { capabilities: {} });
  try {
    await client.connect(transport);
    const source = JSON.parse(fs.readFileSync(path.join(packageDir('mcp'), 'package.json'), 'utf8'));
    assert.equal(client.getServerVersion().version, source.version, 'initialize must report the package version');
    assert.ok((await client.listTools()).tools.some((tool) => tool.name === 'plumber_scan_config'));
    for (const [ref, verdict] of [['v1', 'fail'], [pinned, 'pass']]) {
      const result = await client.callTool({ name: 'plumber_scan_config', arguments: {
        configText: workflow(ref), configType: 'github-actions', failOn: 'MEDIUM'
      } });
      assert.notEqual(result.isError, true, JSON.stringify(result));
      const report = JSON.parse(result.content[0].text);
      assert.equal(report.verdict, verdict);
      if (verdict === 'fail') assert.ok(report.findings.some((i) => i.rule_id === pinRule && i.severity === 'MEDIUM'));
      else assert.deepEqual(report.findings, []);
    }
  } finally {
    await client.close();
  }
}

async function main() {
  runSourceChecks();
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'plumber-packed-'));
  try {
    const scan = 'scan .github/workflows/ci.yml --format json --fail-on medium';
    const cli = installPacked('cli', temp, { scan: 'plumber ' + scan, 'scan-alias': 'plumber-linter ' + scan });
    checkCli(cli);
    await checkMcp(installPacked('mcp', temp));
    console.log('Both separately installed tarballs passed their consumer checks.');
  } finally {
    fs.rmSync(temp, { recursive: true, force: true, maxRetries: 3 });
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1; });

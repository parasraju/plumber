# Plumber

<p align="center">
  <img src="assets/banner.svg" alt="Plumber. Deterministic code leak, clog, and AI slop inspector." width="720">
</p>

<p align="center">Deterministic code leak, clog, and AI slop inspector.</p>

<p align="center">
  <a href="https://www.npmjs.com/package/plumber-linter"><img src="https://img.shields.io/npm/v/plumber-linter" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/plumber-linter"><img src="https://img.shields.io/npm/dm/plumber-linter" alt="npm downloads per month"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3776AB" alt="Python 3.10 or newer">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/github/license/parasraju/plumber"></a>
</p>

## Why

Plumber checks source for leaked secrets, elided AI edits, dead code, and inaccessible controls. A local scan applies those checks with fixed rules on your machine.

## Scan

<p align="center">
  <img src="assets/scan.svg" alt="Terminal output from plumber scan public/index.html" width="720">
</p>

The report is the output of `plumber scan public/index.html` in this repository.

## Install

Install the published package:

```bash
npm install -g plumber-linter
```

On Python 3.10 or newer, install the Python package from a checkout:

```bash
pip install -e .
```

## Usage

```bash
plumber scan .
plumber scan . --format json
plumber scan . --format md
plumber scan . --fail-on high
plumber rules
plumber install-hook
plumber uninstall-hook
plumber clean .
plumber clean . --write
```

The Python CLI also scans a public GitHub repository and starts a local server on port 3000.

```bash
plumber scan pallets/flask
plumber server
```

`--fail-on` exits with status 1 when a finding is at or above that severity. `plumber install-hook` blocks a commit that contains a secret, a `.env` file, or a finding at or above high. `plumber clean .` lists unreachable lines. `plumber clean . --write` removes only conservative single-line statements; ambiguous or multiline findings are left for manual review.

## What it catches

| Category | Findings | Severity |
| :--- | :--- | :--- |
| Leaks | Hardcoded API keys, AWS access IDs, committed `.env` secrets | `CRITICAL` |
| Clogs | Placeholder comments that omit source (`clog/elided-code`), empty stubs, swallowed errors (`except: pass`, empty `catch`), unreachable code after `return` | `HIGH` |
| Slop | Purple or violet default gradients, neon blur shadows, chatbot residue | `MEDIUM` |
| Pipes | Phantom imports, undeclared dependencies, `href="#"` links | `HIGH`, `MEDIUM` |
| Joints | Clickable `<div>` without a role or key handler, removed focus outlines, tests with no assertions | `HIGH`, `MEDIUM` |

## License

[MIT License](LICENSE). The Python package declares the license in `pyproject.toml`. The npm package declares it in `packages/cli/package.json`.

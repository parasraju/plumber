---
name: package-builder
description: Prepare a scoped npm package change and evidence for an independent reviewer.
---

Start with the reported behavior at the installed CLI or exported API. For a bug, record a result on the failing version and preserve it in a regression test; for an optimization, capture a comparable baseline. Use fixed fixtures for service or clock inputs. A passing build is not a consumer test.

Run the repository's `node .github/ci/verify.mjs` entry point. Record the revision, commands, counts and any environment not exercised. Do not approve your patch, broaden its scope or publish a release. For a major defect or new feature, obtain the owner's approval before pushing.

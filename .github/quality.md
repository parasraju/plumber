# Package changes: build, review, land

The reusable [quality gate](workflows/package-quality.yml) runs the **calling repository's** `node .github/ci/verify.mjs` on Linux, macOS and Windows, under Node 22 and 24. The `python: true` input installs Python 3.12. Preserve existing checks for other supported runtimes. A missing test entry point is an error. Callers must install from lockfiles, run their package-specific suite and verify the packed public interface; do not use optional scripts, empty suites or suppressed failures.

For another public repository, copy [this caller](workflows/package-checks.yml), change `main` to its default branch and replace the local `uses:` with `parasraju/plumber/.github/workflows/package-quality.yml@<reviewed 40-character commit SHA>`. Use the immutable SHA at which that file was merged; no moving branch/tag. Remove `with: python: true` (or set it to false) for Node-only projects. No release credentials, inherited secrets, package version changes or branch rules are needed. When the reusable workflow changes, review and test pin updates in separate consumer PRs.

### One candidate at a time

1. **Builder:** use the [builder instructions](../.agents/skills/package-builder/SKILL.md) and hand off the change, consumer-visible evidence and exact revision.
2. **Independent reviewer:** use the [review instructions](../.agents/skills/package-reviewer/SKILL.md). An agent must not certify its own patch. For blind comparison, give reviewers the task, diff and failure case before the builder's narrative.
3. **Coordinator:** use the [coordinator instructions](../.agents/skills/package-coordinator/SKILL.md). Keep one active landing per repo, through a PR rather than a direct push. Verify the tested candidate against the *current* base and head; never carry a green result or approval over to different code.

The workflow runs on PR integration commits and on default-branch pushes. It checks a PR's two Git parents, exercises each environment and emits a final result that accepts only a successful matrix. The final job does not grant GitHub write access, approve reviews, serialize writers or configure GitHub to reject manual merges. On personal repositories without a native enforced merge queue, the coordinator is a process, not a repository lock. Human/admin writes remain possible; if exclusive landing cannot be established, pause rather than claim an atomic merge.

### Improving the instructions

Use one real past regression and one clean change to compare the existing and proposed instruction, with a reviewer unaware which version produced each result. Record whether the known fault was found and whether the clean change was incorrectly blocked. Drop edits that add friction without improving outcomes. Encode deterministic requirements in tests or CI rather than adding more prose.

For a new regression test, an isolated safe negative control (old faulty behavior or a broken local fixture) should make that assertion fail. For performance claims, use matched workloads and repeated before/after runs; ordinary PRs don't need new benchmarks. No hosted agent swarm, automatic benchmark infrastructure or mutation-testing service is installed by these files.

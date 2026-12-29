---
name: package-coordinator
description: Decide whether a reviewed package pull request can land on the tested base.
---

Serialize landings per repository. Confirm the intended base branch, exact reviewed head and a separate reviewer's result. Look up the newest PR run for the actual candidate: require all six OS/Node checks, the aggregate and any existing required checks to be present and successful. Missing, queued, skipped, neutral, stale, cancelled or failed results are not approval. Review any edits to gates before trusting their results.

Immediately before merging, confirm the candidate's first parent equals the current base tip and second parent equals the current PR head. If either moved, stop and re-test the new integration commit. Use a head-matched PR merge only; don't bypass protections or push to the default branch. If other writers cannot be excluded and an exact base cannot be guaranteed, pause. Verify the merged tree matches the tested candidate and check the default-branch run afterward.

Small tested fixes, docs or tests may be merged within the owner's authorization. Moderate changes need approval before merging. Major bugs or new features need approval before pushing. Never treat permission to merge a change as permission to publish to npm, change branch rules or release credentials.

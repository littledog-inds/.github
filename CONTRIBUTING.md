# Contributing to Littledog Industries

Thanks for contributing!

## Workflow

1. **Open or reference an issue** describing the bug or feature before submitting large changes (`Closes #<n>` in the PR description).
2. **Create a focused branch** off `main` with clear, atomic commits.
3. **Run local verification** (lint, typecheck, and test suite) before opening a pull request.
4. **Never commit secrets or personal machine paths** (tokens, credentials, local usernames).

## Pull Requests

- Keep diffs scoped to one issue or cohesive milestone batch.
- Add or update tests covering new behavior and edge cases.
- Ensure all required CI checks (`CI Gate`, CodeQL, dependency & secret scans) pass cleanly.
- Where a repository has set it up, a pull request that changes only text (Markdown, `LICENSE`, `COPYING`, `NOTICE`, pictures in `docs/`) skips the slow checks; one changed file of any other kind runs them all.

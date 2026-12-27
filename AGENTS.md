## Commit messages

Write one short English imperative sentence on a single line (aim for 50 chars, max 72), without a body, change list, test report, trailing punctuation, or type prefix (`feat:`, `fix:`, `chore:`, etc.). Examples: `Update BoringSSL and Cargo dependencies`; `Fix REALITY initialization on Windows ARM64`.

## Upstream synchronization

Start on `release` at its current remote tip. Merge the upstream release
directly into `release` with `git merge --no-ff`. Use
`git merge-base --is-ancestor <upstream-commit> release` to verify the
published history retains the original upstream commits. A squash merge
carries only the resulting changes and fails this ancestry check. After
verification, immediately publish the merge with `git push origin release`.
Submit project changes from development branches through pull requests
targeting `release`.

## Agent skills

### Issue tracker

Use GitHub Issues. Before reading or publishing work items, read
`docs/agents/issue-tracker.md`.

### Triage labels

Before triaging issues or changing triage labels, read
`docs/agents/triage-labels.md`.

### Domain docs

Use a single-context layout. Before exploring or planning changes, read
`docs/agents/domain.md`.

# FFI safety

- Check BoringSSL source for pointer nullability before calling
  `slice::from_raw_parts(_mut)`, including when length is zero.
- Slice pointers must be non-null even when length is zero.
- Bind retained method tables as `&'static` to prove const promotion occurred.
- For infallible `set0` functions that take ownership, pass the owned value with
  `into_ptr()`. For fallible `set0` functions, pass `as_ptr()` and call
  `mem::forget` only after success so the value is dropped on failure.
- `Cbb<CryptoBufferMut>` mutably aliases an otherwise immutable,
  reference-counted buffer. Never expose or clone its backing storage while the
  `Cbb` exists.

# SSL callbacks

- Check BoringSSL source to determine which context owns each callback after
  context swaps.
- Callbacks copied into an SSL use its session context.
- Context-selected callbacks use and retain the selected context.

# SSL X.509

- New `Result`-returning functions that require X.509 support must return a
  synthetic error when the context does not support X.509 instead of panicking.
- New `Result`-returning functions that require mutable access to a context's
  certificate store must return a synthetic error when the store cannot be
  mutated instead of panicking.

# Backlog

## Now

## Later

- [A refusal is taken without its state](backlog/refusal-state.md): `finish` returns
  `Error::Refused` before it looks for the try's cookie, so any link to an app's callback with
  `?error=` is a refusal "from the provider", against what the README says it checks.
- [Test what stands in for the ID token's signature, and `Start`'s response](backlog/untested.md):
  dropping the https check on the discovered endpoints, or `Start`'s 303 and `no-store`, leaves
  all 24 tests passing.
- Light: `LEEWAY`'s comment in `src/claims.rs` says how far the provider's clock may be ahead of
  ours; `exp + LEEWAY <= now` allows for it being behind.

## Done

- A review of sign-in, its first: three findings, under Later, in this new backlog.

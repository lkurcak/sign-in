# Backlog

## Now

## Later

- [A provider that can't be reached is logged without the reason](backlog/error-causes.md): a
  refused connection, a DNS failure and a broken TLS handshake all log the same "error sending
  request", as reqwest keeps the cause behind `source()` and `Error::Provider` drops it.
- [A refusal is taken without its state](backlog/refusal-state.md): `finish` returns
  `Error::Refused` before it looks for the try's cookie, so any link to an app's callback with
  `?error=` is a refusal "from the provider", against what the README says it checks.
- [Only `access_denied` is a refusal](backlog/refused-kinds.md): `finish` gives `Error::Refused` for
  `server_error` or `invalid_scope` too, so all eight apps log a broken provider or a wrong setting
  at info, as someone who cancelled.
- [Test what stands in for the ID token's signature, and `Start`'s response](backlog/untested.md):
  dropping the https check on the discovered endpoints, or `Start`'s 303 and `no-store`, leaves
  all 24 tests passing.
- Test that the HTTP client follows no redirects: without `redirect(Policy::none())` in
  `SignIn::new` all 24 tests pass too, and an https token endpoint could then send the request on to
  plain http, past the https check. A token endpoint in `tests/flow.rs` that answers 307 shows it.
- Light: `LEEWAY`'s comment in `src/claims.rs` says how far the provider's clock may be ahead of
  ours; `exp + LEEWAY <= now` allows for it being behind.
- Light: `Cargo.toml` says the `axum` feature makes `Start` and `Finished` axum responses; only
  `Start` is one, as the README says. Correct the comment.

## Done

- A review of sign-in, its second: four findings, under Later.
- A review of sign-in, its first: three findings, under Later, in this new backlog.

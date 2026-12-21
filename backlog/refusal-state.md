[← Backlog](../BACKLOG.md)

# A refusal is taken without its state

`SignIn::finish` (`src/lib.rs`) returns `Error::Refused` as soon as the callback's query has an
`error`, before it looks for the try's cookie. So any link to an app's callback,
`/auth/callback?error=access_denied&error_description=…`, is a refusal from the provider, in any
browser, with whatever words the link chose, and `Error::Refused`'s `Display` repeats them. The
README's "What it checks" says the answer is for a try this browser started: that holds only for
an answer with a code. `the_provider_saying_no` in `tests/flow.rs` sends a refusal with
`state=x` and no cookie, and expects `Refused`: it tests the hole.

The harm today is small: the apps log `error` and show their own fixed words, never
`description`. But a refusal is the provider's word, and it should get the same check as a code.

## What to do

- In `finish`, find the try by the answer's `state` first, and only then read `error`: an answer
  for no try here is `Expired`, a refusal or not.
- `the_provider_saying_no` sends the try's cookie, and a new case shows that a refusal with no try
  here is `Expired`.
- The README ("What it checks", and what `Error::Refused` means) and `Error::Refused`'s doc say a
  refusal is checked too.

## Why nothing breaks

- Pocket ID sends the request's `state` back with `access_denied` when someone cancels: its test
  `backend/internal/oidc/authorization_handler_test.go` checks that (pocket-id/pocket-id at
  `38991ec`, 20 Dec 2026). RFC 6749 (4.1.2.1) asks every provider to.
- `TestProvider::refusal` sends the try's `state`, and every app's test of a refusal sends the
  try's cookie with it (habits, almanac, finance, jp, deals, Tantalum and acct; assay has none).
- The apps take the change with `cargo update -p sign-in`. Their code doesn't change.

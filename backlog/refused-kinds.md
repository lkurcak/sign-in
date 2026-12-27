[← Backlog](../BACKLOG.md)

# Only `access_denied` is a refusal

`SignIn::finish` (`src/lib.rs`) turns any `error` in the callback's query into `Error::Refused`,
which the README and its doc call the provider saying no: they cancelled, or aren't let in. But
OAuth has other codes there (RFC 6749, 4.1.2.1): `server_error`, `temporarily_unavailable`,
`invalid_scope`, `invalid_request`, `unauthorized_client` and `unsupported_response_type`. Those are
a provider that's broken or an app that's set up wrong, and nobody was refused.

All eight apps log `Refused` at info and tell the person they weren't signed in (403), and log
`Provider` at error and say signing in isn't working (502). So a wrong scope or a failing Pocket ID
looks like someone changing their mind. Pocket ID does send them: at v3.4.0,
`backend/internal/oidc/authorization_handler.go` keeps its own policy's `access_denied` on its own
page, and sends every other error of the request to the app's callback. The only `access_denied` an
app gets from it is a person's cancel.

## What to do

- In `finish`, `access_denied` gives `Error::Refused`, and any other code `Error::Provider`, with
  the code and its description in the message.
- A case in `tests/flow.rs` for `server_error`.
- `Refused`'s `error` field then always says `access_denied`. Leave it: the apps match on it and
  log it, and taking it out would change all eight.

It's the same few lines of `finish` as [a refusal taken without its state](refusal-state.md), so
the two go well in one change.

[← Backlog](../BACKLOG.md)

# A provider that can't be reached is logged without the reason

`Error::Provider` is "for the log", but when a request fails it doesn't say why. reqwest's errors
print only their outermost layer, and keep the cause behind `source()`; `src/lib.rs` formats them
with `{e}` in `get_json` and `redeem` (twice each), and `Error` has no `source` of its own, so the
apps can't get at the cause either. Tried on 27 Dec 2026: a refused connection, a name that doesn't
resolve and a connection dropped mid-handshake all give the same line, the address twice in it:

```text
the provider: asking https://id.example.com/.well-known/openid-configuration: error sending request for url (https://id.example.com/.well-known/openid-configuration)
```

A discovery document without a `token_endpoint` says only "error decoding response body". This is
the one line all eight apps log when signing in is down.

## What to do

One small function in `src/lib.rs` that all four places use: the error `without_url()` (the address
is in the message already), then each `source()` after a colon. Tried in a copy, with all the tests
passing, it gives:

```text
the provider: asking http://127.0.0.1:9/.well-known/openid-configuration: error sending request: client error (Connect): tcp connect error: Connection refused (os error 111)
the provider: reading http://127.0.0.1:33601/.well-known/openid-configuration: error decoding response body: missing field `token_endpoint` at line 1 column 87
```

`a_provider_that_is_down_is_asked_again` in `tests/flow.rs` can check that the first error has the
cause: today it takes any `Error::Provider`. The apps' code doesn't change.

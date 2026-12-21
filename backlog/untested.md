[← Backlog](../BACKLOG.md)

# Test what stands in for the ID token's signature, and `Start`'s response

Two things every sign-in rests on have no test. Tried on 21 Dec 2026 in a copy of the crate:
with either taken out, all 24 tests (`cargo test --all-features`) still pass.

**The https check on the discovered endpoints.** The ID token's signature isn't checked, because
the token comes straight from the token endpoint over TLS (the README's "What it checks"). So
`discover` refuses an authorization or token endpoint that isn't https, unless it's on this
machine (`tls_unless_loopback`). The tests check that only for the configured issuer
(`settings_are_checked`). A test in `tests/flow.rs`: a discovery document whose `token_endpoint`
is `http://id.example.com/token` makes `start` fail with `Error::Provider` naming the token
endpoint, and the same for `authorization_endpoint`.

**`Start` as an axum response** (the `axum` feature). All eight apps send it from their sign-in
page (`start.into_response()`): a 303 to `location`, setting `cookie`, with
`Cache-Control: no-store`. A test, with the `axum` feature, that checks the status and the three
headers.

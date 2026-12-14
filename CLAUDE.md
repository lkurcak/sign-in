# sign-in: notes for agents

A small library the owner's web apps use to sign people in through their
Pocket ID. It's public, so it names no private repo's details, domain or keys.

What's next for it is in the backlog of the project that uses it, the owner's
home server's (its `backlog/sso.md`), not here.

- `src/lib.rs`: `SignIn` (`start`, `finish`), `Settings`, `Person`, `Error`,
  and the discovery and token requests.
- `src/round_trip.rs`: the try's cookie (state, nonce, PKCE's verifier, where
  to go after), and `local_path`.
- `src/claims.rs`: the ID token's claims and their checks.
- `src/testing.rs` (feature `testing`): `TestProvider`, a provider for the
  apps' tests that signs in whoever a test says.
- `tests/flow.rs`: whole sign-ins against a provider played by a test server,
  which can also answer wrongly; `tests/testing.rs`: `TestProvider`.

Apps depend on it by git, so a change reaches them when their `Cargo.lock`
moves (`cargo update -p sign-in`). Keep its API small: the apps keep their own
accounts and sessions.

## Decisions

- A public repo, so the private apps fetch it by git with no token, in CI and
  in their Docker builds (2026-12-14).

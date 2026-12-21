# sign-in: notes for agents

A small library the owner's web apps use to sign people in through their
Pocket ID. It's public, so it names no private repo's details, domain or keys.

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

## Backlog

What's next is tracked in `BACKLOG.md` at the repo root. It's shown as it stands on the
default branch, so it has to be true there.

- Sections: a `# Backlog` title, then `## Now` (one ordered list, in order), `## Later`,
  `## Done`. Later may be grouped under `###` headings; Now may not. Every item under Now
  is numbered `1.`, so that adding or removing one doesn't renumber the rest.
- An item is one list item of a line or two, and something that can be finished. If it needs
  more, it links to a details file as a plain Markdown link
  (`1. [Jump and fast fall](backlog/jump.md)`), deleted when the item is done. A details
  file starts with a link back, `[← Backlog](../BACKLOG.md)`, above its title. A standing
  practice (read the feedback first, audit the data) isn't an item: it goes in the repo's
  `CLAUDE.md`.
- An item that can't start before a date starts with it: "From 17 Dec: …". An item only the
  owner can do (a decision, a key, a setting on their account) starts with "Owner:".
- An item for the strongest model, as it's long, hard or read by others (a design, a book),
  starts with "Deep:"; a routine one (a pin bump, a rename), with "Light:". The rest take the
  default. A date goes first: "From 3 Jan: Deep: …". Which model and effort each means is
  agents' to say, in one place: no backlog names a model.
- Keep it current: move what you finished to Done in the same change, and put new ideas
  under Later instead of leaving them in the chat. Don't invent items.
- Done is newest first, a line each. It keeps about the last ten; git has the rest. A line
  needs no number for the pull request it goes in with (`git blame` finds that one), so don't
  guess it; name others that exist already, like another repo's (`(forge#59)`).
- Name an item by its words or its details file, not by its number: numbers shift when an
  item above it is done. Told a number, say the item's title back before you start.
- On "go", read `BACKLOG.md` and continue with the first item under Now that you can do:
  not the owner's, and not one still waiting for its date. Tell the owner which of theirs
  are waiting.

## Decisions

- A public repo, so the private apps fetch it by git with no token, in CI and
  in their Docker builds (2026-12-14).

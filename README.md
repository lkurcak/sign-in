# sign-in

Signs people in to a web app through an OpenID Connect provider, such as
[Pocket ID](https://pocket-id.org), for apps that keep their own accounts and
sessions. The provider says who someone is; the app decides what that person
gets.

It does OpenID Connect's authorization code flow, with PKCE and a nonce, and
nothing else: no refresh tokens, no userinfo, no logout at the provider.

## Use

```toml
[dependencies]
sign-in = { git = "https://github.com/lkurcak/sign-in", features = ["axum"] }
```

```rust
use sign_in::{Settings, SignIn};

let sign_in = SignIn::new(Settings {
    issuer: "https://id.example.com".into(),
    client_id: "app".into(),
    client_secret: std::env::var("OIDC_CLIENT_SECRET")?,
    // Registered with the provider as the app's callback URL.
    redirect_uri: "https://app.example.com/auth/callback".into(),
})?;
```

Two handlers do the rest:

- **Sign in** (`GET /login?then=/somewhere`): `sign_in.start(then)` gives the
  provider's address and a cookie. Redirect there, setting the cookie; with
  the `axum` feature, `Start` is that response.
- **The callback** (`GET /auth/callback`): `sign_in.finish(uri.query(),
  &headers)` checks the provider's answer and gives a `Person`: the
  provider's ID for them (`subject`), which stays theirs for good, and their
  user name, email, name and groups. Find or make their account, start the
  app's own session, and redirect to `finished.then`, setting
  `finished.cookie` as well as the session's.

`finish` fails with `Error::Expired` when the answer belongs to no try this
browser has going (it's over ten minutes old, or another tab started a newer
one): offer to sign in again. `Error::Refused` is the provider saying no,
because they cancelled or aren't let in to the app. `Error::Provider` is for
the log.

## Testing an app

With the `testing` feature (as a dev-dependency), `testing::TestProvider`
runs a provider on this machine for a test: `SignIn::new(provider.settings(
"http://localhost/auth/callback"))`, then `provider.answer(&start.location,
&Person::named("ada"))` gives the query the provider would send Ada back
with, for the app's callback page, with the try's cookie. `refusal` gives the
answer when they cancel.

## What it checks

- **The answer** is for a try this browser started: its `state` matches the
  try's cookie (`__Host-sign-in`, `HttpOnly`, `SameSite=Lax`, ten minutes),
  and it names the provider (`iss`, RFC 9207) when the provider says it does.
- **The code** is redeemed at the token endpoint with the client secret and
  PKCE's verifier (S256), so a code that leaks is no use alone.
- **The ID token** is from the issuer, for this client, not expired, and
  carries the try's nonce. Its signature isn't checked: it comes straight from
  the token endpoint over TLS, which OpenID Connect Core (3.1.3.7, point 6)
  lets stand in for it. So the issuer has to be https, unless it's on this
  machine.
- **Where to go after** is one of the app's own paths, spaces and letters past
  ASCII percent-encoded (`local_path`), or `/`.

The provider's endpoints come from its discovery document, asked for at the
first sign-in, not at start, so an app starts while the provider is down.

## Linking accounts

The `subject` is what an account should be remembered by. An app that had
accounts of its own before can link each to its person at their first sign-in
by user name or email, if only the provider's admin can change those: anyone
who could set their own would be let into another person's account that isn't
linked yet.

## License

MIT

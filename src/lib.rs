//! Signs people in to a web app through an OpenID Connect provider (Pocket ID,
//! say), for apps that keep their own accounts and sessions.
//!
//! The app sends someone to the address [`SignIn::start`] gives. The provider
//! asks who they are, and sends them back to the app's callback, whose handler
//! hands the answer to [`SignIn::finish`]: that checks it and says who came
//! back, a [`Person`]. What the app does then, finding or making their account
//! and starting a session, is the app's.
//!
//! It's OpenID Connect's authorization code flow, with PKCE and a nonce. A
//! cookie that lives ten minutes carries a try from `start` to `finish`, so
//! the app keeps nothing for it. The ID token comes straight from the
//! provider's token endpoint, over TLS, which OpenID Connect Core (3.1.3.7)
//! lets stand in for checking its signature; its issuer, audience, expiry and
//! nonce are checked.
//!
//! ```no_run
//! # async fn example() -> Result<(), sign_in::Error> {
//! let sign_in = sign_in::SignIn::new(sign_in::Settings {
//!     issuer: "https://id.example.com".into(),
//!     client_id: "app".into(),
//!     client_secret: "…".into(),
//!     redirect_uri: "https://app.example.com/auth/callback".into(),
//! })?;
//! // GET /login?then=/somewhere: redirect to `start.location`, setting `start.cookie`.
//! let start = sign_in.start("/somewhere").await?;
//! // GET /auth/callback: the query and the request's headers.
//! # let (query, headers) = (None, http::HeaderMap::new());
//! let finished = sign_in.finish(query, &headers).await?;
//! // Find or make `finished.person`'s account, start a session, and redirect
//! // to `finished.then`, setting `finished.cookie` (it clears the try's).
//! # Ok(()) }
//! ```

mod claims;
mod round_trip;
#[cfg(feature = "testing")]
pub mod testing;

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::sync::OnceCell;
use url::Url;

use claims::IdToken;
use round_trip::Try;

pub use round_trip::local_path;

/// What the app asks the provider for: who someone is (`openid`), their user
/// name and name (`profile`), email, and groups.
const SCOPES: &str = "openid profile email groups";

/// How long the provider may take to answer.
const TIMEOUT: Duration = Duration::from_secs(10);

/// How the app is known to the provider.
#[derive(Clone)]
pub struct Settings {
    /// The provider's address, as its discovery document names it:
    /// `https://id.example.com`. A slash at the end is dropped.
    pub issuer: String,
    /// The app's client ID with the provider.
    pub client_id: String,
    /// The app's client secret with the provider.
    pub client_secret: String,
    /// The callback: the full address of the app's page that calls
    /// [`SignIn::finish`], registered with the provider as one of the app's
    /// callback URLs. `https://app.example.com/auth/callback`, say.
    pub redirect_uri: String,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"…")
            .field("redirect_uri", &self.redirect_uri)
            .finish()
    }
}

/// Signs people in through one provider. Cheap to clone: clones share the
/// provider's endpoints, found once.
#[derive(Clone)]
pub struct SignIn {
    inner: Arc<Inner>,
}

struct Inner {
    issuer: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    /// Whether the app is served over https, so the try's cookie can be
    /// `Secure` and `__Host-`.
    secure: bool,
    http: reqwest::Client,
    provider: OnceCell<Provider>,
}

/// The provider's endpoints, from its discovery document.
struct Provider {
    authorization_endpoint: Url,
    token_endpoint: Url,
    /// Whether it names itself in its answers (`iss`, RFC 9207), so an answer
    /// without it isn't its.
    names_itself: bool,
}

/// Where to send someone to sign in, and the cookie to set on the way.
#[derive(Debug, Clone)]
pub struct Start {
    /// The provider's address for this try: redirect the browser there.
    pub location: String,
    /// A `Set-Cookie` header value, carrying the try to [`SignIn::finish`].
    pub cookie: String,
}

/// Someone who signed in.
#[derive(Debug, Clone)]
pub struct Finished {
    pub person: Person,
    /// Where they were going, as given to [`SignIn::start`]: a path of the
    /// app's own.
    pub then: String,
    /// A `Set-Cookie` header value that clears the try's cookie.
    pub cookie: String,
}

/// Who signed in, as the provider says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The provider's ID for them (`sub`), which stays theirs for good: what
    /// to remember an account by once it's linked.
    pub subject: String,
    /// Their user name (`preferred_username`).
    pub username: Option<String>,
    pub email: Option<String>,
    /// Whether the provider vouches for `email`.
    pub email_verified: bool,
    /// Their name as people see it.
    pub name: Option<String>,
    /// The provider's groups they're in.
    pub groups: Vec<String>,
}

/// Why someone isn't signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The answer belongs to no try this browser has going: none was started
    /// here, it's over ten minutes old, or another tab started a newer one.
    /// Starting again fixes it.
    Expired,
    /// The provider said no: they cancelled, or aren't let in to this app.
    /// `error` is the OAuth error code, `access_denied` say.
    Refused {
        error: String,
        description: Option<String>,
    },
    /// The provider couldn't be reached, or answered something that doesn't
    /// check out. For the log: nothing the person can fix.
    Provider(String),
    /// The settings can't work.
    Settings(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Expired => {
                f.write_str("the sign-in expired, or another tab started a newer one")
            }
            Error::Refused {
                error,
                description: Some(description),
            } => write!(f, "the provider said no ({error}): {description}"),
            Error::Refused {
                error,
                description: None,
            } => write!(f, "the provider said no ({error})"),
            Error::Provider(what) => write!(f, "the provider: {what}"),
            Error::Settings(what) => write!(f, "the sign-in's settings: {what}"),
        }
    }
}

impl std::error::Error for Error {}

impl SignIn {
    /// Checks the settings; the provider is asked for its endpoints at the
    /// first [`start`](Self::start), so an app starts while it's down.
    pub fn new(settings: Settings) -> Result<Self, Error> {
        let issuer = settings.issuer.trim_end_matches('/').to_owned();
        let issuer_url = Url::parse(&issuer)
            .map_err(|e| Error::Settings(format!("the issuer {issuer:?}: {e}")))?;
        tls_unless_loopback(&issuer_url).map_err(|e| Error::Settings(format!("the issuer {e}")))?;
        let redirect = Url::parse(&settings.redirect_uri).map_err(|e| {
            Error::Settings(format!("the redirect URI {:?}: {e}", settings.redirect_uri))
        })?;
        if !matches!(redirect.scheme(), "https" | "http") {
            return Err(Error::Settings(format!(
                "the redirect URI {:?} isn't an http(s) address",
                settings.redirect_uri
            )));
        }
        for (name, value) in [
            ("client ID", &settings.client_id),
            ("client secret", &settings.client_secret),
        ] {
            if value.trim().is_empty() {
                return Err(Error::Settings(format!("the {name} is empty")));
            }
        }
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("sign-in/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| Error::Settings(format!("the HTTP client: {e}")))?;
        Ok(Self {
            inner: Arc::new(Inner {
                issuer,
                client_id: settings.client_id,
                client_secret: settings.client_secret,
                secure: redirect.scheme() == "https",
                redirect_uri: settings.redirect_uri,
                http,
                provider: OnceCell::new(),
            }),
        })
    }

    /// Starts a try: the provider's address to send the browser to, and the
    /// cookie that carries the try. `then` is where to go once signed in, made
    /// ready by [`local_path`]; a path that isn't the app's own becomes `/`.
    pub async fn start(&self, then: &str) -> Result<Start, Error> {
        let provider = self.provider().await?;
        let tried = Try::new(&local_path(then).unwrap_or_else(|| "/".into()));
        let mut location = provider.authorization_endpoint.clone();
        location
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.inner.client_id)
            .append_pair("redirect_uri", &self.inner.redirect_uri)
            .append_pair("scope", SCOPES)
            .append_pair("state", &tried.state)
            .append_pair("nonce", &tried.nonce)
            .append_pair("code_challenge", &tried.challenge())
            .append_pair("code_challenge_method", "S256");
        Ok(Start {
            location: location.into(),
            cookie: tried.cookie(self.inner.secure),
        })
    }

    /// The provider sent someone back: `query` is the callback's query string
    /// and `headers` its request's, for the try's cookie. Checks the answer,
    /// redeems its code, and says who it is.
    pub async fn finish(
        &self,
        query: Option<&str>,
        headers: &http::HeaderMap,
    ) -> Result<Finished, Error> {
        let answer = Answer::parse(query.unwrap_or(""));
        if let Some(error) = answer.error {
            return Err(Error::Refused {
                error,
                description: answer.error_description,
            });
        }
        let state = answer.state.ok_or(Error::Expired)?;
        let tried = Try::from_cookies(headers, self.inner.secure, &state).ok_or(Error::Expired)?;
        let provider = self.provider().await?;
        match answer.iss {
            Some(iss) if iss != self.inner.issuer => {
                return Err(Error::Provider(format!(
                    "the answer names another issuer, {iss:?}"
                )));
            }
            None if provider.names_itself => {
                return Err(Error::Provider("the answer doesn't name its issuer".into()));
            }
            _ => {}
        }
        let code = answer
            .code
            .ok_or_else(|| Error::Provider("the answer has no code".into()))?;
        let id_token = self.redeem(provider, &code, &tried.verifier).await?;
        let person = IdToken::read(&id_token)?.check(
            &self.inner.issuer,
            &self.inner.client_id,
            &tried.nonce,
            claims::now(),
        )?;
        Ok(Finished {
            person,
            then: tried.then,
            cookie: Try::clear(self.inner.secure),
        })
    }

    /// The provider's endpoints, asked for once. A failure isn't kept: the
    /// next try asks again.
    async fn provider(&self) -> Result<&Provider, Error> {
        self.inner
            .provider
            .get_or_try_init(|| self.discover())
            .await
    }

    async fn discover(&self) -> Result<Provider, Error> {
        #[derive(Deserialize)]
        struct Discovery {
            issuer: String,
            authorization_endpoint: String,
            token_endpoint: String,
            #[serde(default)]
            authorization_response_iss_parameter_supported: bool,
        }
        let address = format!("{}/.well-known/openid-configuration", self.inner.issuer);
        let found: Discovery = self.get_json(&address).await?;
        if found.issuer != self.inner.issuer {
            return Err(Error::Provider(format!(
                "its discovery document names the issuer {:?}, not {:?}",
                found.issuer, self.inner.issuer
            )));
        }
        let endpoint = |name: &str, address: &str| {
            let url = Url::parse(address)
                .map_err(|e| Error::Provider(format!("its {name} {address:?}: {e}")))?;
            tls_unless_loopback(&url).map_err(|e| Error::Provider(format!("its {name} {e}")))?;
            Ok::<_, Error>(url)
        };
        Ok(Provider {
            authorization_endpoint: endpoint(
                "authorization endpoint",
                &found.authorization_endpoint,
            )?,
            token_endpoint: endpoint("token endpoint", &found.token_endpoint)?,
            names_itself: found.authorization_response_iss_parameter_supported,
        })
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, address: &str) -> Result<T, Error> {
        let response = self
            .inner
            .http
            .get(address)
            .send()
            .await
            .map_err(|e| Error::Provider(format!("asking {address}: {e}")))?;
        let status = response.status();
        if !status.is_success() {
            return Err(Error::Provider(format!("{address} answered {status}")));
        }
        response
            .json()
            .await
            .map_err(|e| Error::Provider(format!("reading {address}: {e}")))
    }

    /// Trades the answer's code for an ID token, at the token endpoint.
    async fn redeem(
        &self,
        provider: &Provider,
        code: &str,
        verifier: &str,
    ) -> Result<String, Error> {
        #[derive(Deserialize)]
        struct Tokens {
            id_token: Option<String>,
        }
        #[derive(Deserialize)]
        struct Refusal {
            error: String,
            error_description: Option<String>,
        }
        // client_secret_basic: both form-encoded first (RFC 6749, 2.3.1).
        let encode =
            |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
        let response = self
            .inner
            .http
            .post(provider.token_endpoint.clone())
            .basic_auth(
                encode(&self.inner.client_id),
                Some(encode(&self.inner.client_secret)),
            )
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &self.inner.redirect_uri),
                ("code_verifier", verifier),
            ])
            .send()
            .await
            .map_err(|e| Error::Provider(format!("redeeming the code: {e}")))?;
        let status = response.status();
        if !status.is_success() {
            let said = match response.json::<Refusal>().await {
                Ok(Refusal {
                    error,
                    error_description: Some(description),
                }) => format!("{error}: {description}"),
                Ok(Refusal { error, .. }) => error,
                Err(_) => status.to_string(),
            };
            return Err(Error::Provider(format!(
                "the token endpoint didn't take the code ({said})"
            )));
        }
        let tokens: Tokens = response
            .json()
            .await
            .map_err(|e| Error::Provider(format!("reading the tokens: {e}")))?;
        tokens
            .id_token
            .ok_or_else(|| Error::Provider("the token endpoint gave no ID token".into()))
    }
}

/// The callback's query: a code and state, or an error.
#[derive(Default)]
struct Answer {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

impl Answer {
    fn parse(query: &str) -> Self {
        let mut answer = Self::default();
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            let slot = match &*key {
                "code" => &mut answer.code,
                "state" => &mut answer.state,
                "iss" => &mut answer.iss,
                "error" => &mut answer.error,
                "error_description" => &mut answer.error_description,
                _ => continue,
            };
            slot.get_or_insert_with(|| value.into_owned());
        }
        answer
    }
}

/// Fine if `url` is https, or http to this machine, for tests and trying it
/// out.
fn tls_unless_loopback(url: &Url) -> Result<(), String> {
    let loopback = match url.host() {
        Some(url::Host::Domain(domain)) => domain == "localhost",
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(format!("{url} isn't https")),
    }
}

#[cfg(feature = "axum")]
impl axum::response::IntoResponse for Start {
    /// A redirect to the provider that sets the try's cookie.
    fn into_response(self) -> axum::response::Response {
        use axum::http::{HeaderValue, StatusCode, header};
        let mut response = StatusCode::SEE_OTHER.into_response();
        let headers = response.headers_mut();
        for (name, value) in [
            (header::LOCATION, self.location),
            (header::SET_COOKIE, self.cookie),
        ] {
            // Both are built here from URL-encoded and base64 parts.
            headers.insert(name, HeaderValue::try_from(value).expect("a header value"));
        }
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            issuer: "https://id.example.com/".into(),
            client_id: "app".into(),
            client_secret: "secret".into(),
            redirect_uri: "https://app.example.com/auth/callback".into(),
        }
    }

    #[test]
    fn settings_are_checked() {
        let sign_in = SignIn::new(settings()).unwrap();
        assert_eq!(sign_in.inner.issuer, "https://id.example.com");
        assert!(sign_in.inner.secure);
        for (change, why) in [
            (
                (|s: &mut Settings| s.issuer = "http://id.example.com".into()) as fn(&mut Settings),
                "isn't https",
            ),
            (|s| s.issuer = "id.example.com".into(), "the issuer"),
            (|s| s.client_secret = " ".into(), "client secret is empty"),
            (
                |s| s.redirect_uri = "app.example.com/cb".into(),
                "redirect URI",
            ),
        ] {
            let mut settings = settings();
            change(&mut settings);
            let Err(Error::Settings(said)) = SignIn::new(settings) else {
                panic!("taken, against {why:?}");
            };
            assert!(said.contains(why), "{said}");
        }
        // Plain http to this machine is fine, and its cookie isn't Secure.
        let mut local = settings();
        local.issuer = "http://127.0.0.1:1411".into();
        local.redirect_uri = "http://localhost:8080/auth/callback".into();
        assert!(!SignIn::new(local).unwrap().inner.secure);
    }

    #[test]
    fn the_secret_stays_out_of_debug() {
        let shown = format!("{:?}", settings());
        assert!(!shown.contains("secret\""), "{shown}");
        assert!(shown.contains("app.example.com"), "{shown}");
    }

    #[test]
    fn answers_are_read_from_the_query() {
        let answer = Answer::parse("code=abc&state=x%2By&iss=https%3A%2F%2Fid.example.com&state=z");
        assert_eq!(answer.code.as_deref(), Some("abc"));
        // The first of a repeated key.
        assert_eq!(answer.state.as_deref(), Some("x+y"));
        assert_eq!(answer.iss.as_deref(), Some("https://id.example.com"));
        assert_eq!(answer.error, None);
        let refused = Answer::parse("error=access_denied&error_description=Not+in+the+group");
        assert_eq!(refused.error.as_deref(), Some("access_denied"));
        assert_eq!(
            refused.error_description.as_deref(),
            Some("Not in the group")
        );
    }
}

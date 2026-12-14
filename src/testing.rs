//! A provider for an app's tests: it signs in whoever the test says, at once,
//! so a test can go through the app's whole sign-in, its handlers included.
//!
//! ```no_run
//! # async fn example() {
//! use sign_in::{Person, SignIn, testing::TestProvider};
//!
//! let provider = TestProvider::start().await;
//! let sign_in = SignIn::new(provider.settings("http://localhost/auth/callback")).unwrap();
//! // The app's sign-in page redirects to `start.location`, setting `start.cookie`.
//! let start = sign_in.start("/").await.unwrap();
//! // The provider sends them back: the callback's query, for the app's callback
//! // page, with the cookie.
//! let query = provider.answer(&start.location, &Person::named("ada"));
//! # }
//! ```

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{Person, Settings};

/// The client ID the test provider knows the app by.
pub const CLIENT_ID: &str = "app";
/// Its client secret.
pub const CLIENT_SECRET: &str = "secret";

impl Person {
    /// Someone with this user name, an email at `example.com`, and no groups,
    /// whose subject is `subject-<name>`.
    pub fn named(name: &str) -> Self {
        Self {
            subject: format!("subject-{name}"),
            username: Some(name.into()),
            email: Some(format!("{name}@example.com")),
            email_verified: true,
            name: Some(name.into()),
            groups: Vec::new(),
        }
    }
}

/// A provider on a free port of this machine, over plain http, for as long as
/// the test's runtime runs.
#[derive(Clone)]
pub struct TestProvider {
    issuer: String,
    /// What each code it gave out was for.
    grants: Arc<Mutex<HashMap<String, Grant>>>,
}

struct Grant {
    challenge: String,
    nonce: String,
    redirect_uri: String,
    person: Person,
}

impl TestProvider {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port for the test provider");
        let provider = Self {
            issuer: format!("http://{}", listener.local_addr().expect("its address")),
            grants: Arc::default(),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/token", post(token))
            .with_state(provider.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        provider
    }

    /// Its address: the issuer.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Settings for an app whose callback is `redirect_uri`.
    pub fn settings(&self, redirect_uri: &str) -> Settings {
        Settings {
            issuer: self.issuer.clone(),
            client_id: CLIENT_ID.into(),
            client_secret: CLIENT_SECRET.into(),
            redirect_uri: redirect_uri.into(),
        }
    }

    /// Its answer once `person` has signed in, to the try a
    /// [`Start`](crate::Start) whose `location` is this began: the query of
    /// the address it sends them back to.
    pub fn answer(&self, location: &str, person: &Person) -> String {
        let asked = asked(location);
        let code = format!("code-{}", asked["state"]);
        self.grants.lock().unwrap().insert(
            code.clone(),
            Grant {
                challenge: asked["code_challenge"].clone(),
                nonce: asked["nonce"].clone(),
                redirect_uri: asked["redirect_uri"].clone(),
                person: person.clone(),
            },
        );
        query(&[
            ("code", &code),
            ("state", &asked["state"]),
            ("iss", &self.issuer),
        ])
    }

    /// Its answer when they cancel, or aren't let in: `access_denied`.
    pub fn refusal(&self, location: &str) -> String {
        query(&[
            ("error", "access_denied"),
            ("state", &asked(location)["state"]),
            ("iss", &self.issuer),
        ])
    }
}

/// The query of a `Start`'s location.
fn asked(location: &str) -> HashMap<String, String> {
    let url = url::Url::parse(location).expect("a Start's location");
    url.query_pairs().into_owned().collect()
}

fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

async fn discovery(State(provider): State<TestProvider>) -> Json<Value> {
    let issuer = &provider.issuer;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn token(
    State(provider): State<TestProvider>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let refuse =
        |error: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response();
    let basic = format!(
        "Basic {}",
        STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
    );
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(&basic)
    {
        return refuse("invalid_client");
    }
    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return refuse("unsupported_grant_type");
    }
    let code = form.get("code").map(String::as_str).unwrap_or_default();
    let Some(grant) = provider.grants.lock().unwrap().remove(code) else {
        return refuse("invalid_grant");
    };
    let verifier = form
        .get("code_verifier")
        .map(String::as_str)
        .unwrap_or_default();
    if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != grant.challenge
        || form.get("redirect_uri") != Some(&grant.redirect_uri)
    {
        return refuse("invalid_grant");
    }
    let person = grant.person;
    let claims = json!({
        "iss": provider.issuer,
        "sub": person.subject,
        "aud": CLIENT_ID,
        "exp": crate::claims::now() + 3600,
        "nonce": grant.nonce,
        "preferred_username": person.username,
        "email": person.email,
        "email_verified": person.email_verified,
        "name": person.name,
        "groups": person.groups,
    });
    let part = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
    // Unsigned: the app doesn't check a signature on a token from the endpoint.
    let id_token = format!("{}.{}.", part(&json!({ "alg": "none" })), part(&claims));
    Json(json!({ "access_token": "access", "token_type": "Bearer", "id_token": id_token }))
        .into_response()
}

//! A whole sign-in, against a provider played by a small server here.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sign_in::{Error, Settings, SignIn};

/// What the provider was asked to sign in, by code.
#[derive(Clone, Default)]
struct Provider {
    issuer: String,
    /// The code's try: its challenge and nonce.
    codes: Arc<Mutex<HashMap<String, (String, String)>>>,
    /// Claims to change in the next ID token.
    tamper: Arc<Mutex<Option<Value>>>,
    /// Whether the discovery document says answers name the issuer.
    names_itself: bool,
}

async fn discovery(State(p): State<Provider>) -> Json<Value> {
    Json(json!({
        "issuer": p.issuer,
        "authorization_endpoint": format!("{}/authorize", p.issuer),
        "token_endpoint": format!("{}/token", p.issuer),
        "authorization_response_iss_parameter_supported": p.names_itself,
    }))
}

async fn token(
    State(p): State<Provider>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let refuse =
        |error: &str| (StatusCode::BAD_REQUEST, Json(json!({"error": error}))).into_response();
    let basic = format!("Basic {}", STANDARD.encode("app:s%C3%A9cret%2B%2F"));
    if headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(&basic)
    {
        return refuse("invalid_client");
    }
    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
        || form.get("redirect_uri").map(String::as_str)
            != Some("https://app.example.com/auth/callback")
    {
        return refuse("invalid_request");
    }
    let Some((challenge, nonce)) = p.codes.lock().unwrap().remove(&form["code"]) else {
        return refuse("invalid_grant");
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != challenge {
        return refuse("invalid_grant");
    }
    let mut claims = json!({
        "iss": p.issuer,
        "sub": "0d1f",
        "aud": "app",
        "exp": 4_000_000_000_i64,
        "nonce": nonce,
        "preferred_username": "ada",
        "email": "ada@example.com",
        "email_verified": true,
        "name": "Ada",
        "groups": ["admins"],
    });
    if let Some(Value::Object(changes)) = p.tamper.lock().unwrap().take() {
        claims.as_object_mut().unwrap().extend(changes);
    }
    let part = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
    let id_token = format!("{}.{}.sig", part(&json!({"alg": "RS256"})), part(&claims));
    Json(json!({"access_token": "at", "token_type": "Bearer", "id_token": id_token}))
        .into_response()
}

async fn provider(names_itself: bool) -> (Provider, SignIn) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = Provider {
        issuer: format!("http://{}", listener.local_addr().unwrap()),
        names_itself,
        ..Provider::default()
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/token", post(token))
        .with_state(provider.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let sign_in = SignIn::new(Settings {
        issuer: format!("{}/", provider.issuer),
        client_id: "app".into(),
        client_secret: "sécret+/".into(),
        redirect_uri: "https://app.example.com/auth/callback".into(),
    })
    .unwrap();
    (provider, sign_in)
}

/// A try started at `then`: the browser's cookie, and the provider's code
/// for it, which it then answers with `state`.
struct Tried {
    cookies: HeaderMap,
    state: String,
    code: String,
}

async fn try_to(provider: &Provider, sign_in: &SignIn, then: &str) -> Tried {
    let start = sign_in.start(then).await.unwrap();
    let location = url::Url::parse(&start.location).unwrap();
    assert_eq!(
        location.as_str().split('?').next(),
        Some(&*format!("{}/authorize", provider.issuer))
    );
    let asked: HashMap<_, _> = location.query_pairs().into_owned().collect();
    assert_eq!(asked["response_type"], "code");
    assert_eq!(asked["client_id"], "app");
    assert_eq!(
        asked["redirect_uri"],
        "https://app.example.com/auth/callback"
    );
    assert_eq!(asked["scope"], "openid profile email groups");
    assert_eq!(asked["code_challenge_method"], "S256");
    let code = format!("code-{}", asked["state"]);
    provider.codes.lock().unwrap().insert(
        code.clone(),
        (asked["code_challenge"].clone(), asked["nonce"].clone()),
    );
    let mut cookies = HeaderMap::new();
    let sent = start.cookie.split(';').next().unwrap();
    cookies.insert(header::COOKIE, sent.parse().unwrap());
    Tried {
        cookies,
        state: asked["state"].clone(),
        code,
    }
}

fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

#[tokio::test]
async fn someone_signs_in() {
    let (provider, sign_in) = provider(true).await;
    let tried = try_to(&provider, &sign_in, "/games?sort=new").await;
    let answer = query(&[
        ("code", &tried.code),
        ("state", &tried.state),
        ("iss", &provider.issuer),
    ]);
    let finished = sign_in.finish(Some(&answer), &tried.cookies).await.unwrap();
    assert_eq!(finished.then, "/games?sort=new");
    assert_eq!(finished.person.subject, "0d1f");
    assert_eq!(finished.person.username.as_deref(), Some("ada"));
    assert_eq!(finished.person.email.as_deref(), Some("ada@example.com"));
    assert!(finished.person.email_verified);
    assert_eq!(finished.person.groups, ["admins"]);
    // An app on https gets the __Host- cookie, cleared now.
    assert!(
        finished.cookie.starts_with("__Host-sign-in=;"),
        "{}",
        finished.cookie
    );
    assert!(finished.cookie.contains("Max-Age=0"));
    // The code works once.
    let again = sign_in.finish(Some(&answer), &tried.cookies).await;
    assert!(
        matches!(again, Err(Error::Provider(ref s)) if s.contains("invalid_grant")),
        "{again:?}"
    );
}

#[tokio::test]
async fn a_path_elsewhere_goes_home() {
    let (provider, sign_in) = provider(false).await;
    let tried = try_to(&provider, &sign_in, "//elsewhere.example/").await;
    let answer = query(&[("code", &tried.code), ("state", &tried.state)]);
    let finished = sign_in.finish(Some(&answer), &tried.cookies).await.unwrap();
    assert_eq!(finished.then, "/");
}

#[tokio::test]
async fn an_answer_for_no_try_here_is_expired() {
    let (provider, sign_in) = provider(false).await;
    let tried = try_to(&provider, &sign_in, "/").await;
    let other = try_to(&provider, &sign_in, "/").await;
    // Another try's state, no cookie, or no state at all.
    let answer = query(&[("code", &tried.code), ("state", &other.state)]);
    assert_eq!(
        sign_in
            .finish(Some(&answer), &tried.cookies)
            .await
            .unwrap_err(),
        Error::Expired
    );
    let answer = query(&[("code", &tried.code), ("state", &tried.state)]);
    assert_eq!(
        sign_in
            .finish(Some(&answer), &HeaderMap::new())
            .await
            .unwrap_err(),
        Error::Expired
    );
    assert_eq!(
        sign_in.finish(None, &tried.cookies).await.unwrap_err(),
        Error::Expired
    );
}

#[tokio::test]
async fn the_provider_saying_no() {
    let (_, sign_in) = provider(true).await;
    let answer = query(&[
        ("error", "access_denied"),
        ("error_description", "Not in the group"),
        ("state", "x"),
    ]);
    assert_eq!(
        sign_in
            .finish(Some(&answer), &HeaderMap::new())
            .await
            .unwrap_err(),
        Error::Refused {
            error: "access_denied".into(),
            description: Some("Not in the group".into())
        }
    );
}

#[tokio::test]
async fn the_issuer_is_checked_in_the_answer() {
    let (provider, sign_in) = provider(true).await;
    for iss in [None, Some("https://elsewhere.example")] {
        let tried = try_to(&provider, &sign_in, "/").await;
        let mut pairs = vec![
            ("code", tried.code.as_str()),
            ("state", tried.state.as_str()),
        ];
        pairs.extend(iss.map(|iss| ("iss", iss)));
        let error = sign_in
            .finish(Some(&query(&pairs)), &tried.cookies)
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Provider(ref s) if s.contains("issuer")),
            "{error:?}"
        );
    }
}

#[tokio::test]
async fn the_id_token_is_checked() {
    let (provider, sign_in) = provider(false).await;
    for (changes, why) in [
        (json!({"nonce": "another"}), "another try"),
        (json!({"aud": "other-app"}), "is for"),
        (json!({"iss": "https://elsewhere.example"}), "is from"),
        (json!({"exp": 1}), "expired"),
    ] {
        let tried = try_to(&provider, &sign_in, "/").await;
        *provider.tamper.lock().unwrap() = Some(changes);
        let answer = query(&[("code", &tried.code), ("state", &tried.state)]);
        let error = sign_in
            .finish(Some(&answer), &tried.cookies)
            .await
            .unwrap_err();
        assert!(
            matches!(error, Error::Provider(ref s) if s.contains(why)),
            "{error:?} lacks {why:?}"
        );
    }
}

#[tokio::test]
async fn a_provider_naming_another_issuer_is_refused() {
    let (provider, _) = provider(false).await;
    let sign_in = SignIn::new(Settings {
        // Its discovery document says it's http://127.0.0.1:port, not this.
        issuer: provider.issuer.replace("127.0.0.1", "localhost"),
        client_id: "app".into(),
        client_secret: "s".into(),
        redirect_uri: "https://app.example.com/auth/callback".into(),
    })
    .unwrap();
    let error = sign_in.start("/").await.unwrap_err();
    assert!(
        matches!(error, Error::Provider(ref s) if s.contains("names the issuer")),
        "{error:?}"
    );
}

#[tokio::test]
async fn a_provider_that_is_down_is_asked_again() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let sign_in = SignIn::new(Settings {
        issuer: format!("http://{address}"),
        client_id: "app".into(),
        client_secret: "s".into(),
        redirect_uri: "http://localhost/auth/callback".into(),
    })
    .unwrap();
    assert!(matches!(sign_in.start("/").await, Err(Error::Provider(_))));
    // Up now, at that address.
    let listener = tokio::net::TcpListener::bind(address).await.unwrap();
    let provider = Provider {
        issuer: format!("http://{address}"),
        ..Provider::default()
    };
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .with_state(provider);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let start = sign_in.start("/").await.unwrap();
    // Served over plain http: the cookie's plain too.
    assert!(start.cookie.starts_with("sign-in=") && !start.cookie.contains("Secure"));
}

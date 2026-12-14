//! The test provider, as an app's tests use it.
#![cfg(feature = "testing")]

use axum::http::{HeaderMap, header};
use sign_in::testing::TestProvider;
use sign_in::{Error, Person, SignIn};

fn cookies(start: &sign_in::Start) -> HeaderMap {
    let mut cookies = HeaderMap::new();
    let sent = start.cookie.split(';').next().unwrap();
    cookies.insert(header::COOKIE, sent.parse().unwrap());
    cookies
}

#[tokio::test]
async fn signs_in_whoever_the_test_says() {
    let provider = TestProvider::start().await;
    let sign_in = SignIn::new(provider.settings("http://localhost/auth/callback")).unwrap();
    let start = sign_in.start("/somewhere").await.unwrap();
    assert!(start.location.starts_with(provider.issuer()));
    let ada = Person {
        groups: vec!["admins".into()],
        ..Person::named("ada")
    };
    let answer = provider.answer(&start.location, &ada);
    let finished = sign_in
        .finish(Some(&answer), &cookies(&start))
        .await
        .unwrap();
    assert_eq!(finished.person, ada);
    assert_eq!(finished.then, "/somewhere");
    assert_eq!(ada.subject, "subject-ada");
    assert_eq!(ada.email.as_deref(), Some("ada@example.com"));
    // Its code works once.
    assert!(matches!(
        sign_in.finish(Some(&answer), &cookies(&start)).await,
        Err(Error::Provider(_))
    ));
}

#[tokio::test]
async fn says_no_when_asked_to() {
    let provider = TestProvider::start().await;
    let sign_in = SignIn::new(provider.settings("http://localhost/auth/callback")).unwrap();
    let start = sign_in.start("/").await.unwrap();
    let answer = provider.refusal(&start.location);
    assert!(matches!(
        sign_in.finish(Some(&answer), &cookies(&start)).await,
        Err(Error::Refused { error, .. }) if error == "access_denied"
    ));
}

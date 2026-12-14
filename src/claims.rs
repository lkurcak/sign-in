//! The ID token's claims, and the checks on them (OpenID Connect Core,
//! 3.1.3.7). Its signature isn't checked: it came straight from the token
//! endpoint over TLS (point 6 there).

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::{Error, Person};

/// How far the provider's clock may be ahead of ours, in seconds.
const LEEWAY: i64 = 60;

/// The claims read from an ID token.
#[derive(Debug, Deserialize)]
pub(crate) struct IdToken {
    iss: String,
    sub: String,
    aud: Audience,
    azp: Option<String>,
    exp: i64,
    nonce: Option<String>,
    preferred_username: Option<String>,
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
    name: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

/// `aud`: one client, or several.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Several(Vec<String>),
}

/// Seconds since 1970, for `exp`.
pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() as i64)
}

impl IdToken {
    /// The claims of a compact JWT: its middle part.
    pub fn read(token: &str) -> Result<Self, Error> {
        let bad = |why: &str| Error::Provider(format!("the ID token {why}"));
        let mut parts = token.split('.');
        let (Some(_header), Some(payload), Some(_signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(bad("isn't a JWT"));
        };
        let json = URL_SAFE_NO_PAD
            .decode(payload.trim_end_matches('='))
            .map_err(|_| bad("isn't base64url"))?;
        serde_json::from_slice(&json).map_err(|e| bad(&format!("lacks a claim it needs: {e}")))
    }

    /// Who it says signed in, if it's from `issuer`, for `client_id`, still
    /// valid at `now`, and for the try with `nonce`.
    pub fn check(
        self,
        issuer: &str,
        client_id: &str,
        nonce: &str,
        now: i64,
    ) -> Result<Person, Error> {
        let bad = |why: String| Err(Error::Provider(format!("the ID token {why}")));
        if self.iss != issuer {
            return bad(format!("is from {:?}, not {issuer:?}", self.iss));
        }
        let audience = match &self.aud {
            Audience::One(one) => std::slice::from_ref(one),
            Audience::Several(several) => several.as_slice(),
        };
        if !audience.iter().any(|aud| aud == client_id) {
            return bad(format!("is for {audience:?}, not {client_id:?}"));
        }
        // With other audiences too, the party it was issued to has to be us.
        if (audience.len() > 1 || self.azp.is_some()) && self.azp.as_deref() != Some(client_id) {
            return bad(format!("was issued to {:?}, not {client_id:?}", self.azp));
        }
        if self.exp + LEEWAY <= now {
            return bad(format!("expired {} seconds ago", now - self.exp));
        }
        if self.nonce.as_deref() != Some(nonce) {
            return bad("is for another try (its nonce)".into());
        }
        if self.sub.is_empty() {
            return bad("names nobody (its sub is empty)".into());
        }
        Ok(Person {
            subject: self.sub,
            username: self.preferred_username.filter(|s| !s.is_empty()),
            email: self.email.filter(|s| !s.is_empty()),
            email_verified: self.email_verified,
            name: self.name.filter(|s| !s.is_empty()),
            groups: self.groups,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const ISSUER: &str = "https://id.example.com";
    const NOW: i64 = 1_800_000_000;

    fn claims() -> Value {
        json!({
            "iss": ISSUER,
            "sub": "d6d28692-0c46-4e58-b105-64ee6659271a",
            "aud": "app",
            "exp": NOW + 3600,
            "iat": NOW,
            "nonce": "n0nce",
            "preferred_username": "ada",
            "email": "ada@example.com",
            "email_verified": true,
            "name": "Ada Lovelace",
            "groups": ["admins"],
        })
    }

    fn jwt(claims: &Value) -> String {
        let part = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        format!(
            "{}.{}.c2lnbmF0dXJl",
            part(&json!({"alg": "RS256"})),
            part(claims)
        )
    }

    fn check(claims: &Value) -> Result<Person, Error> {
        IdToken::read(&jwt(claims))?.check(ISSUER, "app", "n0nce", NOW)
    }

    fn with(change: impl FnOnce(&mut Value)) -> Value {
        let mut claims = claims();
        change(&mut claims);
        claims
    }

    fn refused(claims: &Value, why: &str) {
        match check(claims) {
            Err(Error::Provider(said)) => assert!(said.contains(why), "{said} lacks {why:?}"),
            other => panic!("{other:?}, against {why:?}"),
        }
    }

    #[test]
    fn a_good_token_says_who() {
        assert_eq!(
            check(&claims()).unwrap(),
            Person {
                subject: "d6d28692-0c46-4e58-b105-64ee6659271a".into(),
                username: Some("ada".into()),
                email: Some("ada@example.com".into()),
                email_verified: true,
                name: Some("Ada Lovelace".into()),
                groups: vec!["admins".into()],
            }
        );
        // Only who it is is needed; empty claims are none.
        let bare = json!({"iss": ISSUER, "sub": "x", "aud": ["app"], "exp": NOW, "nonce": "n0nce", "email": ""});
        let person = check(&bare).unwrap();
        assert_eq!((person.username, person.email), (None, None));
        assert!(!person.email_verified && person.groups.is_empty());
    }

    #[test]
    fn checks() {
        refused(
            &with(|c| c["iss"] = json!("https://elsewhere.example")),
            "is from",
        );
        refused(&with(|c| c["aud"] = json!("other")), "is for [\"other\"]");
        refused(&with(|c| c["aud"] = json!(["other", "third"])), "is for");
        // Several audiences need azp to be us.
        refused(
            &with(|c| c["aud"] = json!(["app", "other"])),
            "was issued to None",
        );
        let ours = with(|c| {
            c["aud"] = json!(["app", "other"]);
            c["azp"] = json!("app");
        });
        assert!(check(&ours).is_ok());
        refused(&with(|c| c["azp"] = json!("other")), "was issued to");
        refused(
            &with(|c| c["exp"] = json!(NOW - LEEWAY)),
            "expired 60 seconds ago",
        );
        assert!(check(&with(|c| c["exp"] = json!(NOW - LEEWAY + 1))).is_ok());
        refused(&with(|c| c["nonce"] = json!("other")), "another try");
        refused(
            &with(|c| drop(c.as_object_mut().unwrap().remove("nonce"))),
            "another try",
        );
        refused(&with(|c| c["sub"] = json!("")), "names nobody");
        refused(
            &with(|c| drop(c.as_object_mut().unwrap().remove("sub"))),
            "lacks a claim",
        );
    }

    #[test]
    fn only_jwts_are_read() {
        for token in ["", "a.b", "a.b.c.d", "a.!!!.c"] {
            assert!(IdToken::read(token).is_err(), "{token:?}");
        }
        // Padding some encoders leave on is fine.
        let padded = jwt(&claims()).replace(".c2ln", "==.c2ln");
        assert!(IdToken::read(&padded).is_ok());
    }
}

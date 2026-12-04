use crate::{APP, AUDIENCE, Error, Result, digest};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Identity {
    pub user: String,
    pub organization: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LeaseBinding {
    pub identity: Identity,
    pub installation: String,
    pub key: String,
}

impl LeaseBinding {
    pub fn proof(&self, now: i64, nonce: &str, purpose: &str) -> Value {
        json!({"sub":self.identity.user,"org_id":self.identity.organization,
            "install_id":self.installation,"key_id":self.key,"aud":AUDIENCE,
            "iat":now,"nonce":nonce,"purpose":purpose})
    }
    pub fn challenge_request(&self) -> Value {
        json!({"app":APP,"install_id":self.installation,"key_id":self.key})
    }
}

pub fn check_lease_claims(claims: &Value, binding: &LeaseBinding, thumbprint: &str, now: i64, previous: i64) -> Result<i64> {
    if now < previous {
        return Err(Error::Clock);
    }
    let iat = claims["iat"].as_i64().ok_or(Error::Invalid)?;
    let exp = claims["exp"].as_i64().ok_or(Error::Invalid)?;
    if now < 0
        || iat < 0
        || exp <= iat
        || exp.saturating_sub(iat) > 1_209_600
        || iat > now
        || exp <= now
        || claims["iss"] != "auth.chibitek.com"
        || claims["typ"] != "chieos-lease+jwt"
        || claims["aud"] != AUDIENCE
        || claims["sub"] != binding.identity.user
        || claims["org_id"] != binding.identity.organization
        || claims["install_id"] != binding.installation
        || claims["key_id"] != binding.key
        || claims["cnf"]["jkt"] != thumbprint
        || claims["policy_version"] != 1
    {
        return Err(Error::Denied);
    }
    Ok(exp)
}

/// A closed allowlist: no arbitrary methods, hosts, queries, redirects or MCP routes.
pub fn native_request_digest(method: &str, path: &str, authorization: &str, body: &[u8]) -> Result<String> {
    if method != "POST"
        || !matches!(path, "/api/ask-bill/chat" | "/api/ask-bill/memory/recall" | "/api/ask-bill/memory/write")
        || !authorization.starts_with("Bearer ")
        || authorization.len() <= 7
        || authorization.contains(['\r', '\n'])
        || serde_json::from_slice::<Value>(body).is_err()
    {
        return Err(Error::Denied);
    }
    Ok(digest(format!("stiki.native-request.v1\nPOST\n{path}\n{}\n{}", digest(authorization), digest(body))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{InstallationKey, Pkce};

    #[test]
    fn native_boundary_denies_route_method_and_payload_substitution() {
        for path in ["/api/ask-bill/chat", "/api/ask-bill/memory/recall", "/api/ask-bill/memory/write"] {
            let hash = native_request_digest("POST", path, "Bearer session", b"{}").unwrap();
            assert_ne!(hash, native_request_digest("POST", path, "Bearer other", b"{}").unwrap());
            assert_ne!(hash, native_request_digest("POST", path, "Bearer session", b"{\"content\":\"x\"}").unwrap());
            assert!(native_request_digest("GET", path, "Bearer session", b"{}").is_err());
        }
        for path in ["/mcp", "/api/ask-bill/raw", "/api/ask-bill/chat?tool=execute", "https://evil.invalid/api/ask-bill/chat", "/api/ask-bill/chat/"] {
            assert!(native_request_digest("POST", path, "Bearer session", b"{}").is_err());
        }
        assert!(native_request_digest("POST", "/api/ask-bill/chat", "Bearer session", b"not json").is_err());
    }

    #[test]
    fn possession_is_key_nonce_and_claim_bound() {
        let key = InstallationKey::generate().unwrap();
        let claims = json!({"nonce":crate::random_nonce().unwrap(),"purpose":"offline-verify"});
        let proof = key.sign_jws(&claims).unwrap();
        key.verify_possession(&proof, &claims).unwrap();
        assert!(InstallationKey::generate().unwrap().verify_possession(&proof, &claims).is_err());
        let mut other = claims.clone();
        other["nonce"] = json!(crate::random_nonce().unwrap());
        assert!(key.verify_possession(&proof, &other).is_err());
        assert_eq!(key.thumbprint().unwrap(), InstallationKey::restore(&key.secret()).unwrap().thumbprint().unwrap());
    }

    #[test]
    fn callback_requires_exact_destination_and_one_code() {
        assert!(Pkce::new().unwrap().exchange("chieos-photo://auth/callback?code=abc").is_ok());
        for callback in [
            "chieos-pdf://auth/callback?code=abc",
            "chieos-photo://auth/callback?code=a&code=b",
            "chieos-photo://evil/callback?code=a",
            "chieos-photo://auth/callback?code=a#error",
            "chieos-photo://auth/callback?error=denied",
        ] {
            assert!(Pkce::new().unwrap().exchange(callback).is_err());
        }
    }

    #[test]
    fn lease_checks_clock_expiry_and_every_binding() {
        let binding =
            LeaseBinding { identity: Identity { user: "user".into(), organization: "org".into() }, installation: "install".into(), key: "key".into() };
        let claims = json!({"iss":"auth.chibitek.com","typ":"chieos-lease+jwt","aud":AUDIENCE,
            "sub":"user","org_id":"org","install_id":"install","key_id":"key","cnf":{"jkt":"thumb"},"policy_version":1,"iat":100,"exp":200});
        assert_eq!(check_lease_claims(&claims, &binding, "thumb", 150, 149).unwrap(), 200);
        assert!(matches!(check_lease_claims(&claims, &binding, "thumb", 150, 151), Err(Error::Clock)));
        assert!(check_lease_claims(&claims, &binding, "thumb", 200, 150).is_err());
        for field in ["iss", "typ", "aud", "sub", "org_id", "install_id", "key_id", "cnf", "policy_version", "iat", "exp"] {
            let mut altered = claims.clone();
            altered[field] = Value::Null;
            assert!(check_lease_claims(&altered, &binding, "thumb", 150, 149).is_err(), "{field}");
        }
        let mut long = claims;
        long["exp"] = json!(1_209_701);
        assert!(check_lease_claims(&long, &binding, "thumb", 150, 149).is_err());
    }
}

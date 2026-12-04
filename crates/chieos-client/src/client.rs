use crate::{
    APP, CALLBACK, Error, Identity, LeaseBinding, ORIGIN, Pkce, Result, SecureState, check_lease_claims, digest, native_request_digest, offline_access,
    random_nonce, verify_rs256,
};
use serde_json::{Value, json};
use std::time::Duration;

/// Owned by one background worker, never shared with the rendering thread.
pub struct Client {
    agent: ureq::Agent,
    state: SecureState,
    pending: Option<Pkce>,
}

impl Client {
    pub fn open(now: i64) -> Result<Self> {
        let agent =
            ureq::Agent::config_builder().max_redirects(0).http_status_as_error(false).timeout_global(Some(Duration::from_secs(45))).build().new_agent();
        Ok(Self { agent, state: SecureState::load(now)?, pending: None })
    }

    pub fn sign_in_url(&mut self, provider: &str) -> Result<String> {
        if !matches!(provider, "google" | "microsoft") {
            return Err(Error::Invalid);
        }
        let pkce = Pkce::new()?;
        let mut url = url::Url::parse(&format!("{ORIGIN}/auth/{provider}")).map_err(|_| Error::Invalid)?;
        url.query_pairs_mut()
            .append_pair("native", "1")
            .append_pair("platform", APP)
            .append_pair("return_url", CALLBACK)
            .append_pair("app_challenge", &pkce.challenge());
        self.pending = Some(pkce);
        Ok(url.into())
    }

    pub fn accept_callback(&mut self, callback: &str, now: i64) -> Result<i64> {
        let exchange = self.pending.take().ok_or(Error::Invalid)?.exchange(callback)?;
        let response = self.post("/auth/native/exchange", &exchange, false, None)?;
        self.accept_session(&response, now)?;
        self.enroll(now)?;
        self.renew(now)
    }

    fn fetch_keys(&self) -> Result<Value> {
        let mut response = self.agent.get(format!("{ORIGIN}/api/jwks")).call().map_err(|_| Error::Network)?;
        if response.status().as_u16() != 200 {
            return Err(Error::Http(response.status().as_u16()));
        }
        let bytes = response.body_mut().with_config().limit(128 * 1024).read_to_vec().map_err(|_| Error::Network)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)
    }

    fn accept_session(&mut self, response: &Value, now: i64) -> Result<()> {
        let access = string(response, "access_token")?;
        let durable = string(response, "durable_session")?;
        if response["token_type"] != "Bearer" {
            return Err(Error::Invalid);
        }
        // Keep the rotated credential even if verification below fails, so a key-fetch
        // outage past Stiki's reuse grace cannot strand a revoked one and deny offline use.
        self.state.stage_rotation(durable, SecureState::save)?;
        let jwks = self.fetch_keys()?;
        let claims = verify_rs256(access, &jwks, None)?;
        if claims["iss"] != "auth.chibitek.com"
            || claims["native_app"] != APP
            || string(&claims, "sid").is_err()
            || claims["exp"].as_i64().is_none_or(|e| e <= now)
            || claims["iat"].as_i64().is_none_or(|i| i < 0 || i > now)
            || claims.get("typ").is_some()
        {
            return Err(Error::Denied);
        }
        let identity = Identity { user: string(&claims, "sub")?.into(), organization: string(&claims, "org_id")?.into() };
        if self.state.binding.as_ref().is_some_and(|b| b.identity != identity) {
            self.state.lease.clear();
            self.state.denied = true;
        }
        self.state.binding = Some(LeaseBinding { identity, installation: self.state.installation.clone(), key: self.state.key_id.clone() });
        self.state.access_token = access.into();
        self.state.jwks = jwks;
        self.state.save()
    }

    pub fn refresh(&mut self, now: i64) -> Result<()> {
        let response = self.post("/auth/native/refresh", &json!({"durable_session":self.state.durable_session}), false, None)?;
        self.accept_session(&response, now)
    }

    pub fn sign_out(&mut self) -> Result<()> {
        let result = self.post("/auth/native/logout", &json!({"durable_session":self.state.durable_session}), false, None);
        self.state.clear_session();
        self.state.save()?;
        result.map(|_| ())
    }

    pub fn offline_access(&mut self, now: i64) -> Result<i64> {
        offline_access(&mut self.state, now, SecureState::save)
    }

    fn binding(&self) -> Result<&LeaseBinding> {
        self.state.binding.as_ref().ok_or(Error::Denied)
    }

    fn challenge(&mut self) -> Result<Value> {
        let response = self.post("/api/atomic-installations/challenge", &self.binding()?.challenge_request(), true, None)?;
        self.check_binding(&response)?;
        if string(&response, "challenge_id").is_err() || string(&response, "challenge").is_err() {
            return Err(Error::Invalid);
        }
        Ok(response)
    }

    fn check_binding(&self, response: &Value) -> Result<()> {
        let binding = self.binding()?;
        if response["app"] != APP
            || response["user_id"] != binding.identity.user
            || response["org_id"] != binding.identity.organization
            || response["install_id"] != binding.installation
            || response["key_id"] != binding.key
            || response["role"] != "native_app"
            || !response["primary_bot_id"].is_null()
        {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn enroll(&mut self, now: i64) -> Result<()> {
        // A previous installation may already exist after a fresh browser sign-in.
        let verify = self.verify_installation(now);
        if verify.is_ok() {
            return Ok(());
        }
        // Only a positively unknown installation is eligible for enrollment.
        if !matches!(verify, Err(Error::Http(404))) {
            return verify;
        }
        let challenge = self.challenge()?;
        let b = self.binding()?;
        let text = format!(
            "stiki.native-install-enroll.v1\n{}\n{APP}\n{}\n{}\n{}\n{}",
            b.identity.user,
            b.installation,
            b.key,
            b.identity.organization,
            string(&challenge, "challenge")?
        );
        let key = self.state.key()?;
        let body = json!({"app":APP,"challenge_id":challenge["challenge_id"],"public_key":key.public_der()?,"signature":key.sign_der(&text)?});
        let response = self.post("/api/atomic-installations", &body, true, None)?;
        self.check_binding(&response["installation"])?;
        self.verify_installation(now)
    }

    pub fn verify_installation(&mut self, now: i64) -> Result<()> {
        self.advance_clock(now)?;
        let issued = chrono::DateTime::from_timestamp(now, 0).ok_or(Error::Clock)?.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let nonce = random_nonce()?;
        let b = self.binding()?;
        let text = format!(
            "stiki.native-install-attest.v1\n{}\n{APP}\n{}\n{}\n{}\n{APP}\n{nonce}\n{issued}",
            b.identity.user, b.installation, b.key, b.identity.organization
        );
        let body = json!({"app":APP,"install_id":b.installation,"key_id":b.key,"audience":APP,"nonce":nonce,"issued_at":issued,"signature":self.state.key()?.sign_der(&text)?});
        let response = self.post("/api/atomic-installations/verify", &body, true, None)?;
        if response["valid"] != true {
            self.state.refuse(SecureState::save)?;
            return Err(if response["reason"] == "unknown_installation" { Error::Http(404) } else { Error::Denied });
        }
        self.check_binding(&response)?;
        if response["audience"] != APP {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn lease_request(&mut self, now: i64, purpose: &str) -> Result<Value> {
        let challenge = self.challenge()?;
        let b = self.binding()?;
        let mut claims = b.proof(now, string(&challenge, "challenge")?, purpose);
        if purpose == "online-verify" {
            claims["lease_sha256"] = json!(digest(&self.state.lease));
        }
        let mut body = json!({"app":APP,"install_id":b.installation,"key_id":b.key,"challenge_id":challenge["challenge_id"],"attestation":self.state.key()?.sign_jws(&claims)?});
        if purpose == "online-verify" {
            body["lease"] = json!(self.state.lease);
        }
        Ok(body)
    }

    pub fn renew(&mut self, now: i64) -> Result<i64> {
        let previous = self.state.high_water;
        self.state.high_water = previous.max(now);
        self.state.save()?;
        if now < previous {
            return Err(Error::Clock);
        }
        let body = self.lease_request(now, "issue")?;
        let response = self.post("/api/chieos/lease", &body, true, None)?;
        if response["jwks_url"] != format!("{ORIGIN}/api/jwks") {
            return Err(Error::Invalid);
        }
        let lease = string(&response, "lease")?;
        let jwks = self.fetch_keys()?;
        let claims = verify_rs256(lease, &jwks, Some("chieos-lease+jwt"))?;
        let expiry = check_lease_claims(&claims, self.binding()?, &self.state.key()?.thumbprint()?, now, previous)?;
        if response["expires_at"] != expiry {
            return Err(Error::Invalid);
        }
        self.state.lease = lease.into();
        self.state.jwks = jwks;
        self.state.denied = false;
        self.state.save()?;
        self.offline_access(now)
    }

    pub fn reconcile(&mut self, now: i64) -> Result<i64> {
        self.advance_clock(now)?;
        self.refresh(now)?;
        self.verify_installation(now)?;
        let body = self.lease_request(now, "online-verify")?;
        let response = self.post("/api/chieos/lease/verify", &body, true, None)?;
        if response["valid"] != true {
            self.state.refuse(SecureState::save)?;
            return Err(Error::Denied);
        }
        self.offline_access(now)
    }

    pub fn chibi(&mut self, path: &str, body: &Value, now: i64) -> Result<Value> {
        self.advance_clock(now)?;
        let bytes = serde_json::to_vec(body).map_err(|_| Error::Invalid)?;
        let authorization = format!("Bearer {}", self.state.access_token);
        let hash = native_request_digest("POST", path, &authorization, &bytes)?;
        let challenge = self.challenge()?;
        let b = self.binding()?;
        let mut claims = b.proof(now, string(&challenge, "challenge")?, "native-request");
        claims["request_sha256"] = json!(hash);
        let header = serde_json::to_string(&json!({"app":APP,"install_id":b.installation,"key_id":b.key,
            "challenge_id":challenge["challenge_id"],"attestation":self.state.key()?.sign_jws(&claims)?}))
        .map_err(|_| Error::Invalid)?;
        if header.len() > 8192 {
            return Err(Error::Invalid);
        }
        self.post_bytes(path, &bytes, true, Some(&header))
    }

    fn advance_clock(&mut self, now: i64) -> Result<()> {
        let previous = self.state.high_water;
        self.state.high_water = previous.max(now);
        self.state.save()?;
        if now < previous || now < 0 {
            return Err(Error::Clock);
        }
        Ok(())
    }

    fn post(&mut self, path: &str, body: &Value, authenticated: bool, binding: Option<&str>) -> Result<Value> {
        self.post_bytes(path, &serde_json::to_vec(body).map_err(|_| Error::Invalid)?, authenticated, binding)
    }
    fn post_bytes(&mut self, path: &str, bytes: &[u8], authenticated: bool, binding: Option<&str>) -> Result<Value> {
        if !path.starts_with('/') || path.starts_with("//") || path.contains(['?', '#', '\\', '\r', '\n']) {
            return Err(Error::Invalid);
        }
        let mut request = self.agent.post(format!("{ORIGIN}{path}")).header("Content-Type", "application/json").header("Accept", "application/json");
        if authenticated {
            request = request.header("Authorization", format!("Bearer {}", self.state.access_token));
        }
        if let Some(binding) = binding {
            request = request.header("X-ChieOS-Binding", binding);
        }
        let mut response = request.send(bytes).map_err(|_| Error::Network)?;
        let status = response.status().as_u16();
        if matches!(status, 401 | 403) {
            self.state.refuse(SecureState::save)?;
        }
        if !(200..300).contains(&status) {
            return Err(Error::Http(status));
        }
        let bytes = response.body_mut().with_config().limit(4 * 1024 * 1024).read_to_vec().map_err(|_| Error::Network)?;
        let response: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
        if response["success"] == false {
            return Err(Error::Denied);
        }
        Ok(response)
    }
}

fn string<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value[name].as_str().filter(|s| !s.is_empty() && !s.contains(['\r', '\n'])).ok_or(Error::Invalid)
}

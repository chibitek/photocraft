use crate::{Error, InstallationKey, LeaseBinding, Result, check_lease_claims, digest, random_nonce, verify_rs256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroize;

/// One atomic Keychain record preserves token rotation and the monotonic clock together.
#[derive(Serialize, Deserialize)]
pub struct SecureState {
    pub installation: String,
    pub key_id: String,
    private_key: Vec<u8>,
    pub high_water: i64,
    pub denied: bool,
    pub binding: Option<LeaseBinding>,
    pub access_token: String,
    pub durable_session: String,
    pub lease: String,
    pub jwks: Value,
}

impl Drop for SecureState {
    fn drop(&mut self) {
        self.private_key.zeroize();
        self.access_token.zeroize();
        self.durable_session.zeroize();
        self.lease.zeroize();
    }
}

impl SecureState {
    pub fn new(now: i64) -> Result<Self> {
        if now < 0 {
            return Err(Error::Clock);
        }
        let key = InstallationKey::generate()?;
        Ok(Self {
            installation: random_nonce()?,
            key_id: random_nonce()?,
            private_key: key.secret().to_vec(),
            high_water: now,
            denied: true,
            binding: None,
            access_token: String::new(),
            durable_session: String::new(),
            lease: String::new(),
            jwks: Value::Null,
        })
    }
    pub fn key(&self) -> Result<InstallationKey> {
        InstallationKey::restore(&self.private_key)
    }

    /// Callers serialize all access through a single worker. A missing item is the only
    /// condition that initializes a record; malformed or inaccessible items fail closed.
    #[cfg(target_os = "macos")]
    pub fn load(now: i64) -> Result<Self> {
        use security_framework::passwords::get_generic_password;
        match get_generic_password(crate::KEYCHAIN_SERVICE, crate::KEYCHAIN_ACCOUNT) {
            Ok(bytes) => {
                let bytes = zeroize::Zeroizing::new(bytes);
                serde_json::from_slice(&bytes).map_err(|_| Error::Storage)
            }
            Err(error) if error.code() == -25300 => {
                let state = Self::new(now)?;
                state.save()?;
                Ok(state)
            }
            Err(_) => Err(Error::Storage),
        }
    }

    #[cfg(target_os = "macos")]
    pub fn save(&self) -> Result<()> {
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::Storage)?);
        security_framework::passwords::set_generic_password(crate::KEYCHAIN_SERVICE, crate::KEYCHAIN_ACCOUNT, &bytes).map_err(|_| Error::Storage)
    }

    pub fn refuse(&mut self, persist: impl FnOnce(&Self) -> Result<()>) -> Result<()> {
        self.denied = true;
        persist(self)
    }

    /// Stiki rotates the durable session on every exchange or refresh and honors the previous
    /// one only briefly, so the replacement is persisted before anything that can fail (key
    /// fetch, signature or claim checks). It authorizes nothing by itself: the access token,
    /// binding, lease and denial flag stay as they were until the new claims verify.
    pub fn stage_rotation(&mut self, durable: &str, persist: impl FnOnce(&Self) -> Result<()>) -> Result<()> {
        self.durable_session.zeroize();
        self.durable_session = durable.into();
        persist(self)
    }

    pub fn clear_session(&mut self) {
        self.access_token.zeroize();
        self.access_token.clear();
        self.durable_session.zeroize();
        self.durable_session.clear();
        self.lease.zeroize();
        self.lease.clear();
        self.binding = None;
        self.denied = true;
        // Installation key and high-water mark survive sign-out and lease renewal.
    }
}

/// Persistence happens before every result, including malformed leases and refusals.
/// Each attempt generates and consumes its verifier nonce locally; none is reusable.
pub fn offline_access(state: &mut SecureState, now: i64, persist: impl FnOnce(&SecureState) -> Result<()>) -> Result<i64> {
    let previous = state.high_water;
    state.high_water = previous.max(now);
    persist(state)?;
    if now < previous {
        return Err(Error::Clock);
    }
    if state.denied {
        return Err(Error::Denied);
    }
    let binding = state.binding.as_ref().ok_or(Error::Denied)?;
    let claims = verify_rs256(&state.lease, &state.jwks, Some("chieos-lease+jwt"))?;
    let key = state.key()?;
    let expires = check_lease_claims(&claims, binding, &key.thumbprint()?, now, previous)?;
    let nonce = random_nonce()?;
    let mut expected = binding.proof(now, &nonce, "offline-verify");
    expected["lease_sha256"] = Value::String(digest(&state.lease));
    let proof = key.sign_jws(&expected)?;
    key.verify_possession(&proof, &expected)?;
    Ok(expires)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotation_is_persisted_without_authorizing_anything() {
        let mut state = SecureState::new(100).unwrap();
        state.access_token = "old-access".into();
        state.durable_session = "old-durable".into();
        let mut saved = None;
        state
            .stage_rotation("new-durable", |s| {
                saved = Some((s.durable_session.clone(), s.access_token.clone(), s.denied, s.binding.is_none()));
                Ok(())
            })
            .unwrap();
        assert_eq!(saved, Some(("new-durable".into(), "old-access".into(), true, true)));
        assert_eq!(state.durable_session, "new-durable");
        assert!(matches!(state.stage_rotation("newer", |_| Err(Error::Storage)), Err(Error::Storage)));
    }

    #[test]
    fn failures_persist_high_water_and_signout_never_resets_it() {
        let mut state = SecureState::new(100).unwrap();
        let mut saved = 0;
        assert!(
            offline_access(&mut state, 200, |s| {
                saved = s.high_water;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(saved, 200);
        assert!(matches!(
            offline_access(&mut state, 150, |s| {
                assert_eq!(s.high_water, 200);
                Ok(())
            }),
            Err(Error::Clock)
        ));
        state.clear_session();
        assert_eq!(state.high_water, 200);
        assert!(matches!(offline_access(&mut state, 201, |_| Err(Error::Storage)), Err(Error::Storage)));
    }
}

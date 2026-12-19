use crate::{Error, InstallationKey, LeaseBinding, Result, check_lease_claims, digest, random_nonce, verify_rs256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroize;

static PROCESS_DENIED: AtomicBool = AtomicBool::new(false);

// Only secure-state operations hold this lock; network requests never do.
#[cfg(target_os = "macos")]
static STORAGE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
    pub fn advance_clock(&mut self, request_start: i64, clock: impl FnOnce() -> i64, persist: impl FnOnce(&mut Self) -> Result<()>) -> Result<i64> {
        let now = clock();
        let previous = self.high_water.max(request_start);
        self.high_water = previous.max(now);
        persist(self)?;
        if now < self.high_water || now < 0 {
            return Err(Error::Clock);
        }
        Ok(now)
    }

    pub fn key(&self) -> Result<InstallationKey> {
        InstallationKey::restore(&self.private_key)
    }

    /// A missing item is the only
    /// condition that initializes a record; malformed or inaccessible items fail closed.
    #[cfg(target_os = "macos")]
    pub fn load(now: i64) -> Result<Self> {
        let _guard = STORAGE_LOCK.lock().map_err(|_| Error::Storage)?;
        Self::load_locked(now)
    }

    #[cfg(target_os = "macos")]
    fn load_locked(now: i64) -> Result<Self> {
        use security_framework::passwords::get_generic_password;
        match get_generic_password(crate::KEYCHAIN_SERVICE, crate::KEYCHAIN_ACCOUNT) {
            Ok(bytes) => {
                let bytes = zeroize::Zeroizing::new(bytes);
                serde_json::from_slice(&bytes).map_err(|_| Error::Storage)
            }
            Err(error) if error.code() == -25300 => {
                let state = Self::new(now)?;
                state.save_locked()?;
                Ok(state)
            }
            Err(_) => Err(Error::Storage),
        }
    }

    #[cfg(target_os = "macos")]
    pub fn save(&mut self) -> Result<()> {
        let _guard = STORAGE_LOCK.lock().map_err(|_| Error::Storage)?;
        let persisted = Self::load_locked(self.high_water)?;
        self.high_water = self.high_water.max(persisted.high_water);
        self.save_locked()
    }

    #[cfg(target_os = "macos")]
    fn save_locked(&self) -> Result<()> {
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(self).map_err(|_| Error::Storage)?);
        security_framework::passwords::set_generic_password(crate::KEYCHAIN_SERVICE, crate::KEYCHAIN_ACCOUNT, &bytes).map_err(|_| Error::Storage)
    }

    pub fn refuse(&mut self, persist: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        persist_access_decision(self, true, &PROCESS_DENIED, persist)
    }

    /// Only call after verifying fresh online authorization. Persistence must succeed
    /// before the process-local refusal can be cleared.
    pub(crate) fn authorize(&mut self, persist: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        persist_access_decision(self, false, &PROCESS_DENIED, persist)
    }

    pub fn clear_session(&mut self) {
        PROCESS_DENIED.store(true, Ordering::SeqCst);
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

fn persist_access_decision(state: &mut SecureState, denied: bool, latch: &AtomicBool, persist: impl FnOnce(&mut SecureState) -> Result<()>) -> Result<()> {
    // Fail closed even if secure storage cannot record the new decision.
    latch.store(true, Ordering::SeqCst);
    state.denied = denied;
    if let Err(error) = persist(state) {
        state.denied = true;
        return Err(error);
    }
    if !denied {
        latch.store(false, Ordering::SeqCst);
    }
    Ok(())
}

/// Whether this process has refused or dropped access (sign-out, a refusal, a failed or
/// partial account change) since access was last verified online. Cheap: reads one flag and
/// never touches the Keychain, so a cached editing approval can consult it on every edit.
pub fn access_denied_in_process() -> bool {
    PROCESS_DENIED.load(Ordering::SeqCst)
}

fn check_process_denial(latch: &AtomicBool) -> Result<()> {
    if latch.load(Ordering::SeqCst) { Err(Error::Denied) } else { Ok(()) }
}

/// Persistence happens before every result, including malformed leases and refusals.
/// Each attempt generates and consumes its verifier nonce locally; none is reusable.
pub fn offline_access(state: &mut SecureState, now: i64, persist: impl FnOnce(&mut SecureState) -> Result<()>) -> Result<i64> {
    let previous = state.high_water;
    state.high_water = previous.max(now);
    persist(state)?;
    if now < previous || now < state.high_water {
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

/// Validate the latest persisted lease without waiting for the network worker.
#[cfg(target_os = "macos")]
pub fn stored_offline_access(now: i64) -> Result<i64> {
    check_process_denial(&PROCESS_DENIED)?;
    let _guard = STORAGE_LOCK.lock().map_err(|_| Error::Storage)?;
    let mut state = SecureState::load_locked(now)?;
    let result = offline_access(&mut state, now, |state| state.save_locked());
    check_process_denial(&PROCESS_DENIED)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn failed_denial_write_remains_denied_after_storage_recovers() {
        let latch = AtomicBool::new(false);
        let mut worker = SecureState::new(100).unwrap();
        worker.denied = false;
        let mut stored_denied = false;
        assert!(matches!(persist_access_decision(&mut worker, true, &latch, |_| Err(Error::Storage)), Err(Error::Storage)));
        assert!(!stored_denied);
        assert!(worker.denied);
        // A subsequent successful storage operation cannot lift the process denial.
        assert!(worker.advance_clock(100, || 101, |_| Ok(())).is_ok());
        assert!(matches!(check_process_denial(&latch), Err(Error::Denied)));
        assert!(persist_access_decision(&mut worker, false, &latch, |_| Err(Error::Storage)).is_err());
        assert!(matches!(check_process_denial(&latch), Err(Error::Denied)));
        persist_access_decision(&mut worker, false, &latch, |state| {
            stored_denied = state.denied;
            Ok(())
        })
        .unwrap();
        assert!(!stored_denied);
        assert!(check_process_denial(&latch).is_ok());
    }

    #[test]
    fn response_time_advances_across_seconds_without_resetting_clock_guard() {
        let mut state = SecureState::new(100).unwrap();
        let response_time = state.advance_clock(100, || 102, |_| Ok(())).unwrap();
        assert!(101 <= response_time);
        assert_eq!(state.high_water, response_time);
        assert!(matches!(state.advance_clock(102, || 101, |_| Ok(())), Err(Error::Clock)));
        assert_eq!(state.high_water, response_time);
        assert!(matches!(
            state.advance_clock(
                102,
                || 103,
                |s| {
                    s.high_water = 104;
                    Ok(())
                }
            ),
            Err(Error::Clock)
        ));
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

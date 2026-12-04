//! Native client security boundaries. Tokens and private keys intentionally do not implement Debug.
//!
//! Implements the Stiki native contract (docs/CHIEOS_RUST_CONTRACT.md in the Stiki repo) for
//! chieOS Photo. The code follows chieOS PDF's client: only the identity constants below differ.
//! Keep the two copies in step until they move into one shared crate.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]
mod crypto;
mod policy;
mod storage;
pub use storage::{SecureState, access_denied_in_process, offline_access};
#[cfg(target_os = "macos")]
mod client;
#[cfg(target_os = "macos")]
pub use client::Client;
#[cfg(target_os = "macos")]
pub use storage::stored_offline_access;

pub use crypto::{InstallationKey, Pkce, digest, verify_rs256};
pub use policy::{Identity, LeaseBinding, check_lease_claims, native_request_digest};

pub const APP: &str = "chieos-photo";
pub const AUDIENCE: &str = "chieos:chieos-photo";
pub const ORIGIN: &str = "https://auth.chibitek.com";
pub const SCHEME: &str = "chieos-photo";
pub const CALLBACK: &str = "chieos-photo://auth/callback";
/// Keychain service and account holding the single secure-state record.
pub const KEYCHAIN_SERVICE: &str = "com.chibitek.chieos.photo";
pub const KEYCHAIN_ACCOUNT: &str = "native-identity-v1";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("The identity response could not be verified.")]
    Invalid,
    #[error("Access is unavailable. Local save and export remain available.")]
    Denied,
    #[error("The device clock moved backwards. Reconnect to verify access.")]
    Clock,
    #[error("Secure storage is unavailable.")]
    Storage,
    #[error("The system random number generator is unavailable.")]
    Random,
    #[error("The service could not be reached. Try again when connected.")]
    Network,
    #[error("The service refused the request ({0}). Local save and export remain available.")]
    Http(u16),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn random_nonce() -> Result<String> {
    use base64::Engine;
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::Random)?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

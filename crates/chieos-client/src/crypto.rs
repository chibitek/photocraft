use crate::{CALLBACK, Error, Result, random_nonce};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use p256::{
    ecdsa::{
        Signature, SigningKey,
        signature::{Signer, Verifier},
    },
    pkcs8::EncodePublicKey,
};
use rsa::{BoxedUint, RsaPublicKey, pkcs1v15};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub fn digest(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(bytes.as_ref()))
}

pub struct Pkce {
    verifier: Zeroizing<String>,
    started: std::time::Instant,
}
impl Pkce {
    pub fn new() -> Result<Self> {
        Ok(Self { verifier: Zeroizing::new(random_nonce()?), started: std::time::Instant::now() })
    }
    pub fn challenge(&self) -> String {
        digest(self.verifier.as_bytes())
    }
    pub fn exchange(self, callback: &str) -> Result<Value> {
        if callback.len() > 8192 || self.started.elapsed() > std::time::Duration::from_secs(600) {
            return Err(Error::Invalid);
        }
        let url = url::Url::parse(callback).map_err(|_| Error::Invalid)?;
        if url.scheme() != crate::SCHEME
            || url.host_str() != Some("auth")
            || url.path() != "/callback"
            || url.fragment().is_some()
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(Error::Invalid);
        }
        let pairs: Vec<_> = url.query_pairs().collect();
        let mut seen = std::collections::HashSet::new();
        if pairs.iter().any(|(key, value)| {
            !matches!(key.as_ref(), "code" | "error" | "platform") || !seen.insert(key.as_ref()) || (key == "platform" && value != crate::APP)
        }) {
            return Err(Error::Invalid);
        }
        let codes: Vec<_> = pairs.iter().filter(|(k, _)| k == "code").collect();
        if codes.len() != 1 || codes[0].1.is_empty() || pairs.iter().any(|(k, _)| k == "error") {
            return Err(Error::Invalid);
        }
        Ok(json!({"code": codes[0].1, "code_verifier": self.verifier.as_str(), "redirect_uri": CALLBACK}))
    }
}

pub struct InstallationKey(SigningKey);
impl InstallationKey {
    pub fn generate() -> Result<Self> {
        loop {
            let mut bytes = Zeroizing::new([0; 32]);
            getrandom::fill(bytes.as_mut()).map_err(|_| Error::Random)?;
            if let Ok(key) = SigningKey::from_slice(bytes.as_ref()) {
                return Ok(Self(key));
            }
        }
    }
    pub fn restore(bytes: &[u8]) -> Result<Self> {
        SigningKey::from_slice(bytes).map(Self).map_err(|_| Error::Storage)
    }
    pub fn secret(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.0.to_bytes().to_vec())
    }
    pub fn public_der(&self) -> Result<String> {
        self.0.verifying_key().to_public_key_der().map(|d| STANDARD.encode(d.as_bytes())).map_err(|_| Error::Invalid)
    }
    pub fn thumbprint(&self) -> Result<String> {
        let point = self.0.verifying_key().to_sec1_point(false);
        let x = URL_SAFE_NO_PAD.encode(point.x().ok_or(Error::Invalid)?);
        let y = URL_SAFE_NO_PAD.encode(point.y().ok_or(Error::Invalid)?);
        Ok(digest(format!("{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{y}\"}}")))
    }
    pub fn sign_der(&self, message: &str) -> Result<String> {
        let signature: Signature = self.0.try_sign(message.as_bytes()).map_err(|_| Error::Invalid)?;
        Ok(STANDARD.encode(signature.to_der().as_bytes()))
    }
    pub fn sign_jws(&self, claims: &Value) -> Result<String> {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"chieos-possession+jwt"}"#);
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).map_err(|_| Error::Invalid)?);
        let input = format!("{header}.{payload}");
        let signature: Signature = self.0.try_sign(input.as_bytes()).map_err(|_| Error::Invalid)?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes())))
    }
    pub fn verify_possession(&self, proof: &str, expected: &Value) -> Result<()> {
        let (input, signature, header, claims) = split_jws(proof)?;
        if header != json!({"alg":"ES256", "typ":"chieos-possession+jwt"}) || &claims != expected {
            return Err(Error::Invalid);
        }
        let signature = Signature::from_slice(&signature).map_err(|_| Error::Invalid)?;
        self.0.verifying_key().verify(input.as_bytes(), &signature).map_err(|_| Error::Invalid)
    }
}

fn split_jws(token: &str) -> Result<(&str, Vec<u8>, Value, Value)> {
    if token.len() > 32768 {
        return Err(Error::Invalid);
    }
    let (input, signature) = token.rsplit_once('.').ok_or(Error::Invalid)?;
    let (header, payload) = input.split_once('.').ok_or(Error::Invalid)?;
    let decode = |s| URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Invalid);
    Ok((
        input,
        decode(signature)?,
        serde_json::from_slice(&decode(header)?).map_err(|_| Error::Invalid)?,
        serde_json::from_slice(&decode(payload)?).map_err(|_| Error::Invalid)?,
    ))
}

/// The caller supplies only the JWKS fetched from the fixed Stiki HTTPS endpoint.
pub fn verify_rs256(token: &str, jwks: &Value, expected_type: Option<&str>) -> Result<Value> {
    let (input, signature, header, claims) = split_jws(token)?;
    if header["alg"] != "RS256" || header["typ"].as_str() != expected_type || header.get("crit").is_some() {
        return Err(Error::Invalid);
    }
    let kid = header["kid"].as_str().filter(|s| !s.is_empty()).ok_or(Error::Invalid)?;
    let matching: Vec<_> = jwks["keys"].as_array().ok_or(Error::Invalid)?.iter().filter(|key| key["kid"] == kid).collect();
    if matching.len() != 1 {
        return Err(Error::Invalid);
    }
    let key = matching[0];
    if key["kty"] != "RSA" || key.get("alg").is_some_and(|a| a != "RS256") || key.get("use").is_some_and(|u| u != "sig") {
        return Err(Error::Invalid);
    }
    let integer = |name: &str| -> Result<BoxedUint> {
        let bytes = URL_SAFE_NO_PAD.decode(key[name].as_str().ok_or(Error::Invalid)?).map_err(|_| Error::Invalid)?;
        if bytes.is_empty() || bytes.len() > 1024 {
            return Err(Error::Invalid);
        }
        BoxedUint::from_be_slice(&bytes, (bytes.len() * 8) as u32).map_err(|_| Error::Invalid)
    };
    let n = integer("n")?;
    if n.bit_width() < 2048 {
        return Err(Error::Invalid);
    }
    let public = RsaPublicKey::new(n, integer("e")?).map_err(|_| Error::Invalid)?;
    let signature = pkcs1v15::Signature::try_from(signature.as_slice()).map_err(|_| Error::Invalid)?;
    pkcs1v15::VerifyingKey::<Sha256>::new(public).verify(input.as_bytes(), &signature).map_err(|_| Error::Invalid)?;
    Ok(claims)
}

use chieos_client::verify_rs256;
use serde_json::Value;

#[test]
fn independently_signed_rs256_vector_rejects_forgery_and_key_confusion() {
    // Generated with OpenSSL RSA-2048/SHA-256; no private key retained.
    let fixture: Value = serde_json::from_str(include_str!("rs256-verification.json")).unwrap();
    let token = fixture["token"].as_str().unwrap();
    let jwks = &fixture["jwks"];
    assert_eq!(verify_rs256(token, jwks, Some("chieos-lease+jwt")).unwrap(), fixture["claims"]);
    assert!(verify_rs256(token, jwks, None).is_err());
    let mut forged = token.as_bytes().to_vec();
    let index = token.rfind('.').unwrap() + 1;
    forged[index] = if forged[index] == b'A' { b'B' } else { b'A' };
    assert!(verify_rs256(std::str::from_utf8(&forged).unwrap(), jwks, Some("chieos-lease+jwt")).is_err());
    let mut duplicate = jwks.clone();
    duplicate["keys"].as_array_mut().unwrap().push(jwks["keys"][0].clone());
    assert!(verify_rs256(token, &duplicate, Some("chieos-lease+jwt")).is_err());
}

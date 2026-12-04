#![cfg(feature = "pkcs11")]

use rgnutls::{Error, pkcs11};

#[test]
fn lists_configured_tokens_and_rejects_non_pkcs11_sources() {
    for url in pkcs11::token_urls().unwrap() {
        assert!(url.starts_with("pkcs11:"));
    }
    assert!(matches!(
        pkcs11::import_certificate("file:///sample.pem"),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
#[ignore = "set RGNUTLS_TEST_PKCS11_CERT to a certificate URI on a configured token"]
fn imports_a_token_certificate() {
    let uri = std::env::var("RGNUTLS_TEST_PKCS11_CERT").unwrap();
    let certificate = pkcs11::import_certificate(&uri).unwrap();
    assert!(
        !certificate
            .export(rgnutls::x509::Encoding::Der)
            .unwrap()
            .is_empty()
    );
}

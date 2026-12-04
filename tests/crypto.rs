use rgnutls::containers::{Pkcs7, Pkcs12};
use rgnutls::crypto::{Aead, AeadAlgorithm, Digest, Hmac, RandomLevel, random};
use rgnutls::keys::{PrivateKey, PublicKey, SignatureAlgorithm};
use rgnutls::x509::{Certificate, CertificateRequest, Encoding, RevocationList, TrustList};
use std::num::NonZeroU32;

#[test]
fn digest_authentication_and_key_derivation() {
    let sha = Digest::from_name("SHA256").unwrap();
    assert_eq!(
        sha.hash(b"abc").unwrap(),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]
    );
    let hmac = Hmac::from_name("SHA256").unwrap();
    assert_eq!(
        hmac.authenticate(&[0x0b; 20], b"Hi There").unwrap(),
        [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ]
    );
    let key = hmac.hkdf_extract(&[0x0b; 22], None).unwrap();
    let mut output = [0; 42];
    hmac.hkdf_expand(&key, &[], &mut output).unwrap();
    assert_eq!(
        output,
        [
            0x8d, 0xa4, 0xe7, 0x75, 0xa5, 0x63, 0xc1, 0x8f, 0x71, 0x5f, 0x80, 0x2a, 0x06, 0x3c,
            0x5a, 0x31, 0xb8, 0xa1, 0x1f, 0x5c, 0x5e, 0xe1, 0x87, 0x9e, 0xc3, 0x45, 0x4e, 0x5f,
            0x3c, 0x73, 0x8d, 0x2d, 0x9d, 0x20, 0x13, 0x95, 0xfa, 0xa4, 0xb6, 0x1a, 0x96, 0xc8,
        ]
    );
    let mut output = [0; 4];
    hmac.pbkdf2(
        b"password",
        b"salt",
        NonZeroU32::new(1).unwrap(),
        &mut output,
    )
    .unwrap();
    assert_eq!(output, [0x12, 0x0f, 0xb6, 0xcf]);
}

#[test]
fn authenticates_encrypted_records() {
    for (algorithm, key_size) in [
        (AeadAlgorithm::Aes128Gcm, 16),
        (AeadAlgorithm::Aes256Gcm, 32),
        (AeadAlgorithm::ChaCha20Poly1305, 32),
    ] {
        let mut key = vec![0; key_size];
        random(RandomLevel::Key, &mut key).unwrap();
        let mut aead = Aead::new(algorithm, &key).unwrap();
        let nonce = [0; 12];
        let mut encrypted = aead.seal(&nonce, b"metadata", b"message").unwrap();
        assert_eq!(
            aead.open(&nonce, b"metadata", &encrypted).unwrap(),
            b"message"
        );
        encrypted[0] ^= 1;
        assert!(aead.open(&nonce, b"metadata", &encrypted).is_err());
    }
}

#[test]
fn imports_exports_and_inspects_certificates() {
    let cert =
        Certificate::import(include_bytes!("fixtures/serverAuth.pem"), Encoding::Pem).unwrap();
    assert_eq!(cert.subject().unwrap(), "CN=localhost");
    assert!(cert.issuer().unwrap().contains("test root"));
    assert!(!cert.matches_hostname("other.example").unwrap());
    let der = cert.export(Encoding::Der).unwrap();
    let cert = Certificate::import(&der, Encoding::Der).unwrap();
    let sha = Digest::from_name("SHA256").unwrap();
    assert_eq!(cert.fingerprint(sha).unwrap(), sha.hash(&der).unwrap());
}

#[test]
fn validates_chains_and_signatures() {
    let cert =
        Certificate::import(include_bytes!("fixtures/serverAuth.pem"), Encoding::Pem).unwrap();
    let trusted =
        TrustList::import(include_bytes!("fixtures/ca.pem"), None, Encoding::Pem).unwrap();
    let other =
        TrustList::import(include_bytes!("fixtures/other-ca.pem"), None, Encoding::Pem).unwrap();
    assert!(trusted.verify_chain(&[&cert]).unwrap().is_valid());
    assert!(!other.verify_chain(&[&cert]).unwrap().is_valid());

    let mut private = PrivateKey::import(
        include_bytes!("fixtures/server-key.pem"),
        Encoding::Pem,
        None,
    )
    .unwrap();
    let from_private = private.public_key().unwrap();
    let from_certificate = PublicKey::from_certificate(&cert).unwrap();
    assert_eq!(
        from_private.export(Encoding::Der).unwrap(),
        from_certificate.export(Encoding::Der).unwrap()
    );
    let algorithm = SignatureAlgorithm::from_name("ECDSA-SHA256").unwrap();
    let signature = private.sign(algorithm, b"message").unwrap();
    assert!(
        from_certificate
            .verify(algorithm, b"message", &signature)
            .unwrap()
    );
    assert!(
        !from_certificate
            .verify(algorithm, b"changed", &signature)
            .unwrap()
    );
}

#[test]
fn reads_pkcs7_certificates_and_pkcs12_archives() {
    let pkcs7 = Pkcs7::import(include_bytes!("fixtures/certificates.p7b"), Encoding::Pem).unwrap();
    let der = pkcs7.export(Encoding::Der).unwrap();
    let certificates = Pkcs7::import(&der, Encoding::Der)
        .unwrap()
        .certificates()
        .unwrap();
    assert_eq!(certificates.len(), 2);
    assert!(
        certificates
            .iter()
            .any(|cert| cert.subject().unwrap() == "CN=localhost")
    );

    let pkcs12 = Pkcs12::import(
        include_bytes!("fixtures/server-identity.p12"),
        Encoding::Der,
    )
    .unwrap();
    assert!(pkcs12.verify_mac("rgnutls-fixture").unwrap());
    assert!(!pkcs12.verify_mac("incorrect").unwrap());
    let der = pkcs12.export(Encoding::Der).unwrap();
    assert!(
        Pkcs12::import(&der, Encoding::Der)
            .unwrap()
            .verify_mac("rgnutls-fixture")
            .unwrap()
    );
    assert!(rgnutls::ServerConfig::from_pkcs12(&der, Encoding::Der, "rgnutls-fixture").is_ok());
}

#[test]
fn enumerates_algorithms_and_builds_an_ocsp_request() {
    use rgnutls::algorithms::{Registry, names};
    assert!(
        names(Registry::Cipher)
            .unwrap()
            .iter()
            .any(|name| name == "AES-128-GCM")
    );
    assert!(
        names(Registry::Digest)
            .unwrap()
            .iter()
            .any(|name| name == "SHA256")
    );

    let leaf =
        Certificate::import(include_bytes!("fixtures/serverAuth.pem"), Encoding::Pem).unwrap();
    let ca = Certificate::import(include_bytes!("fixtures/ca.pem"), Encoding::Pem).unwrap();
    let mut request = rgnutls::ocsp::Request::new().unwrap();
    request
        .add_certificate(&leaf, &ca, Digest::from_name("SHA256").unwrap())
        .unwrap();
    request.randomize_nonce().unwrap();
    let der = request.export_der().unwrap();
    assert_eq!(
        rgnutls::ocsp::Request::import(&der)
            .unwrap()
            .export_der()
            .unwrap(),
        der
    );

    // OCSPResponse with only a tryLater status.
    let unsuccessful = [0x30, 0x03, 0x0a, 0x01, 0x03];
    let response = rgnutls::ocsp::Response::import(&unsuccessful, Encoding::Der).unwrap();
    assert_eq!(response.status().unwrap(), 3);
    assert_eq!(response.export(Encoding::Der).unwrap(), unsuccessful);
}

#[test]
fn verifies_signing_requests_and_revocation_lists() {
    let mut key = PrivateKey::import(
        include_bytes!("fixtures/server-key.pem"),
        Encoding::Pem,
        None,
    )
    .unwrap();
    let sha256 = Digest::from_name("SHA256").unwrap();
    let request = CertificateRequest::sign("CN=localhost", &mut key, sha256).unwrap();
    let pem = request.export(Encoding::Pem).unwrap();
    let request = CertificateRequest::import(&pem, Encoding::Pem).unwrap();
    assert_eq!(request.subject().unwrap(), "CN=localhost");
    request.verify_signature().unwrap();

    let ca = Certificate::import(include_bytes!("fixtures/crl-ca.pem"), Encoding::Pem).unwrap();
    let crl =
        RevocationList::import(include_bytes!("fixtures/empty.crl.pem"), Encoding::Pem).unwrap();
    assert!(crl.verify(&ca).unwrap().is_valid());
    assert_eq!(crl.issuer().unwrap(), ca.subject().unwrap());
    assert_eq!(crl.entry_count().unwrap(), 0);
    assert!(!crl.lists(&ca).unwrap());
}

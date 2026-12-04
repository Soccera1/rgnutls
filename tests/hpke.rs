#![cfg(feature = "hpke")]

use rgnutls::hpke::{Aead, Authentication, Kdf, Kem, Suite};

#[test]
fn encapsulates_and_authenticates_hpke_messages() {
    let suite = Suite {
        kem: Kem::X25519,
        kdf: Kdf::Sha256,
        aead: Aead::Aes128Gcm,
    };
    let (recipient, recipient_public) = match suite.kem.derive_keypair(&[0xfb; 32]) {
        Err(error) if error.is_unsupported() => {
            assert!(
                std::env::var_os("RGNUTLS_REQUIRE_HPKE").is_none(),
                "{error}"
            );
            return;
        }
        result => result.unwrap(),
    };
    let (origin, origin_public) = suite.kem.derive_keypair(&[0xab; 32]).unwrap();
    let shared_key = [0x00; 32];
    let psk = Some((shared_key.as_slice(), b"test identity".as_slice()));
    for (authenticated, psk) in [(false, None), (true, None), (false, psk), (true, psk)] {
        let (mut sender, encapsulated) = suite
            .encapsulate(
                &recipient_public,
                b"test",
                Authentication {
                    sender_key: authenticated.then_some(&origin),
                    psk,
                },
            )
            .unwrap();
        let mut receiver = suite
            .decapsulate(
                &recipient,
                &encapsulated,
                b"test",
                Authentication {
                    sender_key: authenticated.then_some(&origin_public),
                    psk,
                },
            )
            .unwrap();
        for message in [b"one".as_slice(), b"second message".as_slice()] {
            let ciphertext = sender.seal(b"aad", message).unwrap();
            assert!(receiver.open(b"wrong", &ciphertext).is_err());
            assert_eq!(receiver.open(b"aad", &ciphertext).unwrap(), message);
        }
        assert_eq!(
            sender.export(b"export", 32).unwrap(),
            receiver.export(b"export", 32).unwrap()
        );
    }
}

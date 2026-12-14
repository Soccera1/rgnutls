//! Standalone hashing, message authentication, randomness, and encryption.
//!
//! Use [`Digest::hash`] for a complete message or [`Hmac::authenticate`]
//! for a keyed tag. Both take the entire input in one call.
//!
//! ```rust
//! use rgnutls::crypto::Digest;
//!
//! let sha = Digest::from_name("SHA256")?;
//! assert_eq!(sha.hash(b"message")?.len(), 32);
//! # Ok::<(), rgnutls::Error>(())
//! ```
//!
//! For key derivation, pass the output of [`Hmac::hkdf_extract`] to
//! [`Hmac::hkdf_expand`] with the application context and destination buffer.
//! [`Hmac::pbkdf2`] accepts a nonzero iteration count.
//!
//! # Authenticated encryption
//!
//! [`Aead::seal`] appends a 16-byte tag. Keep the 12-byte nonce and any
//! associated data available for [`Aead::open`]. Associated data is authenticated
//! but remains outside the ciphertext. This example generates a fresh key for
//! one message. For multiple messages, use a distinct nonce for every seal
//! under the same key.
//!
//! ```rust
//! use rgnutls::crypto::{Aead, AeadAlgorithm, RandomLevel, random};
//!
//! let mut key = [0; 32];
//! random(RandomLevel::Key, &mut key)?;
//! let mut cipher = Aead::new(AeadAlgorithm::Aes256Gcm, &key)?;
//! let nonce = [0; 12];
//! let sealed = cipher.seal(&nonce, b"header", b"message")?;
//! assert_eq!(cipher.open(&nonce, b"header", &sealed)?, b"message");
//! assert!(cipher.open(&nonce, b"changed", &sealed).is_err());
//! # Ok::<(), rgnutls::Error>(())
//! ```

use crate::{
    Error,
    credentials::{datum, datum_allow_empty},
    ffi, initialize,
};
use std::ffi::CString;
use std::ptr::{self, NonNull};

/// The intended use of random bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RandomLevel {
    /// Public, unpredictable nonces.
    Nonce,
    /// General cryptographic randomness.
    Random,
    /// Key material and long-lived secrets.
    Key,
}

/// Fill a buffer with GnuTLS random bytes.
pub fn random(level: RandomLevel, output: &mut [u8]) -> Result<(), Error> {
    initialize()?;
    let level = match level {
        RandomLevel::Nonce => ffi::gnutls_rnd_level_GNUTLS_RND_NONCE,
        RandomLevel::Random => ffi::gnutls_rnd_level_GNUTLS_RND_RANDOM,
        RandomLevel::Key => ffi::gnutls_rnd_level_GNUTLS_RND_KEY,
    };
    // SAFETY: GnuTLS is initialized and output is writable for its entire length.
    let result = unsafe { ffi::gnutls_rnd(level, output.as_mut_ptr().cast(), output.len()) };
    Error::check("generate random bytes", result)?;
    Ok(())
}

/// A fixed-output digest algorithm provided by GnuTLS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Digest(ffi::gnutls_digest_algorithm_t, usize);

impl Digest {
    pub(crate) fn id(self) -> ffi::gnutls_digest_algorithm_t {
        self.0
    }

    /// Look up a GnuTLS digest name such as `SHA256` or `SHA3-512`.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        initialize()?;
        let name = CString::new(name).map_err(|_| Error::InvalidInput("invalid digest name"))?;
        // SAFETY: name is NUL-terminated. GnuTLS accepts unknown IDs in hash_get_len.
        let (id, len) = unsafe {
            let id = ffi::gnutls_digest_get_id(name.as_ptr());
            (id, ffi::gnutls_hash_get_len(id))
        };
        if len == 0 {
            return Err(Error::InvalidInput("unknown or variable-output digest"));
        }
        Ok(Self(id, len as usize))
    }

    /// Compute the fixed-length digest of `input`.
    pub fn hash(self, input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut output = vec![0; self.1];
        // SAFETY: The input is readable and output has the algorithm's fixed length.
        let result = unsafe {
            ffi::gnutls_hash_fast(
                self.0,
                input.as_ptr().cast(),
                input.len(),
                output.as_mut_ptr().cast(),
            )
        };
        Error::check("compute digest", result)?;
        Ok(output)
    }
}

/// A GnuTLS algorithm for HMAC and HMAC-based key derivation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hmac(ffi::gnutls_mac_algorithm_t, usize);

impl Hmac {
    /// Select the digest used for HMAC, such as `SHA256`.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        // Require a fixed-output digest to exclude non-HMAC algorithms in the MAC registry.
        let digest = Digest::from_name(name)?;
        let name = CString::new(name).map_err(|_| Error::InvalidInput("invalid HMAC name"))?;
        // SAFETY: name is NUL-terminated and GnuTLS accepts unknown IDs in hmac_get_len.
        let (id, len) = unsafe {
            let id = ffi::gnutls_mac_get_id(name.as_ptr());
            (id, ffi::gnutls_hmac_get_len(id))
        };
        if len as usize != digest.1 {
            return Err(Error::InvalidInput("unsupported HMAC algorithm"));
        }
        Ok(Self(id, len as usize))
    }

    /// Compute the authentication tag for `input`.
    pub fn authenticate(self, key: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
        let mut output = vec![0; self.1];
        // SAFETY: Inputs are readable and output has the size reported for this algorithm.
        let result = unsafe {
            ffi::gnutls_hmac_fast(
                self.0,
                key.as_ptr().cast(),
                key.len(),
                input.as_ptr().cast(),
                input.len(),
                output.as_mut_ptr().cast(),
            )
        };
        Error::check("compute HMAC", result)?;
        Ok(output)
    }

    /// Obtain a pseudorandom key from input keying material and an optional salt.
    pub fn hkdf_extract(self, key: &[u8], salt: Option<&[u8]>) -> Result<Vec<u8>, Error> {
        let key = datum_allow_empty(key)?;
        let salt = datum_allow_empty(salt.unwrap_or_default())?;
        let mut output = vec![0; self.1];
        // SAFETY: Inputs live throughout the call. The output is one MAC-length buffer.
        let result =
            unsafe { ffi::gnutls_hkdf_extract(self.0, &key, &salt, output.as_mut_ptr().cast()) };
        Error::check("extract HKDF key", result)?;
        Ok(output)
    }

    /// Expand an HKDF pseudorandom key into `output` using optional context bytes.
    pub fn hkdf_expand(self, key: &[u8], info: &[u8], output: &mut [u8]) -> Result<(), Error> {
        if key.len() < self.1 || output.len() > 255 * self.1 {
            return Err(Error::InvalidInput("invalid HKDF key or output size"));
        }
        let key = datum(key)?;
        let info = datum_allow_empty(info)?;
        // SAFETY: Inputs live throughout the call and the output is writable for its length.
        let result = unsafe {
            ffi::gnutls_hkdf_expand(
                self.0,
                &key,
                &info,
                output.as_mut_ptr().cast(),
                output.len(),
            )
        };
        Error::check("expand HKDF key", result)?;
        Ok(())
    }

    /// Derive `output` from a password and salt using PBKDF2.
    pub fn pbkdf2(
        self,
        password: &[u8],
        salt: &[u8],
        iterations: std::num::NonZeroU32,
        output: &mut [u8],
    ) -> Result<(), Error> {
        let password = datum_allow_empty(password)?;
        let salt = datum_allow_empty(salt)?;
        // SAFETY: Inputs live throughout the call and the output is writable for its length.
        let result = unsafe {
            ffi::gnutls_pbkdf2(
                self.0,
                &password,
                &salt,
                iterations.get(),
                output.as_mut_ptr().cast(),
                output.len(),
            )
        };
        Error::check("derive PBKDF2 key", result)?;
        Ok(())
    }
}

/// Authenticated encryption algorithms using a 12-byte nonce and a 16-byte tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AeadAlgorithm {
    /// AES-128 in Galois/Counter Mode.
    Aes128Gcm,
    /// AES-256 in Galois/Counter Mode.
    Aes256Gcm,
    /// ChaCha20 with Poly1305 authentication.
    ChaCha20Poly1305,
}

/// Owns a GnuTLS authenticated encryption context and its key.
pub struct Aead(NonNull<ffi::api_aead_cipher_hd_st>);

impl Aead {
    /// Create a context from a key of the algorithm's required length.
    pub fn new(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self, Error> {
        initialize()?;
        let id = match algorithm {
            AeadAlgorithm::Aes128Gcm => ffi::gnutls_cipher_algorithm_GNUTLS_CIPHER_AES_128_GCM,
            AeadAlgorithm::Aes256Gcm => ffi::gnutls_cipher_algorithm_GNUTLS_CIPHER_AES_256_GCM,
            AeadAlgorithm::ChaCha20Poly1305 => {
                ffi::gnutls_cipher_algorithm_GNUTLS_CIPHER_CHACHA20_POLY1305
            }
        };
        // SAFETY: These queries accept any registered cipher ID.
        let (key_size, iv_size, tag_size) = unsafe {
            (
                ffi::gnutls_cipher_get_key_size(id),
                ffi::gnutls_cipher_get_iv_size(id),
                ffi::gnutls_cipher_get_tag_size(id),
            )
        };
        if key.len() != key_size || iv_size != 12 || tag_size != 16 {
            return Err(Error::InvalidInput(
                "invalid AEAD key size or unsupported algorithm",
            ));
        }
        let key = datum(key)?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS copies the key, and raw is a valid handle out pointer.
        let result = unsafe { ffi::gnutls_aead_cipher_init(&mut raw, id, &key) };
        Error::check("initialize AEAD", result)?;
        Ok(Self(
            NonNull::new(raw).expect("GnuTLS returned a null AEAD handle on success"),
        ))
    }

    /// Encrypt a message, returning the ciphertext followed by its authentication tag.
    /// Each encryption with the same key must use a unique nonce.
    pub fn seal(&mut self, nonce: &[u8; 12], aad: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
        let capacity = message
            .len()
            .checked_add(16)
            .ok_or(Error::InvalidInput("AEAD message is too large"))?;
        let mut output = vec![0; capacity];
        let mut len = output.len();
        // SAFETY: The handle is exclusively borrowed and all lengths match their buffers.
        let result = unsafe {
            ffi::gnutls_aead_cipher_encrypt(
                self.0.as_ptr(),
                nonce.as_ptr().cast(),
                nonce.len(),
                aad.as_ptr().cast(),
                aad.len(),
                16,
                message.as_ptr().cast(),
                message.len(),
                output.as_mut_ptr().cast(),
                &mut len,
            )
        };
        Error::check("encrypt AEAD message", result)?;
        output.truncate(len);
        Ok(output)
    }

    /// Authenticate and decrypt a message with its appended tag.
    pub fn open(
        &mut self,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let capacity = ciphertext.len().checked_sub(16).ok_or(Error::InvalidInput(
            "AEAD ciphertext has no authentication tag",
        ))?;
        let mut output = vec![0; capacity];
        let mut len = output.len();
        // SAFETY: The handle is exclusively borrowed and all lengths match their buffers.
        let result = unsafe {
            ffi::gnutls_aead_cipher_decrypt(
                self.0.as_ptr(),
                nonce.as_ptr().cast(),
                nonce.len(),
                aad.as_ptr().cast(),
                aad.len(),
                16,
                ciphertext.as_ptr().cast(),
                ciphertext.len(),
                output.as_mut_ptr().cast(),
                &mut len,
            )
        };
        Error::check("decrypt AEAD message", result)?;
        output.truncate(len);
        Ok(output)
    }
}

impl Drop for Aead {
    fn drop(&mut self) {
        // SAFETY: This is the only owner of the live GnuTLS handle.
        unsafe { ffi::gnutls_aead_cipher_deinit(self.0.as_ptr()) };
    }
}

//! Standalone public keys, private keys, and digital signatures.
//!
//! Select a [`SignatureAlgorithm`] compatible with the key. Both signing and
//! verification take the original message bytes. A signature mismatch yields
//! `Ok(false)`. Propagate errors separately from that result.
//!
//! ```rust
//! use rgnutls::keys::{PrivateKey, SignatureAlgorithm};
//! use rgnutls::x509::Encoding;
//!
//! fn sign_message(pem: &[u8], message: &[u8]) -> Result<Vec<u8>, rgnutls::Error> {
//!     let mut key = PrivateKey::import(pem, Encoding::Pem, None)?;
//!     let algorithm = SignatureAlgorithm::from_name("ECDSA-SHA256")?;
//!     let signature = key.sign(algorithm, message)?;
//!     assert!(key.public_key()?.verify(algorithm, message, &signature)?);
//!     Ok(signature)
//! }
//! ```
//!
//! For verification with a peer's key, use [`PublicKey::import`] for a
//! SubjectPublicKeyInfo or [`PublicKey::from_certificate`] for an X.509
//! certificate. Establish trust in the key separately, for example through
//! [`crate::x509::TrustList`].

use crate::{
    Error,
    credentials::{datum, datum_allow_empty},
    ffi, initialize,
    native::OutputDatum,
    x509::{Certificate, Encoding},
};
use std::ffi::CString;
use std::ptr::{self, NonNull};

/// A signature algorithm registered with GnuTLS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureAlgorithm(ffi::gnutls_sign_algorithm_t);

impl SignatureAlgorithm {
    /// Look up a GnuTLS algorithm name, such as `ECDSA-SHA256` or `RSA-PSS-RSAE-SHA256`.
    pub fn from_name(name: &str) -> Result<Self, Error> {
        initialize()?;
        let name = CString::new(name)
            .map_err(|_| Error::InvalidInput("invalid signature algorithm name"))?;
        // SAFETY: The supplied name is a live, NUL-terminated string.
        let id = unsafe { ffi::gnutls_sign_get_id(name.as_ptr()) };
        if id == 0 {
            return Err(Error::InvalidInput("unknown signature algorithm"));
        }
        Ok(Self(id))
    }
}

/// An owned private key for GnuTLS signature operations.
pub struct PrivateKey(NonNull<ffi::gnutls_privkey_st>);

impl PrivateKey {
    /// Import a PEM or DER private key, supplying a password if the key is encrypted.
    pub fn import(input: &[u8], encoding: Encoding, password: Option<&str>) -> Result<Self, Error> {
        let input = datum(input)?;
        let password = password
            .map(CString::new)
            .transpose()
            .map_err(|_| Error::InvalidInput("invalid key password"))?;
        let password = password
            .as_ref()
            .map_or(ptr::null(), |password| password.as_ptr());
        let key = Self::new()?;
        // SAFETY: The owned handle is live and GnuTLS imports the input before returning.
        let result = unsafe {
            ffi::gnutls_privkey_import_x509_raw(
                key.as_ptr(),
                &input,
                encoding.native(),
                password,
                0,
            )
        };
        Error::check("import private key", result)?;
        Ok(key)
    }

    pub(crate) fn new() -> Result<Self, Error> {
        initialize()?;
        let mut handle = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and handle is a writable out pointer.
        let result = unsafe { ffi::gnutls_privkey_init(&mut handle) };
        Error::check("initialize private key", result)?;
        Ok(Self(
            NonNull::new(handle).expect("GnuTLS returned a null private key on success"),
        ))
    }

    pub(crate) fn as_ptr(&self) -> ffi::gnutls_privkey_t {
        self.0.as_ptr()
    }

    /// Sign a message with the selected signature algorithm.
    pub fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let message = datum_allow_empty(message)?;
        let mut signature = OutputDatum::new();
        // SAFETY: The key is live and exclusively borrowed, and the inputs and out pointer
        // remain valid for the entire call.
        let result = unsafe {
            ffi::gnutls_privkey_sign_data2(
                self.0.as_ptr(),
                algorithm.0,
                0,
                &message,
                signature.as_mut_ptr(),
            )
        };
        Error::check("sign message", result)?;
        Ok(signature.bytes().to_vec())
    }

    /// Obtain an owned copy of the corresponding public key.
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        let public = PublicKey::new()?;
        // SAFETY: Both keys are live. GnuTLS copies the public key parameters.
        let result =
            unsafe { ffi::gnutls_pubkey_import_privkey(public.0.as_ptr(), self.0.as_ptr(), 0, 0) };
        Error::check("derive public key", result)?;
        Ok(public)
    }
}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        // SAFETY: The handle was initialized and this is its sole owner.
        unsafe { ffi::gnutls_privkey_deinit(self.0.as_ptr()) };
    }
}

/// An owned public key for GnuTLS verification operations.
pub struct PublicKey(NonNull<ffi::gnutls_pubkey_st>);

impl PublicKey {
    pub(crate) fn new() -> Result<Self, Error> {
        initialize()?;
        let mut handle = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and handle is a writable out pointer.
        let result = unsafe { ffi::gnutls_pubkey_init(&mut handle) };
        Error::check("initialize public key", result)?;
        Ok(Self(
            NonNull::new(handle).expect("GnuTLS returned a null public key on success"),
        ))
    }

    pub(crate) fn as_ptr(&self) -> ffi::gnutls_pubkey_t {
        self.0.as_ptr()
    }

    /// Import an encoded SubjectPublicKeyInfo key.
    pub fn import(input: &[u8], encoding: Encoding) -> Result<Self, Error> {
        let input = datum(input)?;
        let key = Self::new()?;
        // SAFETY: The owned handle is live and the input stays readable during import.
        let result =
            unsafe { ffi::gnutls_pubkey_import(key.0.as_ptr(), &input, encoding.native()) };
        Error::check("import public key", result)?;
        Ok(key)
    }

    /// Import the public key in an X.509 certificate.
    pub fn from_certificate(certificate: &Certificate) -> Result<Self, Error> {
        let key = Self::new()?;
        // SAFETY: Both objects are live and GnuTLS imports an owned key.
        let result =
            unsafe { ffi::gnutls_pubkey_import_x509(key.0.as_ptr(), certificate.as_ptr(), 0) };
        Error::check("import certificate public key", result)?;
        Ok(key)
    }

    /// Export a SubjectPublicKeyInfo key.
    pub fn export(&self, encoding: Encoding) -> Result<Vec<u8>, Error> {
        let mut output = OutputDatum::new();
        // SAFETY: The key is live and GnuTLS transfers ownership of the output buffer.
        let result = unsafe {
            ffi::gnutls_pubkey_export2(self.0.as_ptr(), encoding.native(), output.as_mut_ptr())
        };
        Error::check("export public key", result)?;
        Ok(output.bytes().to_vec())
    }

    /// Verify a message signature with the selected algorithm.
    pub fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error> {
        let message = datum_allow_empty(message)?;
        let signature = datum(signature)?;
        // SAFETY: The key is live and the input buffers remain readable during the call.
        let result = unsafe {
            ffi::gnutls_pubkey_verify_data2(self.0.as_ptr(), algorithm.0, 0, &message, &signature)
        };
        if result == ffi::GNUTLS_E_PK_SIG_VERIFY_FAILED {
            return Ok(false);
        }
        Error::check("verify message signature", result)?;
        Ok(true)
    }
}

impl Drop for PublicKey {
    fn drop(&mut self) {
        // SAFETY: The handle was initialized and this is its sole owner.
        unsafe { ffi::gnutls_pubkey_deinit(self.0.as_ptr()) };
    }
}

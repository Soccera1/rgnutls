//! Hybrid Public Key Encryption (RFC 9180).
//!
//! Enable the `hpke` feature with GnuTLS 3.8.13 or later built with
//! `--enable-hpke`. Both peers must agree on a [`Suite`], application context
//! and [`Authentication`] settings.
//!
//! 1. Obtain the recipient public key. [`Kem::derive_keypair`] derives a
//!    reproducible pair from secret input material.
//! 2. Call [`Suite::encapsulate`] and deliver the returned encapsulated key to
//!    the recipient. Keep the [`Sender`] for subsequent messages.
//! 3. Use [`Suite::decapsulate`] with the recipient private key and the same
//!    context to create a [`Receiver`].
//! 4. Pair each [`Sender::seal`] with [`Receiver::open`] in sequence and supply
//!    identical associated data at both ends.
//!
//! For sender authentication, supply the sender's private key at encapsulation
//! and its trusted public key at decapsulation. If using a pre-shared key,
//! both peers supply the same key and identifier.

use crate::{
    Error,
    credentials::{datum, datum_allow_empty},
    ffi, initialize,
    keys::{PrivateKey, PublicKey},
    native::OutputDatum,
};
use std::ptr::{self, NonNull};

/// An HPKE key encapsulation mechanism.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Kem {
    /// DHKEM with P-256.
    P256 = ffi::gnutls_hpke_kem_t_GNUTLS_HPKE_KEM_DHKEM_P256,
    /// DHKEM with P-384.
    P384 = ffi::gnutls_hpke_kem_t_GNUTLS_HPKE_KEM_DHKEM_P384,
    /// DHKEM with P-521.
    P521 = ffi::gnutls_hpke_kem_t_GNUTLS_HPKE_KEM_DHKEM_P521,
    /// DHKEM with X25519.
    X25519 = ffi::gnutls_hpke_kem_t_GNUTLS_HPKE_KEM_DHKEM_X25519,
    /// DHKEM with X448.
    X448 = ffi::gnutls_hpke_kem_t_GNUTLS_HPKE_KEM_DHKEM_X448,
}

/// An HPKE key derivation function.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Kdf {
    /// HKDF with SHA-256.
    Sha256 = ffi::gnutls_hpke_kdf_t_GNUTLS_HPKE_KDF_HKDF_SHA256,
    /// HKDF with SHA-384.
    Sha384 = ffi::gnutls_hpke_kdf_t_GNUTLS_HPKE_KDF_HKDF_SHA384,
    /// HKDF with SHA-512.
    Sha512 = ffi::gnutls_hpke_kdf_t_GNUTLS_HPKE_KDF_HKDF_SHA512,
}

/// An HPKE authenticated encryption algorithm.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Aead {
    /// AES-128-GCM.
    Aes128Gcm = ffi::gnutls_hpke_aead_t_GNUTLS_HPKE_AEAD_AES_128_GCM,
    /// AES-256-GCM.
    Aes256Gcm = ffi::gnutls_hpke_aead_t_GNUTLS_HPKE_AEAD_AES_256_GCM,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305 = ffi::gnutls_hpke_aead_t_GNUTLS_HPKE_AEAD_CHACHA20_POLY1305,
    /// Key export without message encryption.
    ExportOnly = ffi::gnutls_hpke_aead_t_GNUTLS_HPKE_AEAD_EXPORT_ONLY,
}

/// The algorithm suite for an HPKE operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Suite {
    /// The key encapsulation mechanism.
    pub kem: Kem,
    /// The key derivation function.
    pub kdf: Kdf,
    /// The authenticated encryption algorithm.
    pub aead: Aead,
}

/// The optional authentication inputs for an HPKE sender or receiver.
pub struct Authentication<'a, K> {
    /// The sender's private key at encapsulation or public key at decapsulation.
    pub sender_key: Option<K>,
    /// The pre-shared key and its identifier, in that order.
    pub psk: Option<(&'a [u8], &'a [u8])>,
}

impl<K> Default for Authentication<'_, K> {
    fn default() -> Self {
        Self {
            sender_key: None,
            psk: None,
        }
    }
}

impl<K> Authentication<'_, K> {
    fn mode(&self) -> ffi::gnutls_hpke_mode_t {
        match (self.sender_key.is_some(), self.psk.is_some()) {
            (false, false) => ffi::gnutls_hpke_mode_t_GNUTLS_HPKE_MODE_BASE,
            (false, true) => ffi::gnutls_hpke_mode_t_GNUTLS_HPKE_MODE_PSK,
            (true, false) => ffi::gnutls_hpke_mode_t_GNUTLS_HPKE_MODE_AUTH,
            (true, true) => ffi::gnutls_hpke_mode_t_GNUTLS_HPKE_MODE_AUTH_PSK,
        }
    }

    fn preshared_key(&self) -> Result<Option<(ffi::gnutls_datum_t, ffi::gnutls_datum_t)>, Error> {
        match self.psk {
            None => Ok(None),
            Some((key, id)) if key.len() >= 32 => Ok(Some((datum(key)?, datum(id)?))),
            Some(_) => Err(Error::InvalidInput(
                "HPKE pre-shared keys must contain at least 32 bytes",
            )),
        }
    }
}

impl Kem {
    /// Deterministically derive a key pair from secret, high-entropy input key material.
    pub fn derive_keypair(self, input: &[u8]) -> Result<(PrivateKey, PublicKey), Error> {
        let input = datum(input)?;
        let private = PrivateKey::new()?;
        let public = PublicKey::new()?;
        // SAFETY: The owned key handles have been initialized and the input stays readable.
        let result = unsafe {
            ffi::gnutls_hpke_derive_keypair(self as u32, &input, private.as_ptr(), public.as_ptr())
        };
        Error::check("derive HPKE key pair", result)?;
        Ok((private, public))
    }
}

impl Suite {
    /// Create a sender context and return the encapsulated key for the recipient.
    pub fn encapsulate(
        self,
        receiver: &PublicKey,
        info: &[u8],
        auth: Authentication<'_, &PrivateKey>,
    ) -> Result<(Sender, Vec<u8>), Error> {
        let info = datum_allow_empty(info)?;
        let psk = auth.preshared_key()?;
        let (key, id) = psk
            .as_ref()
            .map_or((ptr::null(), ptr::null()), |(key, id)| {
                (ptr::from_ref(key), ptr::from_ref(id))
            });
        let sender = auth.sender_key.map_or(ptr::null_mut(), PrivateKey::as_ptr);
        let role = ffi::gnutls_hpke_role_t_GNUTLS_HPKE_ROLE_SENDER;
        let context = Context::new(self, auth.mode(), role)?;
        let mut enc = OutputDatum::new();
        // SAFETY: All inputs live throughout setup. GnuTLS stores derived secrets in the
        // context and transfers the encapsulated key allocation to the caller.
        let result = unsafe {
            ffi::gnutls_hpke_encap(
                context.0.as_ptr(),
                &info,
                enc.as_mut_ptr(),
                receiver.as_ptr(),
                sender,
                key,
                id,
            )
        };
        Error::check("encapsulate HPKE context", result)?;
        Ok((Sender(context), enc.bytes().to_vec()))
    }

    /// Create a recipient context from the sender's encapsulated key.
    pub fn decapsulate(
        self,
        receiver: &PrivateKey,
        enc: &[u8],
        info: &[u8],
        auth: Authentication<'_, &PublicKey>,
    ) -> Result<Receiver, Error> {
        let enc = datum(enc)?;
        let info = datum_allow_empty(info)?;
        let psk = auth.preshared_key()?;
        let (key, id) = psk
            .as_ref()
            .map_or((ptr::null(), ptr::null()), |(key, id)| {
                (ptr::from_ref(key), ptr::from_ref(id))
            });
        let sender = auth.sender_key.map_or(ptr::null_mut(), PublicKey::as_ptr);
        let role = ffi::gnutls_hpke_role_t_GNUTLS_HPKE_ROLE_RECEIVER;
        let context = Context::new(self, auth.mode(), role)?;
        // SAFETY: All handles and datums are live during setup and GnuTLS retains derived state.
        let result = unsafe {
            ffi::gnutls_hpke_decap(
                context.0.as_ptr(),
                &info,
                &enc,
                receiver.as_ptr(),
                sender,
                key,
                id,
            )
        };
        Error::check("decapsulate HPKE context", result)?;
        Ok(Receiver(context))
    }
}

/// An initialized sender context. Each encryption advances its message sequence.
pub struct Sender(Context);

impl Sender {
    /// Encrypt plaintext with additional authenticated data.
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let aad = datum_allow_empty(aad)?;
        let plaintext = datum_allow_empty(plaintext)?;
        let mut output = OutputDatum::new();
        // SAFETY: The initialized sender is exclusively borrowed and output is writable.
        let result = unsafe {
            ffi::gnutls_hpke_seal(self.0.0.as_ptr(), &aad, &plaintext, output.as_mut_ptr())
        };
        Error::check("seal HPKE message", result)?;
        Ok(output.bytes().to_vec())
    }

    /// Derive a secret from the initialized HPKE context.
    pub fn export(&mut self, context: &[u8], len: usize) -> Result<Vec<u8>, Error> {
        self.0.export(context, len)
    }
}

/// An initialized recipient context for decrypting messages in sequence.
pub struct Receiver(Context);

impl Receiver {
    /// Authenticate and decrypt a message using the additional authenticated data.
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
        let aad = datum_allow_empty(aad)?;
        let ciphertext = datum(ciphertext)?;
        let mut output = OutputDatum::secret();
        // SAFETY: The initialized receiver is exclusively borrowed and output is writable.
        let result = unsafe {
            ffi::gnutls_hpke_open(self.0.0.as_ptr(), &aad, &ciphertext, output.as_mut_ptr())
        };
        Error::check("open HPKE message", result)?;
        Ok(output.bytes().to_vec())
    }

    /// Derive a secret from the initialized HPKE context.
    pub fn export(&mut self, context: &[u8], len: usize) -> Result<Vec<u8>, Error> {
        self.0.export(context, len)
    }
}

struct Context(NonNull<ffi::gnutls_hpke_context_st>);

impl Context {
    fn new(
        suite: Suite,
        mode: ffi::gnutls_hpke_mode_t,
        role: ffi::gnutls_hpke_role_t,
    ) -> Result<Self, Error> {
        initialize()?;
        let mut raw = ptr::null_mut();
        // SAFETY: GnuTLS is initialized and raw is a valid writable out pointer.
        let result = unsafe {
            ffi::gnutls_hpke_init(
                &mut raw,
                mode,
                role,
                suite.kem as u32,
                suite.kdf as u32,
                suite.aead as u32,
            )
        };
        Error::check("initialize HPKE context", result)?;
        Ok(Self(
            NonNull::new(raw).expect("GnuTLS returned a null HPKE context on success"),
        ))
    }

    fn export(&mut self, context: &[u8], len: usize) -> Result<Vec<u8>, Error> {
        if len == 0 || len > 255 * 64 {
            return Err(Error::InvalidInput("invalid HPKE export length"));
        }
        let context = datum_allow_empty(context)?;
        let mut output = OutputDatum::secret();
        // SAFETY: The context is initialized and the output datum is writable.
        let result =
            unsafe { ffi::gnutls_hpke_export(self.0.as_ptr(), &context, len, output.as_mut_ptr()) };
        Error::check("export HPKE keying material", result)?;
        Ok(output.bytes().to_vec())
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: This is the sole owner of the initialized HPKE context.
        unsafe { ffi::gnutls_hpke_deinit(self.0.as_ptr()) };
    }
}

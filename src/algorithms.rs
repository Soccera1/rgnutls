//! Enumerating protocol and cryptographic algorithms from the linked GnuTLS library.

use crate::{Error, ffi, initialize};
use std::ffi::{CStr, c_char};

/// An algorithm registry exposed by GnuTLS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Registry {
    /// Symmetric ciphers.
    Cipher,
    /// Message authentication algorithms.
    Mac,
    /// Cryptographic digests.
    Digest,
    /// TLS and DTLS versions.
    Protocol,
    /// Signature algorithms.
    Signature,
    /// TLS negotiation groups.
    Group,
    /// Elliptic curves.
    Curve,
    /// Key exchange algorithms.
    KeyExchange,
    /// Public-key algorithms.
    PublicKey,
}

/// Return the names advertised by the selected native registry.
/// A system policy or a session priority may further restrict negotiation.
pub fn names(registry: Registry) -> Result<Vec<String>, Error> {
    initialize()?;
    use Registry::*;
    Ok(match registry {
        Cipher => enumerate(ffi::gnutls_cipher_list, ffi::gnutls_cipher_get_name),
        Mac => enumerate(ffi::gnutls_mac_list, ffi::gnutls_mac_get_name),
        Digest => enumerate(ffi::gnutls_digest_list, ffi::gnutls_digest_get_name),
        Protocol => enumerate(ffi::gnutls_protocol_list, ffi::gnutls_protocol_get_name),
        Signature => enumerate(ffi::gnutls_sign_list, ffi::gnutls_sign_get_name),
        Group => enumerate(ffi::gnutls_group_list, ffi::gnutls_group_get_name),
        Curve => enumerate(ffi::gnutls_ecc_curve_list, ffi::gnutls_ecc_curve_get_name),
        KeyExchange => enumerate(ffi::gnutls_kx_list, ffi::gnutls_kx_get_name),
        PublicKey => enumerate(ffi::gnutls_pk_list, ffi::gnutls_pk_get_name),
    })
}

fn enumerate<T: Copy + Default + PartialEq>(
    list: unsafe extern "C" fn() -> *const T,
    name: unsafe extern "C" fn(T) -> *const c_char,
) -> Vec<String> {
    // SAFETY: Callers supply matching GnuTLS functions with documented zero-terminated lists.
    let mut entry = unsafe { list() };
    let mut names = Vec::new();
    if entry.is_null() {
        return names;
    }
    loop {
        // SAFETY: Each entry up to and including the zero sentinel is readable.
        let id = unsafe { *entry };
        if id == T::default() {
            return names;
        }
        // SAFETY: id came from the matching GnuTLS list.
        let value = unsafe { name(id) };
        if !value.is_null() {
            // SAFETY: A non-null algorithm name is a NUL-terminated C string.
            names.push(
                unsafe { CStr::from_ptr(value) }
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        // SAFETY: The list contains another element, at least the sentinel.
        entry = unsafe { entry.add(1) };
    }
}

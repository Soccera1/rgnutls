// Point the README link at the embedded guide when rendered by rustdoc.
#![doc = "[guide]: #user-guide\n"]
#![doc = include_str!("../README.md")]
#![doc = include_str!("../docs/guide.md")]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod algorithms;
pub mod containers;
mod credentials;
pub mod crypto;
mod dtls;
mod error;
#[cfg(feature = "hpke")]
pub mod hpke;
pub mod keys;
mod native;
pub mod ocsp;
#[cfg(feature = "pkcs11")]
pub mod pkcs11;
pub mod psk;
mod stream;
mod transport;
pub mod x509;

use std::sync::OnceLock;

#[allow(dead_code, non_camel_case_types, non_upper_case_globals)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub use credentials::{ClientConfig, ServerConfig};
pub use dtls::DtlsSocket;
pub use error::Error;
pub use stream::{
    Handshake, HandshakeProgress, IoDirection, NonblockingTls, Resumption, TlsStream,
};

fn initialize() -> Result<(), Error> {
    static INIT: OnceLock<i32> = OnceLock::new();
    // SAFETY: Initialization is serialized. Its reference is held for the process lifetime.
    let result = *INIT.get_or_init(|| unsafe { ffi::gnutls_global_init() });
    Error::check("initialize GnuTLS", result)?;
    Ok(())
}

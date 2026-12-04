#![doc = include_str!("../README.md")]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

mod credentials;
mod error;
mod stream;

#[allow(dead_code, non_camel_case_types, non_upper_case_globals)]
mod ffi {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub use credentials::{ClientConfig, ServerConfig};
pub use error::Error;
pub use stream::TlsStream;

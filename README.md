# rgnutls

`rgnutls` provides safe Rust bindings for GnuTLS on Unix. Cargo uses bindgen to
generate the private FFI from the installed GnuTLS headers.

## Build requirements

- Rust 1.85 or later
- GnuTLS 3.7 or later, including development headers and `gnutls.pc`
- `pkg-config` and `libclang`

## TLS client

```rust,no_run
use rgnutls::ClientConfig;
use std::io::{Read, Write};
use std::net::TcpStream;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig::with_system_trust()?;
    let socket = TcpStream::connect(("example.org", 443))?;
    let mut tls = config.connect("example.org", socket)?;
    tls.write_all(b"GET / HTTP/1.0\r\nHost: example.org\r\n\r\n")?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response)?;
    tls.close()?;
    Ok(())
}
```

Use `ClientConfig::with_ca_pem` to supply your own trust anchors. The expected
DNS name or IP address is checked against the server certificate during the
handshake, along with the certificate chain and TLS server purpose. DNS names
are also sent as SNI.

## Documentation

The [user guide][guide] indexes the public API by task, including TLS and DTLS,
cryptography, certificates, PKCS#11 tokens, and optional features.
TLS 1.2 and newer are enabled by default, subject to system policy.

Run `cargo doc --no-deps --open` for the guide and API reference. Add the
features you use, for example `cargo doc --no-deps --features pkcs11 --open`.
Run `cargo test --doc` to check the examples.

[guide]: docs/guide.md

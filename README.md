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

## TLS server

```rust,no_run
use rgnutls::ServerConfig;
use std::io::Write;
use std::net::TcpListener;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let chain = std::fs::read("chain.pem")?;
    let key = std::fs::read("key.pem")?;
    let config = ServerConfig::from_pem(&chain, &key)?;
    let listener = TcpListener::bind("127.0.0.1:8443")?;
    let (socket, _) = listener.accept()?;
    let mut tls = config.accept(socket)?;
    tls.write_all(b"Hello over TLS\n")?;
    tls.close()?;
    Ok(())
}
```

Pass a connected blocking TCP socket to `connect` or `accept`. Both methods
complete the handshake before returning a `TlsStream` that implements `Read`
and `Write`. By default, TLS 1.2 and newer are permitted subject to the system
GnuTLS policy.
Record errors end the session, including socket timeouts and would-block errors.
`TlsStream::close` sends a TLS close notification. Dropping a stream releases
its resources without performing network I/O.

## Additional APIs

- **TLS settings and session metadata** via `with_alpn`, `with_priority_options`,
  `alpn_protocol`, `cipher_suite`, `peer_certificates_der`, `stapled_ocsp_der`, and
  `export_keying_material`.
- **Authentication** via mutual TLS, server certificate selection using SNI,
  and external pre-shared keys in the `psk` module.
- **Session resumption** via `with_session_tickets`, `connect_resumable`, and
  `take_resumption`. This API uses blocking TCP with server authentication.
- **Other transports** via connected-UDP DTLS, custom blocking byte transports,
  and nonblocking TCP driven by `Handshake::advance` and socket readiness.
- **Standalone operations** in `algorithms`, `crypto`, `keys`, `x509`, `ocsp`,
  and `containers`, including hashes, HMAC, HKDF, PBKDF2, AEAD, signatures,
  certificate chain validation, certificate signing requests, revocation lists,
  OCSP requests, and PKCS#7 and PKCS#12 import.
- **PKCS#11** token discovery, certificate import, and token-backed server
  identities with the `pkcs11` Cargo feature and a compatible GnuTLS build.
- **HPKE** key derivation, encapsulation, encryption, and key export with the
  `hpke` Cargo feature and GnuTLS 3.8.13 or newer built with `--enable-hpke`.

## Legacy TLS

Enable the `legacy-tls` Cargo feature to allow TLS 1.0 and 1.1 in both client
and server handshakes. The feature is disabled by default. System GnuTLS policy
still applies, and clients continue to verify server certificates and identities.

```sh
cargo build --features legacy-tls
```

When using `rgnutls` as a dependency, add `features = ["legacy-tls"]` to its
dependency entry.

### SSL 3.0

Enable the separate `ssl` Cargo feature to allow SSL 3.0 for both clients and
servers. SSL 3.0 is disabled by default and requires a GnuTLS build with
`--enable-ssl3-support` and a system policy that permits it. The two compatibility
features can be enabled independently. Clients still verify the server
certificate and identity.

```sh
cargo build --features ssl
```

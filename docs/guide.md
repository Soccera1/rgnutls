# User guide

## Find an API

This guide covers the public modules, including optional features. Names
inside a section are relative to the module named there. For exact signatures,
fields and enum variants, run `cargo doc --no-deps --open` from the crate
directory. Use the search box to jump to a method such as `TrustList::verify_chain`.
Add `--features hpke,pkcs11` or the corresponding features for your build.

| I want to… | Start here |
| --- | --- |
| Establish a connection | [Clients and transports](#clients-and-transports) · [TLS server](#tls-server) · [Mutual TLS, ALPN and PSK](#mutual-tls-and-protocol-negotiation) |
| Manage a session | [Errors and shutdown](#errors-and-shutdown) · [Tickets and resumption](#session-tickets) |
| Integrate another transport | [Nonblocking TCP](#nonblocking-tcp) · [DTLS and custom transports](#dtls-and-custom-transports) |
| Work with cryptography | [Algorithms, randomness and hashing](#algorithms-randomness-and-hashing) · [HMAC, derivation and AEAD](#authentication-and-key-derivation) · [HPKE](#hybrid-public-key-encryption) |
| Work with keys and certificates | [Signatures](#signatures) · [X.509 and trust](#certificates-and-trust) · [Requests, CRLs and archives](#certificate-requests-revocation-lists-and-archives) |
| Check peer information | [OCSP](#ocsp-responses) |
| Use a token | [PKCS#11](#pkcs11-tokens) |
| Configure native capabilities | [Cargo features and native support](#cargo-features-and-native-support) |

## Clients and transports

Use `ClientConfig::with_system_trust` for the system roots or
`ClientConfig::with_ca_pem` for a private set of trust anchors. Pass the
expected ASCII DNS name or IP address separately from the connected socket.
For an internationalized name use its ASCII A-label form. The client sends
DNS names as SNI and checks the identity, chain and TLS server purpose.

```rust,no_run
use rgnutls::ClientConfig;
use std::net::TcpStream;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ca = std::fs::read("ca.pem")?;
    let config = ClientConfig::with_ca_pem(&ca)?;
    let socket = TcpStream::connect("127.0.0.1:8443")?;
    let tls = config.connect("localhost", socket)?;
    println!("Negotiated {:?}", tls.protocol_version());
    tls.close()?;
    Ok(())
}
```

Build a configuration once and reuse it for each connection. Clones share the
loaded credentials. To pick up changes to a certificate file or trust bundle,
construct a new configuration.

| Transport | Client | Server | After the handshake |
| --- | --- | --- | --- |
| Blocking TCP | `connect` | `accept` | `TlsStream` implements `Read` and `Write` |
| Nonblocking TCP | `start_connect` | `start_accept` | `NonblockingTls` uses readiness notifications |
| Connected UDP | `connect_dtls` | `accept_dtls` | `DtlsSocket` preserves datagram boundaries |
| Custom blocking stream | `connect_transport` | `accept_transport` | `TlsStream` owns the transport |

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

Supply the leaf certificate first, followed by any intermediate certificates,
and a matching unencrypted PEM key. For multiple names, pass a slice of
`(chain, key)` pairs to `ServerConfig::from_identities_pem`. GnuTLS selects an
identity using SNI and key compatibility. Use `ServerConfig::from_pkcs12` for
a password-protected archive.

## Mutual TLS and protocol negotiation

Each side needs its own identity and a set of authorities it trusts for the
other side. Here the server trusts a private client CA and both peers require
the same application protocol through ALPN.

```rust,no_run
use rgnutls::{ClientConfig, ServerConfig};
use std::fs;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = ClientConfig::with_ca_and_identity_pem(
        &fs::read("server-ca.pem")?,
        &fs::read("client-chain.pem")?,
        &fs::read("client-key.pem")?,
    )?.with_alpn(&[b"example/1"], true)?;

    let chain = fs::read("server-chain.pem")?;
    let key = fs::read("server-key.pem")?;
    let server = ServerConfig::with_client_ca_pem(
        &[(&chain, &key)],
        &fs::read("client-ca.pem")?,
    )?.with_alpn(&[b"example/1"], true)?;
    Ok(())
}
```

Use `with_system_trust_and_identity_pem` if the client should trust the system
roots. The server checks the client chain and TLS client purpose. Before
granting access, apply your application's authorization rules to the
authenticated identity. `peer_certificates_der` borrows the peer's chain
from the stream. Import a certificate with `x509::Certificate::import` and
`x509::Encoding::Der` to keep it after closing the connection.

ALPN identifiers are opaque byte strings of 1 to 255 bytes. Server preference
wins. With `required` set to `false`, handle `None` from `alpn_protocol()`.
Use the following methods to inspect a connection.

| Methods | Available on |
| --- | --- |
| `protocol_version`, `alpn_protocol` | `TlsStream`, `NonblockingTls`, `DtlsSocket` |
| `cipher_suite`, `peer_certificates_der`, `export_keying_material` | `TlsStream`, `DtlsSocket` |
| `stapled_ocsp_der`, `psk_identity`, `is_resumed` | `TlsStream` |

For protocols that require keying material from the session, pass a nonempty
protocol-specific label, optional context of at most 65,535 bytes and an
output buffer to `export_keying_material`. Follow the protocol's distinction
between an absent context and an empty one.

For external pre-shared keys, call `psk::ClientConfig::new` with a nonempty
identity and a raw key of at least 16 bytes. Pass a connected TCP socket to
its `connect` method. On the server, use `psk::ServerConfig::from_file` with
a private file of `identity:hexadecimal-key` entries. Keep the file available
for each `accept` handshake. Retrieve the identity with `psk_identity()`.

## Errors and shutdown

Configuration and handshake methods return `rgnutls::Error`. A failed
certificate check can provide native flags in `Error::GnuTls` through
`verification_status`. Check the expected name, trust anchors and intermediate
chain when diagnosing a failure. `Error::NoTrustAnchors` means the trust
source loaded no authorities. `Error::InvalidInput` identifies an invalid
argument and `Error::Transport` wraps a socket configuration error.
Include a fallback arm when matching the non-exhaustive `Error` enum.

Blocking record I/O returns `std::io::Error`. A peer close notification ends
reads cleanly. GnuTLS reports premature termination as `UnexpectedEof`.
A record failure, including a timeout or `WouldBlock` on a blocking stream,
ends the session. A later `close()` returns `Error::SessionFailed`.
Open a fresh connection before retrying. Call `close()`
to send a close notification while the stream is healthy. Dropping the stream
releases resources without network I/O.

## Nonblocking TCP

Pass a connected socket to `start_connect` or `start_accept`. Both switch the
socket to nonblocking mode. Each `advance` consumes the handshake. Keep the
replacement returned by `Pending` and wait for the indicated direction using
your event loop. This helper accepts the readiness wait as a callback.

```rust
use rgnutls::{Handshake, HandshakeProgress, IoDirection, NonblockingTls};
use std::io;
use std::os::fd::{AsFd, BorrowedFd};

fn finish_handshake(
    mut handshake: Handshake,
    mut wait: impl FnMut(BorrowedFd<'_>, IoDirection) -> io::Result<()>,
) -> Result<NonblockingTls, Box<dyn std::error::Error>> {
    loop {
        match handshake.advance()? {
            HandshakeProgress::Ready(tls) => return Ok(tls),
            HandshakeProgress::Pending { handshake: next, direction } => {
                wait(next.as_fd(), direction)?;
                handshake = next;
            }
        }
    }
}
```

After the handshake, try `try_read`, `try_write` or `try_shutdown` first.
On `WouldBlock`, wait for `direction()` on the connection's file descriptor
and retry the same operation. Even a read can require write readiness.
Keep the same leading bytes for a pending write. Advance the buffer only
by the number of bytes a successful write reports.

## DTLS and custom transports

Connect a blocking `UdpSocket` to one peer before either DTLS handshake.
The server application selects the peer. Send nonempty datagrams up to
`datagram_limit()` bytes. Each `recv()` returns one complete datagram or
`None` after a peer close notification.

```rust,no_run
use rgnutls::ClientConfig;
use std::net::UdpSocket;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(("localhost", 4444))?;
    let config = ClientConfig::with_ca_pem(&std::fs::read("ca.pem")?)?;
    let mut dtls = config.connect_dtls("localhost", socket)?;
    dtls.send(b"ping")?;
    if let Some(reply) = dtls.recv()? {
        println!("Received {} bytes", reply.len());
    }
    dtls.close()?;
    Ok(())
}
```

For a blocking byte stream such as a Unix domain socket, pass an owned
`Read + Write + Send + 'static` value to the custom transport methods.
The client still supplies the expected certificate name independently of
the transport address.

## Session tickets

Enable `with_session_tickets()` once on the server and reuse that configuration
or its clones. Changing ALPN or priority options generates a new ticket key.
Tickets require blocking TCP and are unavailable on servers that require
client certificates.

Start with `connect_resumable` and `None`. TLS 1.3 tickets arrive after the
handshake, so read application data before calling `take_resumption`.
An `Ok(None)` result means no ticket is available. Each stream yields at
most one single-use `Resumption` ticket. This example assumes a service that
sends a one-byte greeting on each connection.

```rust,no_run
use rgnutls::ClientConfig;
use std::io::Read;
use std::net::TcpStream;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ClientConfig::with_system_trust()?;
    let host = "service.example";
    let dial = || TcpStream::connect((host, 443));
    let mut first = config.connect_resumable(host, dial()?, None)?;
    first.read_exact(&mut [0; 1])?;
    let ticket = first.take_resumption()?;
    first.close()?;

    let second = config.connect_resumable(host, dial()?, ticket)?;
    println!("Resumed session: {}", second.is_resumed());
    second.close()?;
    Ok(())
}
```

Reuse the original client configuration or a clone with the same server
name, ALPN and priorities. A newly constructed configuration has a different
credential identity even when loaded from the same files. A server may
decline resumption and complete a full handshake.

## Algorithms, randomness and hashing

Use `algorithms::names` with an `algorithms::Registry` to inspect the linked
library. Registries cover ciphers, MACs, digests, protocol versions, signatures,
groups, curves, key exchange and public keys. Session priorities and system
policy can further restrict negotiation.

In `crypto`, fill an existing buffer with `random`. Choose `RandomLevel::Nonce`
for public unpredictable nonces, `RandomLevel::Random` for general randomness
or `RandomLevel::Key` for key material.

Look up a fixed-output `Digest` by its GnuTLS name and pass the complete
message to `hash`. The result contains the raw digest bytes.

```rust
use rgnutls::{algorithms::{names, Registry}, crypto::Digest};

let available = names(Registry::Digest)?;
let sha = Digest::from_name("SHA256")?;
assert_eq!(sha.hash(b"first second")?.len(), 32);
assert!(!available.is_empty());
Ok::<(), rgnutls::Error>(())
```

## Authentication and key derivation

In `crypto`, select a digest with `Hmac::from_name`. Call `authenticate`
with the key and message to compute a tag.

For HKDF, pass input key material and an optional salt to `hkdf_extract`.
Pass the result to `hkdf_expand` with application-specific context and
a destination buffer. The output limit is 255 times the digest length.
For password derivation, `pbkdf2` takes a password, salt, `NonZeroU32`
iteration count and output buffer.

```rust
use rgnutls::crypto::Hmac;

fn derive(input: &[u8], salt: &[u8]) -> Result<[u8; 32], rgnutls::Error> {
    let hmac = Hmac::from_name("SHA256")?;
    let extracted = hmac.hkdf_extract(input, Some(salt))?;
    let mut key = [0; 32];
    hmac.hkdf_expand(&extracted, b"example/v1/message-key", &mut key)?;
    Ok(key)
}
```

For authenticated encryption, `Aead::new` takes an `AeadAlgorithm` and
a 16-byte key for AES-128-GCM or a 32-byte key for AES-256-GCM and
ChaCha20-Poly1305. Give `seal` a unique 12-byte nonce for each message
under a key. It appends a 16-byte tag. Pass the entire result to `open`
with the same nonce and associated data. The associated data travels
separately. Discard the message if authentication fails.

## Signatures

In `keys`, use `PrivateKey::import` for PEM or DER input. Supply the password
for an encrypted key or `None` for an unencrypted key.

Choose a compatible `SignatureAlgorithm::from_name`, then use
`PrivateKey::sign` on the message bytes. Obtain the corresponding public
key with `public_key`. For a peer, `PublicKey::from_certificate` extracts
the key from an X.509 certificate. `PublicKey::import` and `export` use
SubjectPublicKeyInfo encoding. Establish trust in the peer key separately.

```rust
use rgnutls::keys::{PublicKey, SignatureAlgorithm};

fn verify(key: &PublicKey, message: &[u8], signature: &[u8]) -> Result<bool, rgnutls::Error> {
    let algorithm = SignatureAlgorithm::from_name("ECDSA-SHA256")?;
    key.verify(algorithm, message, signature)
}
```

Check the boolean result. A signature mismatch can return `Ok(false)`.

## Certificates and trust

Use `x509::Certificate::import` with `Encoding::Pem` or `Encoding::Der`
for one certificate. `export` converts it back to bytes. Use `subject`
and `issuer` for the distinguished names, `fingerprint` with a `crypto::Digest`
for a digest of the DER encoding, and `matches_hostname` for a DNS name check.

For offline verification, call `x509::TrustList::import` with a CA bundle
and an optional CRL in the same encoding. Pass a nonempty chain to
`verify_chain`, leaf first, followed by intermediates. Check
`VerificationStatus::is_valid` even when the call returns `Ok`.
Use `bits` for native status flags.

```rust
use rgnutls::x509::{Certificate, Encoding, TrustList, VerificationStatus};

fn check_chain(ca: &[u8], chain: &[&[u8]]) -> Result<VerificationStatus, rgnutls::Error> {
    let trust = TrustList::import(ca, None, Encoding::Pem)?;
    let certificates = chain.iter()
        .map(|der| Certificate::import(der, Encoding::Der))
        .collect::<Result<Vec<_>, _>>()?;
    let refs = certificates.iter().collect::<Vec<_>>();
    trust.verify_chain(&refs)
}
```

This checks chain trust only. For a TLS connection, use `ClientConfig::connect`
to check the chain, expected server identity and TLS server purpose together.

## Certificate requests, revocation lists and archives

* **Enrollment.** `x509::CertificateRequest::sign` creates a request from
  a distinguished name, mutable private key and digest. Use `export` to
  serialize it. On receipt, `import` the request, inspect `subject` and
  call `verify_signature` before applying issuance policy.
* **Revocation lists.** `x509::RevocationList::import` parses a CRL. Inspect
  `issuer` and `entry_count`. Check the status returned by `verify` against
  the issuer certificate before using `lists` to test membership. Use
  `export` to save the list.
* **PKCS#7.** `containers::Pkcs7::import` reads a bundle. `certificates`
  returns owned certificates. Select the leaf and establish trust separately.
  `export` writes the container in PEM or DER.
* **PKCS#12.** `containers::Pkcs12::import` parses an archive. Check
  `verify_mac` with its password and handle `Ok(false)` as a failed check.
  `export` writes the archive. To load a server identity directly, pass
  the archive bytes to `ServerConfig::from_pkcs12`.

## OCSP responses

In `ocsp`, build a `Request` with `new` and `add_certificate` for each
leaf, issuer and digest. Use `randomize_nonce` when needed and send the
bytes from `export_der` using your own transport. `Request::import` reads
a previously encoded DER request.

For stapling, `TlsStream::stapled_ocsp_der(0)` returns the leaf's response
when available. Parse it with `Response::import` and `Encoding::Der`.
`status` reports the protocol result. Check that `verify_signature` returns
zero flags for the issuer and use `check_certificate` to match the indexed
entry to the certificate. `export` serializes a response. These operations
alone leave certificate revocation status and freshness unresolved.

## Hybrid public key encryption

With `hpke`, both sides choose the same `Suite` of `Kem`, `Kdf` and
`Aead` algorithms. `Kem::derive_keypair` deterministically derives a pair
from secret high-entropy input. Use the recipient public key for
`Suite::encapsulate` and send the encapsulated bytes to the recipient.
The recipient calls `Suite::decapsulate` with its private key, those bytes
and the same application context.

`Authentication::default()` selects base mode. For sender authentication,
supply the sender private key at encapsulation and trusted sender public
key at decapsulation. Both sides can additionally supply a PSK of at least
32 bytes and its nonempty identifier. Pair `Sender::seal` and
`Receiver::open` in message order with identical associated data.
`Sender::export` and `Receiver::export` derive secrets using a shared
context and output length.

## PKCS#11 tokens

Enable `pkcs11` and configure a provider for GnuTLS. Use `pkcs11::token_urls`
to discover tokens. Individual objects have their own URIs. Obtain the
certificate and key object URIs from your provider.

* For standalone inspection, pass the certificate object URI to
  `pkcs11::import_certificate` to obtain an `x509::Certificate`.
* For a TLS identity, pass both object URIs to `ServerConfig::from_pkcs11`.
  Use the resulting configuration with `accept` as in the [server example](#tls-server).

## Cargo features and native support

All features are opt-in. For example, run `cargo build --features hpke,pkcs11`
or add `features = ["hpke", "pkcs11"]` to the dependency entry. Cargo generates
bindings from installed headers. Check `pkg-config --modversion gnutls` if
the build reports an unmet version requirement. With multiple features,
the highest minimum version applies.

| Feature | API and native requirements |
| --- | --- |
| `hpke` | Hybrid public key encryption via `hpke`. Requires GnuTLS 3.8.13 or later built with `--enable-hpke`. |
| `pkcs11` | Token discovery, certificate import and `ServerConfig::from_pkcs11`. Requires native PKCS#11 support and a configured provider for token access. |
| `legacy-tls` | Allows TLS 1.0 and 1.1 on clients and servers where system policy permits. |
| `ssl` | Allows SSL 3.0 independently of `legacy-tls`. Requires `--enable-ssl3-support` and a policy that permits SSL 3.0. |

Some native libraries expose an API while disabling its backend.
`Error::is_unsupported()` identifies the GnuTLS unimplemented-feature error.

Use `with_priority_options` to append GnuTLS priority options to stream
handshakes. These options can affect certificate verification and cipher
selection. DTLS uses separate priorities. Legacy versions remain gated by
their Cargo features. Enabling them keeps the client's checks of the server
certificate chain and identity.

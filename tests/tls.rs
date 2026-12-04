use rgnutls::{ClientConfig, Error, HandshakeProgress, IoDirection, ServerConfig, TlsStream};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// All keys and certificates here are public loopback test fixtures.
const CA: &[u8] = include_bytes!("fixtures/ca.pem");
const OTHER_CA: &[u8] = include_bytes!("fixtures/other-ca.pem");
const SERVER_CERT: &[u8] = include_bytes!("fixtures/serverAuth.pem");
const CLIENT_CERT: &[u8] = include_bytes!("fixtures/clientAuth.pem");
const KEY: &[u8] = include_bytes!("fixtures/server-key.pem");

fn with_timeouts(socket: TcpStream) -> TcpStream {
    let timeout = Some(Duration::from_secs(5));
    socket.set_read_timeout(timeout).unwrap();
    socket.set_write_timeout(timeout).unwrap();
    socket
}

fn serve<T: Send + 'static>(
    cert: &[u8],
    handle: impl FnOnce(Result<TlsStream, Error>) -> T + Send + 'static,
) -> (SocketAddr, JoinHandle<T>) {
    serve_config(ServerConfig::from_pem(cert, KEY).unwrap(), handle)
}

fn serve_config<T: Send + 'static>(
    server: ServerConfig,
    handle: impl FnOnce(Result<TlsStream, Error>) -> T + Send + 'static,
) -> (SocketAddr, JoinHandle<T>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        handle(server.accept(with_timeouts(socket)))
    });
    (addr, worker)
}

#[test]
fn negotiates_alpn_and_inspects_the_peer_certificate() {
    let server = ServerConfig::from_pem(SERVER_CERT, KEY)
        .unwrap()
        .with_alpn(&[b"h2", b"http/1.1"], true)
        .unwrap();
    let (addr, worker) = serve_config(server.clone(), |session| {
        let tls = session.unwrap();
        assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
        tls.close().unwrap();
    });
    let client = ClientConfig::with_ca_pem(CA).unwrap();
    let tls = client
        .clone()
        .with_alpn(&[b"http/1.1", b"h2"], true)
        .unwrap()
        .connect("localhost", dial(addr))
        .unwrap();
    assert_eq!(tls.alpn_protocol(), Some(b"h2".as_slice()));
    assert!(tls.cipher_suite().is_some());
    let cert = rgnutls::x509::Certificate::import(
        tls.peer_certificates_der()[0],
        rgnutls::x509::Encoding::Der,
    )
    .unwrap();
    assert!(cert.matches_hostname("localhost").unwrap());
    worker.join().unwrap();

    let (addr, worker) = serve_config(server, |session| assert!(session.is_err()));
    let _ = client.connect("localhost", dial(addr));
    worker.join().unwrap();
}

#[test]
fn resumes_a_verified_tls_session() {
    let server = ServerConfig::from_pem(SERVER_CERT, KEY)
        .unwrap()
        .with_session_tickets()
        .unwrap();
    let client = ClientConfig::with_ca_pem(CA).unwrap();
    let (addr, worker) = serve_config(server.clone(), |session| {
        let mut tls = session.unwrap();
        assert!(!tls.is_resumed());
        tls.write_all(b"session ticket").unwrap();
        tls.close().unwrap();
    });
    let mut tls = client
        .connect_resumable("localhost", dial(addr), None)
        .unwrap();
    let mut message = Vec::new();
    tls.read_to_end(&mut message).unwrap();
    assert_eq!(message, b"session ticket");
    let ticket = tls
        .take_resumption()
        .unwrap()
        .expect("server issued a ticket");
    assert!(tls.take_resumption().unwrap().is_none());
    worker.join().unwrap();

    let (addr, worker) = serve_config(server, |session| {
        let tls = session.unwrap();
        assert!(tls.is_resumed());
        tls.close().unwrap();
    });
    let tls = client
        .connect_resumable("localhost", dial(addr), Some(ticket))
        .unwrap();
    assert!(tls.is_resumed());
    worker.join().unwrap();
}

#[test]
fn validates_a_required_client_certificate() {
    let server = ServerConfig::with_client_ca_pem(&[(SERVER_CERT, KEY)], CA).unwrap();
    let (addr, worker) = serve_config(server.clone(), |session| {
        let mut tls = session.unwrap();
        assert!(!tls.peer_certificates_der().is_empty());
        tls.write_all(b"authenticated").unwrap();
        tls.close().unwrap();
    });
    let mut tls = ClientConfig::with_ca_and_identity_pem(CA, CLIENT_CERT, KEY)
        .unwrap()
        .connect("localhost", dial(addr))
        .unwrap();
    let mut message = Vec::new();
    tls.read_to_end(&mut message).unwrap();
    assert_eq!(message, b"authenticated");
    worker.join().unwrap();

    let (addr, worker) = serve_config(server.clone(), |session| assert!(session.is_err()));
    let _ = ClientConfig::with_ca_pem(CA)
        .unwrap()
        .connect("localhost", dial(addr));
    worker.join().unwrap();

    let (addr, worker) = serve_config(server, |session| assert!(session.is_err()));
    let _ = ClientConfig::with_ca_and_identity_pem(CA, SERVER_CERT, KEY)
        .unwrap()
        .connect("localhost", dial(addr));
    worker.join().unwrap();
}

fn dial(addr: SocketAddr) -> TcpStream {
    with_timeouts(TcpStream::connect(addr).unwrap())
}

#[test]
fn applies_custom_tls_version_priorities() {
    let server = ServerConfig::from_pem(SERVER_CERT, KEY)
        .unwrap()
        .with_priority_options("-VERS-ALL:+VERS-TLS1.2")
        .unwrap();
    let (addr, worker) = serve_config(server, |session| session.unwrap().close().unwrap());
    let client = ClientConfig::with_ca_pem(CA).unwrap();
    assert!(
        client
            .clone()
            .with_priority_options("INVALID-OPTION")
            .is_err()
    );
    let mut tls = client
        .with_priority_options("-VERS-ALL:+VERS-TLS1.2")
        .unwrap()
        .connect("localhost", dial(addr))
        .unwrap();
    assert_eq!(tls.protocol_version(), Some("TLS1.2"));
    assert_eq!(tls.read(&mut [0]).unwrap(), 0);
    worker.join().unwrap();
}

#[test]
fn resumes_a_nonblocking_handshake_and_record_read() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client_socket = dial(listener.local_addr().unwrap());
    let (server_socket, _) = listener.accept().unwrap();
    let client = ClientConfig::with_ca_pem(CA).unwrap();
    let handshake = client.start_connect("localhost", client_socket).unwrap();
    let HandshakeProgress::Pending {
        mut handshake,
        direction: IoDirection::Read,
    } = handshake.advance().unwrap()
    else {
        panic!("client should need the server's first flight");
    };
    let (allow_send, wait_to_send) = std::sync::mpsc::channel();
    let worker = thread::spawn(move || {
        let server = ServerConfig::from_pem(SERVER_CERT, KEY).unwrap();
        let mut tls = server.accept(with_timeouts(server_socket)).unwrap();
        wait_to_send.recv_timeout(Duration::from_secs(5)).unwrap();
        tls.write_all(b"async I/O").unwrap();
        tls.close().unwrap();
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut tls = loop {
        match handshake.advance().unwrap() {
            HandshakeProgress::Ready(tls) => break tls,
            HandshakeProgress::Pending {
                handshake: pending, ..
            } => handshake = pending,
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    };
    let mut buffer = [0; 32];
    assert_eq!(
        tls.try_read(&mut buffer).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(tls.direction(), Some(IoDirection::Read));
    allow_send.send(()).unwrap();
    let read = loop {
        match tls.try_read(&mut buffer) {
            Ok(read) => break read,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("{error}"),
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(&buffer[..read], b"async I/O");
    worker.join().unwrap();
}

#[test]
fn authenticates_a_pre_shared_key() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = rgnutls::psk::ServerConfig::from_file(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/psk.txt"
    ))
    .unwrap();
    let worker = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let mut tls = server.accept(with_timeouts(socket)).unwrap();
        assert_eq!(tls.psk_identity(), Some(b"test-device".as_slice()));
        tls.write_all(b"authenticated PSK").unwrap();
        tls.close().unwrap();
    });
    let client = rgnutls::psk::ClientConfig::new(b"test-device", &[0xab; 32]).unwrap();
    let mut tls = client.connect(dial(addr)).unwrap();
    let mut data = Vec::new();
    tls.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"authenticated PSK");
    worker.join().unwrap();
}

#[test]
fn exchanges_tls_over_a_custom_transport() {
    let (client_socket, server_socket) = UnixStream::pair().unwrap();
    for socket in [&client_socket, &server_socket] {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    let server = ServerConfig::from_pem(SERVER_CERT, KEY).unwrap();
    let worker = thread::spawn(move || {
        let mut tls = server.accept_transport(server_socket).unwrap();
        tls.write_all(b"custom transport").unwrap();
        tls.close().unwrap();
    });
    let mut tls = ClientConfig::with_ca_pem(CA)
        .unwrap()
        .connect_transport("localhost", client_socket)
        .unwrap();
    let mut output = Vec::new();
    tls.read_to_end(&mut output).unwrap();
    assert_eq!(output, b"custom transport");
    worker.join().unwrap();
}

#[test]
fn reports_a_custom_transport_panic_as_an_error() {
    struct BrokenTransport;

    impl Read for BrokenTransport {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("test transport read failure");
        }
    }

    impl Write for BrokenTransport {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("test transport write failure");
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    assert!(
        ClientConfig::with_ca_pem(CA)
            .unwrap()
            .connect_transport("localhost", BrokenTransport)
            .is_err()
    );
}

#[test]
fn exchanges_authenticated_dtls_datagrams() {
    let server_socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let client_socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    server_socket
        .connect(client_socket.local_addr().unwrap())
        .unwrap();
    client_socket
        .connect(server_socket.local_addr().unwrap())
        .unwrap();
    for socket in [&server_socket, &client_socket] {
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }
    let server = ServerConfig::from_pem(SERVER_CERT, KEY).unwrap();
    let worker = thread::spawn(move || {
        let mut dtls = server.accept_dtls(server_socket).unwrap();
        let mut key = [0; 32];
        dtls.export_keying_material(b"EXPORTER-rgnutls-test", None, &mut key)
            .unwrap();
        assert_eq!(dtls.recv().unwrap().unwrap(), b"first");
        assert_eq!(dtls.recv().unwrap().unwrap(), b"second");
        dtls.send(b"reply").unwrap();
        dtls.close().unwrap();
        key
    });
    let mut dtls = ClientConfig::with_ca_pem(CA)
        .unwrap()
        .connect_dtls("localhost", client_socket)
        .unwrap();
    assert_eq!(dtls.protocol_version(), Some("DTLS1.2"));
    let mut key = [0; 32];
    dtls.export_keying_material(b"EXPORTER-rgnutls-test", None, &mut key)
        .unwrap();
    dtls.send(b"first").unwrap();
    dtls.send(b"second").unwrap();
    assert_eq!(dtls.recv().unwrap().unwrap(), b"reply");
    assert_eq!(dtls.recv().unwrap(), None);
    assert_eq!(key, worker.join().unwrap());
}

#[test]
fn exchanges_multiple_records_and_receives_clean_eof() {
    let (addr, worker) = serve(SERVER_CERT, |session| {
        let mut tls = session.unwrap();
        let mut request = [0; 3];
        tls.read_exact(&mut request).unwrap();
        assert_eq!(&request, b"get");
        tls.write_all(&[b'x'; 80 * 1024]).unwrap();
        tls.flush().unwrap();
        tls.close().unwrap();
    });

    let config = ClientConfig::with_ca_pem(CA).unwrap();
    let mut tls = config.connect("localhost.", dial(addr)).unwrap();
    drop(config);
    assert!(matches!(tls.protocol_version(), Some("TLS1.2" | "TLS1.3")));
    assert_eq!(tls.write(&[]).unwrap(), 0);
    assert_eq!(tls.read(&mut []).unwrap(), 0);
    tls.write_all(b"get").unwrap();
    let mut data = Vec::new();
    tls.read_to_end(&mut data).unwrap();
    assert_eq!(data, vec![b'x'; 80 * 1024]);
    assert_eq!(tls.read(&mut [0]).unwrap(), 0);
    worker.join().unwrap();
}

#[test]
fn verifies_ip_subject_alternative_names() {
    let client = ClientConfig::with_ca_pem(CA).unwrap();
    for ip in ["127.0.0.1", "::1"] {
        let (addr, worker) = serve(SERVER_CERT, |session| session.unwrap().close().unwrap());
        let mut tls = client.connect(ip, dial(addr)).unwrap();
        assert_eq!(tls.read(&mut [0]).unwrap(), 0);
        worker.join().unwrap();
    }
}

#[test]
fn rejects_untrusted_or_wrong_identity_certificates() {
    for (ca, name, cert) in [
        (OTHER_CA, "localhost", SERVER_CERT),
        (CA, "other.example", SERVER_CERT),
        (CA, "127.0.0.2", SERVER_CERT),
        (CA, "localhost", CLIENT_CERT),
    ] {
        let (addr, worker) = serve(cert, drop);
        let result = ClientConfig::with_ca_pem(ca)
            .unwrap()
            .connect(name, dial(addr));
        assert!(
            matches!(
                result,
                Err(Error::GnuTls {
                    verification_status: Some(flags),
                    ..
                }) if flags != 0
            ),
            "expected certificate verification to fail for {name}, got {result:?}"
        );
        worker.join().unwrap();
    }
}

#[test]
fn reports_truncation_when_peer_omits_close_notify() {
    let (addr, worker) = serve(SERVER_CERT, |session| drop(session.unwrap()));
    let mut tls = ClientConfig::with_ca_pem(CA)
        .unwrap()
        .connect("localhost", dial(addr))
        .unwrap();
    assert_eq!(
        tls.read(&mut [0]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(
        tls.write(b"ping").unwrap_err().kind(),
        io::ErrorKind::BrokenPipe
    );
    worker.join().unwrap();
}

#[test]
fn rejects_invalid_configuration_and_server_names() {
    assert!(matches!(
        ClientConfig::with_ca_pem(&[]),
        Err(Error::InvalidInput(_))
    ));
    assert!(ClientConfig::with_ca_pem(b"malformed").is_err());
    assert!(ServerConfig::from_pem(SERVER_CERT, b"malformed").is_err());

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client = ClientConfig::with_ca_pem(CA).unwrap();
    for name in ["", "local\0host", "*.example.org", "https://example.org"] {
        let socket = dial(listener.local_addr().unwrap());
        assert!(matches!(
            client.connect(name, socket),
            Err(Error::InvalidInput(_))
        ));
    }
}

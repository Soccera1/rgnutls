use rgnutls::{ClientConfig, Error, ServerConfig, TlsStream};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread::{self, JoinHandle};
use std::time::Duration;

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
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = ServerConfig::from_pem(cert, KEY).unwrap();
    let worker = thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        handle(server.accept(with_timeouts(socket)))
    });
    (addr, worker)
}

fn dial(addr: SocketAddr) -> TcpStream {
    with_timeouts(TcpStream::connect(addr).unwrap())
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

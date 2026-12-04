use crate::{Error, TlsStream};
use std::io::{self, Write};

/// An authenticated DTLS session over a connected, blocking UDP socket.
pub struct DtlsSocket(pub(crate) TlsStream);

impl DtlsSocket {
    /// Return the negotiated DTLS protocol version.
    pub fn protocol_version(&self) -> Option<&str> {
        self.0.protocol_version()
    }

    /// Return the negotiated cipher suite name.
    pub fn cipher_suite(&self) -> Option<&str> {
        self.0.cipher_suite()
    }

    /// Return the negotiated ALPN identifier as opaque bytes.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.0.alpn_protocol()
    }

    /// Borrow the peer's DER certificates in the order sent by the peer.
    pub fn peer_certificates_der(&self) -> Vec<&[u8]> {
        self.0.peer_certificates_der()
    }

    /// Return the largest plaintext datagram this session can send in one record.
    pub fn datagram_limit(&self) -> usize {
        self.0.datagram_limit()
    }

    /// Send one nonempty datagram within the session's datagram limit.
    pub fn send(&mut self, datagram: &[u8]) -> io::Result<()> {
        if datagram.is_empty() || datagram.len() > self.datagram_limit() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid DTLS datagram length",
            ));
        }
        if self.0.write(datagram)? != datagram.len() {
            return Err(io::Error::other("short DTLS datagram send"));
        }
        Ok(())
    }

    /// Receive a whole datagram, or `None` after a peer close notification.
    pub fn recv(&mut self) -> io::Result<Option<Vec<u8>>> {
        self.0.receive_datagram()
    }

    /// Derive application-specific keying material from this DTLS session.
    pub fn export_keying_material(
        &mut self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        self.0.export_keying_material(label, context, out)
    }

    /// Send a close notification and drop the underlying UDP socket.
    pub fn close(self) -> Result<(), Error> {
        self.0.close()
    }
}

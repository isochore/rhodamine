//! TLS for the tunnel between nodes, and for upstreams outside the cluster.

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, RwLock};

use ed25519_dalek::SigningKey;
use lattice::proto::Usage;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key,
};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    ServerConfig, SignatureScheme,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::Store;
use crate::keys::Keys;
use crate::relay::{Io, Stream};
use crate::sync::read;
use crate::web::Dial;

/// The ALPN value of the tunnel.
pub const TUNNEL: &[u8] = b"laminar/1";

/// DER of a SubjectPublicKeyInfo with an Ed25519 key, before the key.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// DER of a PKCS #8 private key with an Ed25519 seed, before the seed.
const PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// The provider for all TLS of the process.
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    PROVIDER.clone()
}

/// The class of a failed certificate check. The error itself can quote the certificate.
pub fn untrusted(error: &io::Error) -> Option<&'static str> {
    let Error::InvalidCertificate(reason) = error.get_ref()?.downcast_ref()? else {
        return None;
    };
    Some(match reason {
        CertificateError::UnknownIssuer => "unknown_issuer",
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => "expired",
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            "different_name"
        }
        _ => "other",
    })
}

/// The TLS configurations of the proxy.
pub struct Tls {
    store: Arc<RwLock<Store>>,
    acceptor: TlsAcceptor,
    connector: TlsConnector,
    /// Upstream connectors: without ALPN, for HTTP/1.1, and for HTTP/2 with HTTP/1.1.
    upstream: [TlsConnector; 3],
}

impl Tls {
    /// Makes the configurations. Upstreams use the root certificates of the system.
    pub fn new(store: Arc<RwLock<Store>>, keys: Arc<Keys>) -> io::Result<Self> {
        let provider = provider();
        let ring = Arc::new(Ring {
            store: store.clone(),
            algorithms: provider.signature_verification_algorithms,
        });
        let own = Arc::new(OwnKey(keys));

        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .map_err(io::Error::other)?
            .with_client_cert_verifier(ring.clone())
            .with_cert_resolver(own.clone());
        server.alpn_protocols = vec![TUNNEL.to_vec()];
        // A resumed session does not prove the possession of a key.
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;

        let mut client = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&TLS13])
            .map_err(io::Error::other)?
            .dangerous()
            .with_custom_certificate_verifier(ring)
            .with_client_cert_resolver(own);
        client.alpn_protocols = vec![TUNNEL.to_vec()];
        client.resumption = Resumption::disabled();

        let mut roots = RootCertStore::empty();
        let system = rustls_native_certs::load_native_certs();
        for error in &system.errors {
            tracing::warn!(%error, "root certificates not loaded");
        }
        roots.add_parsable_certificates(system.certs);
        let roots = Arc::new(roots);
        let upstream = |alpn: &[&[u8]]| -> io::Result<TlsConnector> {
            let mut config = ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            config.alpn_protocols = alpn.iter().map(|name| name.to_vec()).collect();
            Ok(Arc::new(config).into())
        };
        Ok(Self {
            upstream: [
                upstream(&[])?,
                upstream(&[b"http/1.1"])?,
                upstream(&[b"h2", b"http/1.1"])?,
            ],
            acceptor: Arc::new(server).into(),
            connector: Arc::new(client).into(),
            store,
        })
    }

    /// Accepts a tunnel. Returns the stream and the node of the client.
    pub async fn accept(&self, io: Io) -> io::Result<(Io, String)> {
        let stream = self.acceptor.accept(io).await?;
        let node = self.node(stream.get_ref().1.peer_certificates())?;
        Ok((Box::new(stream), node))
    }

    /// Opens a tunnel to a pod on `node`.
    pub async fn connect(
        &self,
        io: impl Stream + 'static,
        pod: IpAddr,
        node: &str,
    ) -> io::Result<Io> {
        let stream = self
            .connector
            .connect(ServerName::IpAddress(pod.into()), io)
            .await?;
        if self.node(stream.get_ref().1.peer_certificates())? != node {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the key is not from the node of the pod",
            ));
        }
        Ok(Box::new(stream))
    }

    /// Starts TLS with an upstream that has a certificate for the name in `dial`. Reports whether
    /// the upstream selected HTTP/2.
    pub async fn originate(
        &self,
        io: impl Stream + 'static,
        name: &str,
        dial: &Dial,
    ) -> io::Result<(Io, bool)> {
        let name = ServerName::try_from(name.to_owned())
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let [none, http1, http2] = &self.upstream;
        let connector = if dial.opaque {
            none
        } else if dial.h2 {
            http2
        } else {
            http1
        };
        let stream = connector.connect(name, io).await?;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        Ok((Box::new(stream), h2))
    }

    fn node(&self, certificates: Option<&[CertificateDer<'_>]>) -> io::Result<String> {
        let node = certificates.and_then(|c| c.first()).and_then(|c| {
            let store = read(&self.store);
            store
                .tunnel_node(c.strip_prefix(&SPKI_PREFIX)?)
                .map(str::to_owned)
        });
        node.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the key is not in the key ring",
            )
        })
    }
}

/// Accepts the live keys of all nodes.
struct Ring {
    store: Arc<RwLock<Store>>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for Ring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ring")
    }
}

impl Ring {
    fn check(&self, key: &CertificateDer<'_>) -> Result<(), Error> {
        let known = key
            .strip_prefix(&SPKI_PREFIX)
            .is_some_and(|k| read(&self.store).tunnel_node(k).is_some());
        if known {
            Ok(())
        } else {
            Err(CertificateError::ApplicationVerificationFailure.into())
        }
    }

    fn signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let key = SubjectPublicKeyInfoDer::from(key.as_ref());
        verify_tls13_signature_with_raw_key(message, &key, signature, &self.algorithms)
    }
}

fn no_tls12() -> Error {
    Error::General("the tunnel needs TLS 1.3".to_owned())
}

impl ServerCertVerifier for Ring {
    fn verify_server_cert(
        &self,
        key: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.check(key).map(|()| ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, key, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

impl ClientCertVerifier for Ring {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        key: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        self.check(key).map(|()| ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(no_tls12())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        key: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, key, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

/// Gives the live key of this node to each handshake.
struct OwnKey(Arc<Keys>);

impl std::fmt::Debug for OwnKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnKey")
    }
}

impl OwnKey {
    fn certified(&self) -> Option<Arc<CertifiedKey>> {
        let key: &SigningKey = &self.0.current(Usage::Live).signing;
        let private = PrivatePkcs8KeyDer::from([&PKCS8_PREFIX[..], key.as_bytes()].concat());
        let public = [&SPKI_PREFIX[..], key.verifying_key().as_bytes()].concat();
        let signer = provider()
            .key_provider
            .load_private_key(private.into())
            .ok()?;
        Some(Arc::new(CertifiedKey::new(vec![public.into()], signer)))
    }
}

impl ResolvesServerCert for OwnKey {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.certified()
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

impl ResolvesClientCert for OwnKey {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.certified()
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use crate::node::Node;

    // The proxy accepts an envelope in a tunnel without a check for a second use.
    #[test]
    fn nobody_can_send_the_data_of_a_tunnel_again() {
        let tls = &Node::for_test(0).tls;
        assert_eq!(tls.acceptor.config().max_early_data_size, 0);
        assert!(!tls.connector.config().enable_early_data);
    }
}

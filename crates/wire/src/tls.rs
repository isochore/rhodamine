//! TLS for the tunnel between nodes, and for upstreams outside the cluster.

use std::io;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, RwLock};

use aws_lc_rs::hmac;
use lattice::proto::{FlowEnvelope, Usage};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ResolvesClientCert, Resumption};
use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
use rustls::crypto::{
    CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature_with_raw_key,
};
use rustls::pki_types::{CertificateDer, ServerName, SubjectPublicKeyInfoDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use rustls::{
    CertificateError, ClientConfig, ConnectionCommon, DigitallySignedStruct, DistinguishedName,
    Error, RootCertStore, ServerConfig, SignatureScheme,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::config::Store;
use crate::keys::Keys;
use crate::relay::{Io, Stream};
use crate::sync::read;
use crate::tunnel::Link;
use crate::web::Dial;

/// The ALPN value of the tunnel.
pub const TUNNEL: &[u8] = b"rhodamine/1";

/// The exporter label of the keys of a tunnel (RFC 5705 section 4).
const EXPORTER: &[u8] = b"EXPERIMENTAL rhodamine/flow/v1";
/// The exporter contexts: the side that sends the data.
const CLIENT: &[u8] = b"client";
const SERVER: &[u8] = b"server";

/// DER of a SubjectPublicKeyInfo with an Ed25519 key, before the key.
const SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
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

/// The proxy at the other end of a tunnel, and the keys of the tunnel for its envelopes, one for each
/// direction. Only the two proxies have them.
#[derive(Debug)]
pub struct Channel {
    /// The node of the other proxy.
    pub node: String,
    /// The public key of that node.
    pub(crate) key: Vec<u8>,
    send: hmac::Key,
    receive: hmac::Key,
}

impl Channel {
    fn new(node: String, key: Vec<u8>, send: &[u8; 32], receive: &[u8; 32]) -> Self {
        let mac = |secret: &[u8]| hmac::Key::new(hmac::HMAC_SHA256, secret);
        Self {
            node,
            key,
            send: mac(send),
            receive: mac(receive),
        }
    }

    /// Authenticates the signed bytes of an envelope for the other proxy.
    pub fn seal(&self, message: &[u8]) -> Vec<u8> {
        hmac::sign(&self.send, message).as_ref().to_vec()
    }

    /// Reports whether the envelope with these signed bytes is from the other proxy.
    pub fn is_authentic(&self, envelope: &FlowEnvelope, message: &[u8]) -> bool {
        envelope.attesting_node_id == self.node
            && hmac::verify(&self.receive, message, &envelope.signature).is_ok()
    }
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

        // With more groups, a client also makes a key for a group that no tunnel uses.
        let tunnel = Arc::new(CryptoProvider {
            kx_groups: vec![X25519MLKEM768],
            ..(*provider).clone()
        });
        let mut server = ServerConfig::builder_with_provider(tunnel.clone())
            .with_protocol_versions(&[&TLS13])
            .map_err(io::Error::other)?
            .with_client_cert_verifier(ring.clone())
            .with_cert_resolver(own.clone());
        server.alpn_protocols = vec![TUNNEL.to_vec()];
        // A resumed session does not prove the possession of a key.
        server.session_storage = Arc::new(NoServerSessionStorage {});
        server.send_tls13_tickets = 0;

        let mut client = ClientConfig::builder_with_provider(tunnel)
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

    /// Accepts a tunnel.
    pub async fn accept(&self, io: Io) -> io::Result<Link> {
        let stream = self.acceptor.accept(io).await?;
        let channel = self.channel(stream.get_ref().1, [SERVER, CLIENT])?;
        Ok(Link::new(Box::new(stream), Arc::new(channel)))
    }

    /// Opens a tunnel to a pod on `node`.
    pub async fn connect(
        &self,
        io: impl Stream + 'static,
        pod: IpAddr,
        node: &str,
    ) -> io::Result<Link> {
        let stream = self
            .connector
            .connect(ServerName::IpAddress(pod.into()), io)
            .await?;
        let channel = self.channel(stream.get_ref().1, [CLIENT, SERVER])?;
        if channel.node != node {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the key is not from the node of the pod",
            ));
        }
        Ok(Link::new(Box::new(stream), Arc::new(channel)))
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

    /// Makes the keys of a tunnel for the data from this side and from the other side.
    fn channel<T>(
        &self,
        tls: &ConnectionCommon<T>,
        [send, receive]: [&[u8]; 2],
    ) -> io::Result<Channel> {
        let key = tls
            .peer_certificates()
            .and_then(|c| c.first()?.strip_prefix(&SPKI_PREFIX));
        let node = key.and_then(|k| read(&self.store).tunnel_node(k).map(str::to_owned));
        let (Some(key), Some(node)) = (key, node) else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the key is not in the key ring",
            ));
        };
        let secret = |side| {
            tls.export_keying_material([0; 32], EXPORTER, Some(side))
                .map_err(io::Error::other)
        };
        Ok(Channel::new(
            node,
            key.to_vec(),
            &secret(send)?,
            &secret(receive)?,
        ))
    }

    /// Reports whether the key ring still has the key of the other proxy.
    pub fn knows(&self, channel: &Channel) -> bool {
        read(&self.store).tunnel_node(&channel.key) == Some(&channel.node)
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
    fn certified(&self) -> Arc<CertifiedKey> {
        let key = self.0.current(Usage::Live);
        let public = [&SPKI_PREFIX[..], &key.public.key].concat();
        Arc::new(CertifiedKey::new(
            vec![public.into()],
            key.signing.0.clone(),
        ))
    }
}

impl ResolvesServerCert for OwnKey {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.certified())
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }
}

impl ResolvesClientCert for OwnKey {
    fn resolve(&self, _: &[&[u8]], _: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.certified())
    }

    fn only_raw_public_keys(&self) -> bool {
        true
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[cfg(test)]
impl Channel {
    /// The two ends of a tunnel between two pods of one node.
    pub fn pair(node: &str) -> [Arc<Self>; 2] {
        let (client, server) = ([1; 32], [2; 32]);
        [(client, server), (server, client)].map(|(send, receive)| {
            Arc::new(Self::new(node.to_owned(), Vec::new(), &send, &receive))
        })
    }
}

#[cfg(test)]
mod tests {
    use lattice::proto::{ConfigDelta, PublicKey, Resource, resource::Kind};
    use rustls::NamedGroup;

    use super::*;
    use crate::node::Node;
    use crate::sync::write;

    #[tokio::test]
    async fn each_direction_of_each_tunnel_has_its_own_key() {
        let nodes = ["a", "b"].map(|name| {
            let mut node = Node::for_test(0);
            Arc::get_mut(&mut node).unwrap().name = name.to_owned();
            node
        });
        let upserts = nodes.iter().map(|node| {
            let key = node.keys.current(Usage::Live);
            Resource {
                name: format!("key/{}", node.name),
                kind: Some(Kind::PublicKey(PublicKey {
                    node: node.name.clone(),
                    ..key.public.clone()
                })),
            }
        });
        let ring = ConfigDelta {
            upserts: upserts.collect(),
            ..Default::default()
        };
        for node in &nodes {
            write(&node.store).apply(ring.clone());
        }
        let [a, b] = &nodes;
        let open = async || {
            let (client, server) = tokio::io::duplex(1 << 14);
            let (client, server) = tokio::try_join!(
                a.tls.connect(client, [127, 0, 0, 1].into(), "b"),
                b.tls.accept(Box::new(server)),
            )
            .unwrap();
            (client.channel, server.channel)
        };
        let (client, server) = open().await;
        let (other_client, _) = open().await;
        for (from, node, to, message, want) in [
            (&client, "a", &server, "m", true),
            (&server, "b", &client, "m", true),
            (&client, "a", &server, "n", false),
            (&client, "b", &server, "m", false),
            (&client, "b", &client, "m", false),
            (&other_client, "a", &server, "m", false),
        ] {
            let envelope = FlowEnvelope {
                attesting_node_id: node.to_owned(),
                signature: from.seal(b"m"),
                ..Default::default()
            };
            let got = to.is_authentic(&envelope, message.as_bytes());
            assert_eq!(got, want, "{} from {node}: {message}", to.node);
        }
    }

    #[test]
    fn authentication_in_a_tunnel_has_the_format_of_the_rfc() {
        #[derive(serde::Deserialize)]
        struct Tunnel {
            key: String,
            header: String,
        }
        #[derive(serde::Deserialize)]
        struct Vectors {
            tunnel: Tunnel,
        }
        let vectors = include_str!("../../../test/vectors/envelope.json");
        let Vectors { tunnel } = serde_json::from_str(vectors).unwrap();
        let byte = |i: usize| u8::from_str_radix(&tunnel.key[2 * i..][..2], 16).unwrap();
        let key = std::array::from_fn(byte);
        let want = lattice::decode_header(tunnel.header.as_bytes()).unwrap();
        let channel = Channel::new("node-a".to_owned(), Vec::new(), &key, &key);
        let mut got = want.clone();
        lattice::seal(&mut got, |message| {
            assert!(channel.is_authentic(&want, message));
            Ok(channel.seal(message))
        })
        .unwrap();
        assert_eq!(got, want);
    }

    // The proxy accepts an envelope in a tunnel without a check for a second use.
    #[test]
    fn nobody_can_send_the_data_of_a_tunnel_again() {
        let tls = &Node::for_test(0).tls;
        assert_eq!(tls.acceptor.config().max_early_data_size, 0);
        assert!(!tls.connector.config().enable_early_data);
    }

    // A recorded tunnel must stay secret when a quantum computer can break X25519.
    #[test]
    fn tunnel_has_only_the_hybrid_key_exchange() {
        let tls = &Node::for_test(0).tls;
        for provider in [
            tls.acceptor.config().crypto_provider(),
            tls.connector.config().crypto_provider(),
        ] {
            let groups = provider.kx_groups.iter().map(|group| group.name());
            assert_eq!(Vec::from_iter(groups), [NamedGroup::X25519MLKEM768]);
        }
    }
}

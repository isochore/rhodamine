//! Server certificates for `tls.mode: Intercept`, signed by the interception CA.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use anyhow::Result;
use rcgen::{CertificateParams, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::PrivateKeyDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use time::{Duration, OffsetDateTime};

const VALIDITY: Duration = Duration::hours(24);
const RENEW_BEFORE: Duration = Duration::hours(12);
const CLOCK_SKEW: Duration = Duration::hours(1);
const MAX_CACHED: usize = 1024;

/// Makes and keeps short-lived certificates for the names that clients connect to.
pub struct CertStore {
    issuer: Issuer<'static, KeyPair>,
    key: KeyPair,
    signer: Arc<dyn SigningKey>,
    provider: Arc<CryptoProvider>,
    cache: Mutex<HashMap<String, (OffsetDateTime, Arc<CertifiedKey>)>>,
}

impl CertStore {
    /// Loads the interception CA. The provider is the one that the other TLS code uses.
    pub fn new(
        ca_certificate_pem: &str,
        ca_key_pem: &str,
        provider: Arc<CryptoProvider>,
    ) -> Result<Arc<Self>> {
        let ca_key = KeyPair::from_pem(ca_key_pem)?;
        let key = KeyPair::generate()?;
        let der = PrivateKeyDer::try_from(key.serialize_der()).map_err(anyhow::Error::msg)?;
        Ok(Arc::new(Self {
            issuer: Issuer::from_ca_cert_pem(ca_certificate_pem, ca_key)?,
            key,
            signer: provider.key_provider.load_private_key(der)?,
            provider,
            cache: Mutex::default(),
        }))
    }

    /// Gives the server configuration for one connection. A client that connects to an address
    /// sends no server name, and gets a certificate for the destination address.
    pub fn server_config(self: &Arc<Self>, destination: IpAddr) -> Result<ServerConfig> {
        let resolver = Resolver {
            store: self.clone(),
            destination: destination.to_canonical(),
        };
        let mut config = ServerConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(config)
    }

    fn certificate(&self, name: &str, now: OffsetDateTime) -> Result<Arc<CertifiedKey>> {
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((renew, certificate)) = cache.get(name)
            && now < *renew
        {
            return Ok(certificate.clone());
        }
        let mut params = CertificateParams::new([name.to_owned()])?;
        params.not_before = now - CLOCK_SKEW;
        params.not_after = now + VALIDITY;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let certificate = params.signed_by(&self.key, &self.issuer)?;
        let chain = vec![certificate.der().clone()];
        let certificate = Arc::new(CertifiedKey::new(chain, self.signer.clone()));
        if cache.len() >= MAX_CACHED {
            cache.clear();
        }
        let renew = params.not_after - RENEW_BEFORE;
        cache.insert(name.to_owned(), (renew, certificate.clone()));
        Ok(certificate)
    }
}

struct Resolver {
    store: Arc<CertStore>,
    destination: IpAddr,
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Resolver({})", self.destination)
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        let name = match hello.server_name() {
            Some(name) => name.to_ascii_lowercase(),
            None => self.destination.to_string(),
        };
        let certificate = self.store.certificate(&name, OffsetDateTime::now_utc());
        if certificate.is_err() {
            // The pod controls the server name, and the error can quote it.
            tracing::warn!("no interception certificate for the server name");
        }
        certificate.ok()
    }
}

#[cfg(test)]
mod tests {
    use rcgen::{BasicConstraints, CertifiedIssuer, IsCa};
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::io::duplex;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use super::*;

    fn provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    fn authority() -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn clients_trust_the_certificates() {
        let ca = authority();
        let store = CertStore::new(&ca.pem(), &ca.key().serialize_pem(), provider()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let destination = "::ffff:203.0.113.7".parse().unwrap();
        for (name, alpn) in [
            ("api.github.com", "h2"),
            ("api.github.com", "http/1.1"),
            ("203.0.113.7", "h2"),
        ] {
            let mut client = ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            client.alpn_protocols = vec![alpn.into()];
            let (near, far) = duplex(1 << 16);
            let acceptor = TlsAcceptor::from(Arc::new(store.server_config(destination).unwrap()));
            let server_name = ServerName::try_from(name).unwrap();
            let (client, server) = tokio::join!(
                TlsConnector::from(Arc::new(client)).connect(server_name, near),
                acceptor.accept(far),
            );
            assert_eq!(
                client.unwrap().get_ref().1.alpn_protocol(),
                Some(alpn.as_bytes())
            );
            server.unwrap();
        }
        assert_eq!(store.cache.lock().unwrap().len(), 2);
    }

    #[test]
    fn renews_and_limits_the_cache() {
        let ca = authority();
        let store = CertStore::new(&ca.pem(), &ca.key().serialize_pem(), provider()).unwrap();
        let now = OffsetDateTime::now_utc();
        let first = store.certificate("a.test", now).unwrap();
        let before = now + VALIDITY - RENEW_BEFORE - Duration::SECOND;
        assert!(Arc::ptr_eq(
            &first,
            &store.certificate("a.test", before).unwrap()
        ));
        let after = before + Duration::SECOND;
        assert!(!Arc::ptr_eq(
            &first,
            &store.certificate("a.test", after).unwrap()
        ));
        for index in 0..=MAX_CACHED {
            store.certificate(&format!("n{index}.test"), now).unwrap();
        }
        assert!(store.cache.lock().unwrap().len() <= MAX_CACHED);
    }
}

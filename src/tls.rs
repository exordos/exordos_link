// SPDX-License-Identifier: Apache-2.0
use crate::Result;
use arc_swap::ArcSwap;
use sha2::{Digest, Sha256};
use spiffe::{SpiffeId, X509Source, cert::spiffe_id_from_der};
use spiffe_rustls::{mtls_client, mtls_server};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_rustls::rustls::{
    self, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, RootCertStore,
    ServerConfig, SignatureScheme,
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        verify_server_cert_signed_by_trust_anchor,
    },
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    server::{
        NoServerSessionStorage, ParsedCertificate, WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};

const DEFAULT_CREDENTIALS_PATH: &str = "/var/lib/exordos/link/identity.pem";

fn non_empty(value: Option<OsString>) -> Option<OsString> {
    value.filter(|value| !value.is_empty())
}

#[derive(Debug, PartialEq)]
enum SourceSpec {
    Pem(PathBuf),
    Workload,
}

fn resolve_source_env(
    credentials: Option<OsString>,
    workload_socket: Option<OsString>,
) -> SourceSpec {
    if let Some(path) = non_empty(credentials) {
        SourceSpec::Pem(path.into())
    } else if non_empty(workload_socket).is_some() {
        SourceSpec::Workload
    } else {
        SourceSpec::Pem(DEFAULT_CREDENTIALS_PATH.into())
    }
}

pub enum CredentialSource {
    Pem(PathBuf),
    Workload(X509Source),
}

impl CredentialSource {
    pub async fn from_env() -> Result<Self> {
        match resolve_source_env(
            std::env::var_os("EXORDOS_LINK_CREDENTIALS"),
            std::env::var_os("SPIFFE_ENDPOINT_SOCKET"),
        ) {
            SourceSpec::Pem(path) => Ok(Self::Pem(path)),
            SourceSpec::Workload => Ok(Self::Workload(X509Source::new().await?)),
        }
    }

    pub fn load(&self) -> Result<Credentials> {
        let material = match self {
            Self::Pem(path) => CredentialMaterial::Pem(PemCredentials::load(path)?),
            Self::Workload(source) => CredentialMaterial::Workload(source.clone()),
        };
        Ok(Credentials(material))
    }
}

pub type AllowedPeers = Arc<ArcSwap<BTreeSet<SpiffeId>>>;

pub struct Credentials(CredentialMaterial);

enum CredentialMaterial {
    Pem(PemCredentials),
    Workload(X509Source),
}

impl Credentials {
    pub fn generation(&self) -> Option<[u8; 32]> {
        match &self.0 {
            CredentialMaterial::Pem(pem) => Some(pem.generation),
            CredentialMaterial::Workload(_) => None,
        }
    }

    pub fn id(&self) -> Result<SpiffeId> {
        match &self.0 {
            CredentialMaterial::Pem(pem) => Ok(pem.id.clone()),
            CredentialMaterial::Workload(source) => Ok(source.svid()?.spiffe_id().clone()),
        }
    }

    pub fn server(&self, allowed: AllowedPeers) -> Result<ServerConfig> {
        match &self.0 {
            CredentialMaterial::Pem(pem) => pem.server(allowed),
            CredentialMaterial::Workload(source) => Ok(mtls_server(source.clone())
                .authorize(move |peer: &SpiffeId| allowed.load().contains(peer))
                .build()?),
        }
    }

    pub fn client(&self, allowed: AllowedPeers) -> Result<ClientConfig> {
        match &self.0 {
            CredentialMaterial::Pem(pem) => pem.client(allowed),
            CredentialMaterial::Workload(source) => Ok(mtls_client(source.clone())
                .authorize(move |peer: &SpiffeId| allowed.load().contains(peer))
                .build()?),
        }
    }
}

struct PemCredentials {
    id: SpiffeId,
    generation: [u8; 32],
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    roots: Arc<RootCertStore>,
}

impl PemCredentials {
    fn load(path: &Path) -> Result<Self> {
        let pem = std::fs::read(path)?;
        let mut certs = CertificateDer::pem_slice_iter(&pem);
        let certificate = certs.next().ok_or("missing workload certificate")??;
        let mut roots = RootCertStore::empty();
        for root in certs {
            roots.add(root?)?;
        }
        if roots.is_empty() {
            return Err("missing trust bundle".into());
        }
        let key = PrivateKeyDer::from_pem_slice(&pem)?;
        let roots = Arc::new(roots);
        let provider = CryptoProvider::get_default().expect("TLS provider installed");
        let now = UnixTime::now();
        let server_valid = verify_server_cert_signed_by_trust_anchor(
            &ParsedCertificate::try_from(&certificate)?,
            &roots,
            &[],
            now,
            provider.signature_verification_algorithms.all,
        );
        if server_valid.is_err() {
            WebPkiClientVerifier::builder(roots.clone())
                .build()?
                .verify_client_cert(&certificate, &[], now)?;
        }
        Ok(Self {
            id: spiffe_id_from_der(certificate.as_ref())?,
            generation: Sha256::digest(&pem).into(),
            certificate,
            key,
            roots,
        })
    }

    fn server(&self, allowed: AllowedPeers) -> Result<ServerConfig> {
        let inner = WebPkiClientVerifier::builder(self.roots.clone()).build()?;
        let verifier = Arc::new(ClientIdentity { inner, allowed });
        let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.certificate.clone()], self.key.clone_key())?;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(config)
    }

    fn client(&self, allowed: AllowedPeers) -> Result<ClientConfig> {
        let verifier = Arc::new(ServerIdentity {
            roots: self.roots.clone(),
            provider: CryptoProvider::get_default()
                .expect("TLS provider installed")
                .clone(),
            allowed,
        });
        let mut config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_auth_cert(vec![self.certificate.clone()], self.key.clone_key())?;
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_sni = false;
        Ok(config)
    }
}

#[derive(Debug)]
struct ServerIdentity {
    roots: Arc<RootCertStore>,
    provider: Arc<CryptoProvider>,
    allowed: AllowedPeers,
}

impl ServerCertVerifier for ServerIdentity {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, Error> {
        verify_server_cert_signed_by_trust_anchor(
            &ParsedCertificate::try_from(certificate)?,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        let id = spiffe_id_from_der(certificate.as_ref())
            .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if !self.allowed.load().contains(&id) {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct ClientIdentity {
    inner: Arc<dyn ClientCertVerifier>,
    allowed: AllowedPeers,
}

impl ClientCertVerifier for ClientIdentity {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let id = spiffe_id_from_der(end_entity.as_ref())
            .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        if !self.allowed.load().contains(&id) {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::process::Command;
    use std::sync::Once;

    fn ensure_provider() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        });
    }

    fn run_openssl(args: &[&str]) {
        let output = Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl binary available");
        assert!(
            output.status.success(),
            "openssl {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let unique = format!(
                "exordos-link-tls-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            );
            let path = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn issue_pem(dir: &Path, name: &str, spiffe_id: &str, eku: &str, serial: &str) -> PathBuf {
        let key = dir.join(format!("{name}.key"));
        let csr = dir.join(format!("{name}.csr"));
        let crt = dir.join(format!("{name}.crt"));
        let ext = dir.join(format!("{name}.ext"));
        let ca_crt = dir.join("ca.crt");
        let ca_key = dir.join("ca.key");
        std::fs::write(
            &ext,
            format!(
                "basicConstraints=critical,CA:FALSE\n\
                 keyUsage=critical,digitalSignature\n\
                 extendedKeyUsage={eku}\n\
                 subjectAltName=critical,URI:{spiffe_id}\n"
            ),
        )
        .unwrap();
        run_openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
        ]);
        run_openssl(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca_crt.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-set_serial",
            serial,
            "-days",
            "1",
            "-extfile",
            ext.to_str().unwrap(),
            "-out",
            crt.to_str().unwrap(),
        ]);
        let pem = dir.join(format!("{name}.pem"));
        let mut bundle = std::fs::read(&crt).unwrap();
        bundle.extend_from_slice(&std::fs::read(&ca_crt).unwrap());
        bundle.extend_from_slice(&std::fs::read(&key).unwrap());
        std::fs::write(&pem, bundle).unwrap();
        pem
    }

    fn create_ca(dir: &Path) {
        let ca_key = dir.join("ca.key");
        let ca_crt = dir.join("ca.crt");
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-subj",
            "/CN=Test CA",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_crt.to_str().unwrap(),
            "-days",
            "1",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]);
    }

    fn handshake(
        client: Arc<ClientConfig>,
        server: Arc<ServerConfig>,
    ) -> std::result::Result<(), rustls::Error> {
        let mut client =
            rustls::ClientConnection::new(client, ServerName::try_from("spiffe.invalid").unwrap())?;
        let mut server = rustls::ServerConnection::new(server)?;
        for _ in 0..32 {
            let mut bytes = Vec::new();
            client.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                server.read_tls(&mut Cursor::new(bytes)).unwrap();
                server.process_new_packets()?;
            }
            let mut bytes = Vec::new();
            server.write_tls(&mut bytes).unwrap();
            if !bytes.is_empty() {
                client.read_tls(&mut Cursor::new(bytes)).unwrap();
                client.process_new_packets()?;
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
        }
        panic!("TLS handshake did not complete");
    }

    #[test]
    fn resolve_source_env_ignores_empty_values() {
        assert_eq!(
            resolve_source_env(Some(OsString::from("")), Some(OsString::from("unix:///a"))),
            SourceSpec::Workload
        );
        assert_eq!(
            resolve_source_env(Some(OsString::from("")), Some(OsString::from(""))),
            SourceSpec::Pem(PathBuf::from(DEFAULT_CREDENTIALS_PATH))
        );
        assert_eq!(
            resolve_source_env(
                Some(OsString::from("/tmp/id.pem")),
                Some(OsString::from("unix:///a"))
            ),
            SourceSpec::Pem(PathBuf::from("/tmp/id.pem"))
        );
    }

    #[test]
    fn pem_server_rejects_unauthorized_client_during_handshake() {
        ensure_provider();
        let dir = TempDir::new("client-auth");
        create_ca(&dir.0);
        let server_pem = issue_pem(
            &dir.0,
            "server",
            "spiffe://example.test/backend",
            "clientAuth,serverAuth",
            "1",
        );
        let client_pem = issue_pem(
            &dir.0,
            "client",
            "spiffe://example.test/client",
            "clientAuth",
            "2",
        );
        let server_creds = PemCredentials::load(&server_pem).unwrap();
        let client_creds = PemCredentials::load(&client_pem).unwrap();

        let allowed_server = Arc::new(ArcSwap::from_pointee(BTreeSet::from([SpiffeId::new(
            "spiffe://example.test/backend",
        )
        .unwrap()])));
        let client_cfg = Arc::new(client_creds.client(allowed_server).unwrap());

        let allowed_clients = Arc::new(ArcSwap::from_pointee(BTreeSet::from([SpiffeId::new(
            "spiffe://example.test/other",
        )
        .unwrap()])));
        let server_cfg = Arc::new(server_creds.server(allowed_clients.clone()).unwrap());
        assert!(
            handshake(client_cfg.clone(), server_cfg.clone()).is_err(),
            "unauthorized client should fail during TLS handshake"
        );

        allowed_clients.store(Arc::new(BTreeSet::from([SpiffeId::new(
            "spiffe://example.test/client",
        )
        .unwrap()])));
        handshake(client_cfg, server_cfg).unwrap();
    }
}

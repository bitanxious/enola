use std::collections::HashMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use kernel::{Capabilities, NodeId};
use parking_lot::RwLock;
use rcgen::{CertificateParams, DistinguishedName as RcgenDn, ExtendedKeyUsagePurpose, KeyPair};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as RingKeyPair, UnparsedPublicKey};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    ServerConfig, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use x509_parser::parse_x509_certificate;

const KEY_BYTES: usize = 32;
const ED25519_OID: &str = "1.3.101.112";
const PKCS8_ED25519_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IdentityError {
    #[error("failed to generate random key material")]
    Random,
    #[error("invalid hex key encoding")]
    InvalidHex,
    #[error("invalid ed25519 key material")]
    InvalidKey,
    #[error("failed to access key file")]
    Io(#[from] std::io::Error),
    #[error("key file has overly permissive mode {0:04o}; expected 0600")]
    InsecurePermissions(u32),
    #[error("failed to build self-signed node certificate: {0}")]
    Certificate(String),
    #[error("failed to configure tls: {0}")]
    Tls(#[from] TlsError),
    #[error("ed25519 signature verification failed")]
    InvalidSignature,
}

pub struct NodeSecret([u8; KEY_BYTES]);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodePublicKey([u8; KEY_BYTES]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum PeerRole {
    Admin,
    Module,
    RelayEdge,
    StoragePeer,
    RelayHub,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPolicy {
    pub public_key: NodePublicKey,
    pub role: PeerRole,
    pub capabilities: Capabilities,
}

pub type TrustedPeers = Arc<RwLock<HashMap<NodePublicKey, PeerPolicy>>>;

#[derive(Debug)]
struct PinnedClientVerifier {
    trusted: TrustedPeers,
    algs: WebPkiSupportedAlgorithms,
}

#[derive(Debug)]
struct PinnedServerVerifier {
    expected: NodePublicKey,
    algs: WebPkiSupportedAlgorithms,
}

impl NodeSecret {
    pub fn generate() -> Result<Self, IdentityError> {
        let mut seed = [0u8; KEY_BYTES];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| IdentityError::Random)?;
        Ok(Self(seed))
    }

    pub const fn from_bytes(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(text: &str) -> Result<Self, IdentityError> {
        Ok(Self(decode_hex_32(text.trim())?))
    }

    pub fn load(path: &Path) -> Result<Self, IdentityError> {
        check_secret_permissions(path)?;
        let text = fs::read_to_string(path)?;
        Self::from_hex(&text)
    }

    pub fn load_or_create(path: &Path) -> Result<Self, IdentityError> {
        if path.exists() {
            return Self::load(path);
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let secret = Self::generate()?;
        let hex = format!("{}\n", encode_hex(&secret.0));
        write_secret_file(path, hex.as_bytes())?;
        Ok(secret)
    }

    pub fn public_key(&self) -> Result<NodePublicKey, IdentityError> {
        let der = self.pkcs8_der();
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
            .map_err(|_| IdentityError::InvalidKey)?;
        let bytes: [u8; KEY_BYTES] = pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| IdentityError::InvalidKey)?;
        Ok(NodePublicKey(bytes))
    }

    pub fn node_id(&self) -> Result<NodeId, IdentityError> {
        Ok(self.public_key()?.node_id())
    }

    /// Signs `SHA256(domain || payload)` using this node's Ed25519 private key.
    pub fn sign_bytes(&self, domain: &[u8], payload: &[u8]) -> Result<[u8; 64], IdentityError> {
        let der = self.pkcs8_der();
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
            .map_err(|_| IdentityError::InvalidKey)?;
        let digest = domain_digest(domain, payload);
        let sig = pair.sign(&digest);
        sig.as_ref()
            .try_into()
            .map_err(|_| IdentityError::InvalidKey)
    }

    fn pkcs8_der(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PKCS8_ED25519_PREFIX.len() + KEY_BYTES);
        out.extend_from_slice(&PKCS8_ED25519_PREFIX);
        out.extend_from_slice(&self.0);
        out
    }
}

impl Drop for NodeSecret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for NodeSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NodeSecret([redacted])")
    }
}

impl NodePublicKey {
    pub const fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    pub fn node_id(&self) -> NodeId {
        NodeId::from_public_key(&self.0)
    }

    /// Verifies an Ed25519 signature over `SHA256(domain || payload)`.
    pub fn verify_bytes(
        &self,
        domain: &[u8],
        payload: &[u8],
        sig: &[u8; 64],
    ) -> Result<(), IdentityError> {
        let digest = domain_digest(domain, payload);
        UnparsedPublicKey::new(&ED25519, &self.0)
            .verify(&digest, sig)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

fn domain_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(payload);
    hasher.finalize().into()
}

impl From<[u8; KEY_BYTES]> for NodePublicKey {
    fn from(bytes: [u8; KEY_BYTES]) -> Self {
        Self(bytes)
    }
}

impl FromStr for NodePublicKey {
    type Err = IdentityError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Ok(Self(decode_hex_32(text.trim())?))
    }
}

impl fmt::Display for NodePublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&encode_hex(&self.0))
    }
}

impl fmt::Debug for NodePublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "NodePublicKey({self})")
    }
}

impl Serialize for NodePublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for NodePublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

impl PeerRole {
    pub const fn default_capabilities(self) -> Capabilities {
        match self {
            Self::Admin => Capabilities::ALL,
            Self::RelayEdge | Self::RelayHub => {
                Capabilities::RELAY_EMIT.union(Capabilities::WRITE_FILES)
            }
            Self::Module | Self::StoragePeer => Capabilities::NONE,
        }
    }

    pub(crate) const fn code(self) -> u8 {
        match self {
            Self::Admin => 0,
            Self::Module => 1,
            Self::RelayEdge => 2,
            Self::StoragePeer => 3,
            Self::RelayHub => 4,
        }
    }

    pub(crate) const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Admin),
            1 => Some(Self::Module),
            2 => Some(Self::RelayEdge),
            3 => Some(Self::StoragePeer),
            4 => Some(Self::RelayHub),
            _ => None,
        }
    }
}

impl ClientCertVerifier for PinnedClientVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let key = extract_ed25519_public_key(end_entity)?;
        if self.trusted.read().contains_key(&key) {
            return Ok(ClientCertVerified::assertion());
        }
        Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(CertificateError::BadSignature))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(CertificateError::BadSignature));
        }
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let key = extract_ed25519_public_key(end_entity)?;
        if key == self.expected {
            return Ok(ServerCertVerified::assertion());
        }
        Err(TlsError::InvalidCertificate(
            CertificateError::NotValidForName,
        ))
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::InvalidCertificate(CertificateError::BadSignature))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::InvalidCertificate(CertificateError::BadSignature));
        }
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

pub fn server_tls_config(
    secret: &NodeSecret,
    trusted: TrustedPeers,
) -> Result<Arc<ServerConfig>, IdentityError> {
    let provider = crypto_provider();
    let algs = provider.signature_verification_algorithms;
    let (cert, key) = build_self_signed(secret)?;
    let verifier = Arc::new(PinnedClientVerifier { trusted, algs });
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)?;
    Ok(Arc::new(config))
}

pub fn client_tls_config(
    secret: &NodeSecret,
    expected_server: NodePublicKey,
) -> Result<Arc<ClientConfig>, IdentityError> {
    let provider = crypto_provider();
    let algs = provider.signature_verification_algorithms;
    let (cert, key) = build_self_signed(secret)?;
    let verifier = Arc::new(PinnedServerVerifier {
        expected: expected_server,
        algs,
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert], key)?;
    Ok(Arc::new(config))
}

#[allow(deprecated)]
fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn peer_public_key(certs: Option<&[CertificateDer<'_>]>) -> Option<NodePublicKey> {
    let first = certs?.first()?;
    extract_ed25519_public_key(first).ok()
}

fn build_self_signed(
    secret: &NodeSecret,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), IdentityError> {
    let der = secret.pkcs8_der();
    let pkcs8 = PrivatePkcs8KeyDer::from(der);
    let private_key = PrivateKeyDer::Pkcs8(pkcs8.clone_key());
    let key_pair = KeyPair::try_from(&private_key)
        .map_err(|error| IdentityError::Certificate(error.to_string()))?;
    let node_id = secret.node_id()?.to_string();
    let mut params = CertificateParams::new(vec!["enola.internal".to_owned()])
        .map_err(|error| IdentityError::Certificate(error.to_string()))?;
    let mut dn = RcgenDn::new();
    dn.push(rcgen::DnType::CommonName, node_id);
    params.distinguished_name = dn;
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let cert = params
        .self_signed(&key_pair)
        .map_err(|error| IdentityError::Certificate(error.to_string()))?;
    Ok((cert.der().clone(), PrivateKeyDer::Pkcs8(pkcs8)))
}

fn extract_ed25519_public_key(cert: &CertificateDer<'_>) -> Result<NodePublicKey, TlsError> {
    let (_, parsed) = parse_x509_certificate(cert.as_ref())
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    let spki = parsed.public_key();
    if spki.algorithm.algorithm.to_id_string() != ED25519_OID {
        return Err(TlsError::InvalidCertificate(CertificateError::BadSignature));
    }
    let raw: [u8; KEY_BYTES] = spki
        .subject_public_key
        .data
        .as_ref()
        .try_into()
        .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
    Ok(NodePublicKey(raw))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = fmt::Write::write_fmt(&mut out, format_args!("{byte:02x}"));
    }
    out
}

fn decode_hex_32(text: &str) -> Result<[u8; KEY_BYTES], IdentityError> {
    if text.len() != KEY_BYTES * 2 {
        return Err(IdentityError::InvalidHex);
    }
    let mut out = [0u8; KEY_BYTES];
    for (slot, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn nibble(byte: u8) -> Result<u8, IdentityError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(IdentityError::InvalidHex),
    }
}

fn check_secret_permissions(path: &Path) -> Result<(), IdentityError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(IdentityError::InsecurePermissions(mode));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_generation_persistence_and_cert_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key");
        let created = NodeSecret::load_or_create(&path).unwrap();
        let loaded = NodeSecret::load_or_create(&path).unwrap();
        let pub1 = created.public_key().unwrap();
        let pub2 = loaded.public_key().unwrap();
        assert_eq!(pub1, pub2);
        assert_eq!(pub1.to_string().parse::<NodePublicKey>().unwrap(), pub1);
        assert_eq!(created.node_id().unwrap(), pub1.node_id());

        let (cert, _) = build_self_signed(&created).unwrap();
        assert_eq!(extract_ed25519_public_key(&cert).unwrap(), pub1);
    }
}

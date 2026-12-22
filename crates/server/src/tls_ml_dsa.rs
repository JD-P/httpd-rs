//! ML-DSA signing and verification for the existing Rustls providers.
//!
//! Keep the provider's cipher suites, key exchange, random source and legacy
//! signature implementations. Only add the three FIPS 204 signature schemes.

use ml_dsa::pkcs8::{
    der::{
        asn1::{OctetStringRef, SequenceRef},
        Decode, Reader, SliceReader,
    },
    spki::AssociatedAlgorithmIdentifier,
    DecodePrivateKey, PrivateKeyInfoRef,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, SigningKey,
    Verifier, VerifyingKey,
};
use rustls::crypto::{CryptoProvider, KeyProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm,
    SubjectPublicKeyInfoDer,
};
use rustls::sign::{self, Signer};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use std::fmt;
use std::marker::PhantomData;
use std::sync::{Arc, OnceLock};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Debug)]
struct MlDsaVerify<P: MlDsaParams> {
    alg_id: AlgorithmIdentifier,
    marker: PhantomData<P>,
}

impl<P: MlDsaParams + Send + Sync + fmt::Debug> SignatureVerificationAlgorithm for MlDsaVerify<P> {
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.alg_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.alg_id
    }

    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        // The key and signature types enforce the FIPS 204 wire lengths.
        // Signature::try_from also checks the z bound and canonical hints.
        let encoded =
            EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| InvalidSignature)?;
        let key = VerifyingKey::<P>::decode(&encoded);
        let signature = Signature::<P>::try_from(signature).map_err(|_| InvalidSignature)?;
        key.verify(message, &signature)
            .map_err(|_| InvalidSignature)
    }
}

static ML_DSA_44_VERIFY: MlDsaVerify<MlDsa44> = MlDsaVerify {
    alg_id: alg_id::ML_DSA_44,
    marker: PhantomData,
};
static ML_DSA_65_VERIFY: MlDsaVerify<MlDsa65> = MlDsaVerify {
    alg_id: alg_id::ML_DSA_65,
    marker: PhantomData,
};
static ML_DSA_87_VERIFY: MlDsaVerify<MlDsa87> = MlDsaVerify {
    alg_id: alg_id::ML_DSA_87,
    marker: PhantomData,
};
static ML_DSA_44_LIST: [&dyn SignatureVerificationAlgorithm; 1] = [&ML_DSA_44_VERIFY];
static ML_DSA_65_LIST: [&dyn SignatureVerificationAlgorithm; 1] = [&ML_DSA_65_VERIFY];
static ML_DSA_87_LIST: [&dyn SignatureVerificationAlgorithm; 1] = [&ML_DSA_87_VERIFY];

struct MlDsaKeyProvider {
    fallback: &'static dyn KeyProvider,
}

impl fmt::Debug for MlDsaKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaKeyProvider").finish_non_exhaustive()
    }
}

impl KeyProvider for MlDsaKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn sign::SigningKey>, Error> {
        if let PrivateKeyDer::Pkcs8(pkcs8) = &key_der {
            let bytes = pkcs8.secret_pkcs8_der();
            if let Ok(info) = PrivateKeyInfoRef::from_der(bytes) {
                macro_rules! load_key {
                    ($params:ty, $scheme:expr, $alg_id:expr) => {
                        if info.algorithm.oid
                            == <$params as AssociatedAlgorithmIdentifier>::ALGORITHM_IDENTIFIER.oid
                        {
                            let key = SigningKey::<$params>::from_pkcs8_der(bytes)
                                .or_else(|_| load_openssl_key::<$params>(&info))
                                .map_err(|_| Error::General("invalid ML-DSA private key".into()))?;
                            return Ok(Arc::new(MlDsaSigningKey {
                                key: Arc::new(key),
                                scheme: $scheme,
                                alg_id: $alg_id,
                            }));
                        }
                    };
                }
                load_key!(MlDsa44, SignatureScheme::ML_DSA_44, alg_id::ML_DSA_44);
                load_key!(MlDsa65, SignatureScheme::ML_DSA_65, alg_id::ML_DSA_65);
                load_key!(MlDsa87, SignatureScheme::ML_DSA_87, alg_id::ML_DSA_87);
            }
        }
        self.fallback.load_private_key(key_der)
    }
}

/// OpenSSL 3.5 writes a SEQUENCE of seed and expanded FIPS 204 private-key
/// octets. Never decode the untrusted expanded form into a signing key: its
/// decoder can panic on malformed input. Validate it against a seed-derived
/// key and discard the expanded bytes supplied by the file.
fn load_openssl_key<P>(info: &PrivateKeyInfoRef<'_>) -> ml_dsa::pkcs8::Result<SigningKey<P>>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = ml_dsa::pkcs8::der::AnyRef<'static>>,
{
    use ml_dsa::pkcs8::{Error as Pkcs8Error, KeyError};

    info.algorithm
        .assert_algorithm_oid(P::ALGORITHM_IDENTIFIER.oid)?;
    if info.algorithm.parameters.is_some() || info.public_key.is_some() {
        return Err(Pkcs8Error::KeyMalformed(KeyError::Invalid));
    }
    let fields: &SequenceRef = Decode::from_der(info.private_key.as_bytes())?;
    let mut reader = SliceReader::new(fields.as_bytes())?;
    let seed: &OctetStringRef = reader.decode()?;
    let expanded: &OctetStringRef = reader.decode()?;
    reader.finish()?;
    let seed: &ml_dsa::Seed = seed.as_bytes().try_into().map_err(|_| KeyError::Invalid)?;
    let key = SigningKey::<P>::from_seed(seed);
    // A derived key is safe to serialize for equality checking. The value is
    // wiped as it leaves scope; no untrusted expanded key is ever decoded.
    #[allow(deprecated)]
    let expected = Zeroizing::new(key.expanded_key().to_expanded());
    if !bool::from(expected.as_slice().ct_eq(expanded.as_bytes())) {
        return Err(Pkcs8Error::KeyMalformed(KeyError::Invalid));
    }
    Ok(key)
}

struct MlDsaSigningKey<P: MlDsaParams> {
    key: Arc<SigningKey<P>>,
    scheme: SignatureScheme,
    alg_id: AlgorithmIdentifier,
}

impl<P: MlDsaParams> fmt::Debug for MlDsaSigningKey<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigningKey")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl<P: MlDsaParams + Send + Sync + 'static> sign::SigningKey for MlDsaSigningKey<P> {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.scheme).then(|| {
            Box::new(MlDsaSigner {
                key: Arc::clone(&self.key),
                scheme: self.scheme,
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(sign::public_key_to_spki(
            &self.alg_id,
            self.key.verifying_key().encode(),
        ))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        // Rustls has ML-DSA SignatureSchemes but no SignatureAlgorithm enum
        // member. Its AWS-LC ML-DSA provider uses this same sentinel.
        SignatureAlgorithm::Unknown(0)
    }
}

struct MlDsaSigner<P: MlDsaParams> {
    key: Arc<SigningKey<P>>,
    scheme: SignatureScheme,
}

impl<P: MlDsaParams> fmt::Debug for MlDsaSigner<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl<P: MlDsaParams + Send + Sync> Signer for MlDsaSigner<P> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        // The ml-dsa Signer convenience trait is deterministic. Use FIPS 204
        // randomized signing, including its fallible RNG and rejection paths.
        let mut rng = ml_dsa::common::getrandom::SysRng;
        let signature = self
            .key
            .expanded_key()
            .sign_randomized(message, &[], &mut rng)
            .map_err(|_| Error::General("ML-DSA signing failed".into()))?;
        Ok(signature.encode().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

struct Adapter {
    key_provider: MlDsaKeyProvider,
    algorithms: WebPkiSupportedAlgorithms,
}

fn make_adapter(base: &CryptoProvider) -> Adapter {
    // Rustls requires 'static tables. Construct these only once per base
    // provider and leak the two small slices for the process lifetime.
    let mut all = base.signature_verification_algorithms.all.to_vec();
    all.extend([
        &ML_DSA_44_VERIFY as &dyn SignatureVerificationAlgorithm,
        &ML_DSA_65_VERIFY,
        &ML_DSA_87_VERIFY,
    ]);
    let mut mapping = base.signature_verification_algorithms.mapping.to_vec();
    mapping.extend([
        (SignatureScheme::ML_DSA_44, ML_DSA_44_LIST.as_slice()),
        (SignatureScheme::ML_DSA_65, ML_DSA_65_LIST.as_slice()),
        (SignatureScheme::ML_DSA_87, ML_DSA_87_LIST.as_slice()),
    ]);
    Adapter {
        key_provider: MlDsaKeyProvider {
            fallback: base.key_provider,
        },
        algorithms: WebPkiSupportedAlgorithms {
            all: Box::leak(all.into_boxed_slice()),
            mapping: Box::leak(mapping.into_boxed_slice()),
        },
    }
}

pub(crate) fn extend_provider(mut base: CryptoProvider, graviola: bool) -> CryptoProvider {
    static RING: OnceLock<Adapter> = OnceLock::new();
    static GRAVIOLA: OnceLock<Adapter> = OnceLock::new();
    let slot = if graviola { &GRAVIOLA } else { &RING };
    let adapter = slot.get_or_init(|| make_adapter(&base));
    base.key_provider = &adapter.key_provider;
    base.signature_verification_algorithms = adapter.algorithms;
    base
}

pub(crate) fn is_ml_dsa_key(key: &rustls::sign::CertifiedKey) -> bool {
    key.key
        .choose_scheme(&[
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ])
        .is_some()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ml_dsa::pkcs8::{der::Encode, spki::SubjectPublicKeyInfoRef, EncodePrivateKey};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
    use rustls::{DigitallySignedStruct, Error as RustlsError, SignatureScheme};

    const CA_PEM: &[u8] = include_bytes!("../tests/fixtures/ml_dsa/ca.pem");
    const SERVER_PEM: &[u8] = include_bytes!("../tests/fixtures/ml_dsa/server.pem");
    pub(crate) const SERVER_KEY: &[u8] = include_bytes!("../tests/fixtures/ml_dsa/server.key");
    const CLIENT_PEM: &[u8] = include_bytes!("../tests/fixtures/ml_dsa/client.pem");
    const CLIENT_KEY: &[u8] = include_bytes!("../tests/fixtures/ml_dsa/client.key");

    // This changes only the X.509 envelope of the OpenSSL fixture. Its proof
    // has no cosignatures and is deliberately invalid: the test establishes
    // server presentation, not MTC certification or client trust.
    pub(crate) fn synthetic_mtc_certificate() -> CertificateDer<'static> {
        fn field(input: &[u8]) -> (&[u8], &[u8], &[u8]) {
            assert!(input.len() >= 2);
            let length_byte = input[1];
            let (header, length) = if length_byte & 0x80 == 0 {
                (2, usize::from(length_byte))
            } else {
                let count = usize::from(length_byte & 0x7f);
                assert!((1..=4).contains(&count) && input.len() >= 2 + count);
                let mut length = 0usize;
                for byte in &input[2..2 + count] {
                    length = (length << 8) | usize::from(*byte);
                }
                (2 + count, length)
            };
            let end = header + length;
            assert!(end <= input.len());
            (&input[..end], &input[header..end], &input[end..])
        }
        fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut result = vec![tag];
            if body.len() < 128 {
                result.push(body.len() as u8);
            } else if body.len() <= u16::MAX as usize {
                result.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
            } else {
                panic!("test certificate is unexpectedly large");
            }
            result.extend_from_slice(body);
            result
        }
        let original = CertificateDer::from_pem_slice(SERVER_PEM).unwrap();
        let (outer, outer_body, rest) = field(original.as_ref());
        assert_eq!(outer[0], 0x30);
        assert!(rest.is_empty());
        let (tbs, tbs_body, outer_tail) = field(outer_body);
        assert_eq!(tbs[0], 0x30);
        let (_, _, signature_tail) = field(outer_tail);
        let (_, _, empty) = field(signature_tail);
        assert!(empty.is_empty());
        let mut fields = Vec::new();
        let mut remaining = tbs_body;
        while !remaining.is_empty() {
            let (raw, _, tail) = field(remaining);
            fields.push(raw);
            remaining = tail;
        }
        // id-alg-mtcProof = 1.3.6.1.5.5.7.6.67, no parameters.
        let mtc_algorithm = [
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x43,
        ];
        let signature_index = if fields[0][0] == 0xa0 { 2 } else { 1 };
        fields[signature_index] = &mtc_algorithm;
        let tbs = wrap(0x30, &fields.concat());
        // Empty extensions and signatures with a one-entry subtree shape.
        let mut proof = [0u8; 19];
        proof[13] = 1;
        let mut signature = vec![0]; // BIT STRING unused-bit count.
        signature.extend_from_slice(&proof);
        let mut body = tbs;
        body.extend_from_slice(&mtc_algorithm);
        body.extend_from_slice(&wrap(0x03, &signature));
        CertificateDer::from(wrap(0x30, &body))
    }

    #[derive(Debug)]
    struct PresentationOnlyVerifier {
        expected: Vec<u8>,
        signatures: Arc<dyn ServerCertVerifier>,
    }

    impl ServerCertVerifier for PresentationOnlyVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<ServerCertVerified, RustlsError> {
            assert_eq!(end_entity.as_ref(), self.expected);
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            self.signatures.verify_tls12_signature(message, cert, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, RustlsError> {
            self.signatures.verify_tls13_signature(message, cert, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.signatures.supported_verify_schemes()
        }
    }

    #[test]
    fn synthetic_mtc_envelope_loads_and_presents_with_ml_dsa_key() {
        let cert = synthetic_mtc_certificate();
        let provider = Arc::new(crate::tls_provider::provider_for_cpu(false));
        let key = PrivateKeyDer::from_pem_slice(SERVER_KEY).unwrap();
        let certified = rustls::sign::CertifiedKey::from_der(vec![cert.clone()], key, &provider)
            .expect("the server must accept an MTC-shaped X.509 envelope and matching key");
        let server = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(CA_PEM).unwrap())
            .unwrap();
        let normal_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            Arc::clone(&provider),
        )
        .build()
        .unwrap();
        assert!(
            normal_verifier
                .verify_server_cert(
                    &cert,
                    &[],
                    &ServerName::try_from("localhost").unwrap(),
                    &[],
                    rustls::pki_types::UnixTime::now(),
                )
                .is_err(),
            "an ordinary X.509 verifier must not accept the fake MTC proof"
        );
        let verifier = PresentationOnlyVerifier {
            expected: cert.as_ref().to_vec(),
            signatures: normal_verifier,
        };
        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        let mut client = ClientConnection::new(
            Arc::new(client),
            ServerName::try_from("localhost").unwrap().to_owned(),
        )
        .unwrap();
        let mut server = ServerConnection::new(Arc::new(server)).unwrap();
        handshake(&mut client, &mut server);
    }

    fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) {
        for _ in 0..32 {
            if client.wants_write() {
                let mut data = Vec::new();
                client.write_tls(&mut data).unwrap();
                let mut incoming = data.as_slice();
                while !incoming.is_empty() {
                    assert_ne!(server.read_tls(&mut incoming).unwrap(), 0);
                    server.process_new_packets().unwrap();
                }
            }
            if server.wants_write() {
                let mut data = Vec::new();
                server.write_tls(&mut data).unwrap();
                let mut incoming = data.as_slice();
                while !incoming.is_empty() {
                    assert_ne!(client.read_tls(&mut incoming).unwrap(), 0);
                    client.process_new_packets().unwrap();
                }
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                return;
            }
        }
        panic!(
            "ML-DSA TLS handshake did not complete: client_handshaking={}, server_handshaking={}, client_wants_write={}, server_wants_write={}",
            client.is_handshaking(),
            server.is_handshaking(),
            client.wants_write(),
            server.wants_write()
        );
    }

    #[test]
    fn openssl_certificate_handshakes_with_both_providers() {
        let ca = CertificateDer::from_pem_slice(CA_PEM).unwrap();
        let server_cert = CertificateDer::from_pem_slice(SERVER_PEM).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ca).unwrap();

        let portable = Arc::new(crate::tls_provider::provider_for_cpu(false));
        let selected = crate::tls_provider::provider();
        for mtls in [false, true] {
            for (client_provider, server_provider) in [
                (Arc::clone(&portable), Arc::clone(&portable)),
                (Arc::clone(&portable), Arc::clone(&selected)),
                (Arc::clone(&selected), Arc::clone(&portable)),
            ] {
                let client_builder = ClientConfig::builder_with_provider(client_provider)
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_root_certificates(roots.clone());
                let client_config = if mtls {
                    client_builder
                        .with_client_auth_cert(
                            vec![CertificateDer::from_pem_slice(CLIENT_PEM).unwrap()],
                            PrivateKeyDer::from_pem_slice(CLIENT_KEY).unwrap(),
                        )
                        .unwrap()
                } else {
                    client_builder.with_no_client_auth()
                };
                let server_builder =
                    ServerConfig::builder_with_provider(Arc::clone(&server_provider))
                        .with_protocol_versions(&[&rustls::version::TLS13])
                        .unwrap();
                let server_builder = if mtls {
                    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                        Arc::new(roots.clone()),
                        server_provider,
                    )
                    .build()
                    .unwrap();
                    server_builder.with_client_cert_verifier(verifier)
                } else {
                    server_builder.with_no_client_auth()
                };
                let server_config = server_builder
                    .with_single_cert(
                        vec![server_cert.clone()],
                        PrivateKeyDer::from_pem_slice(SERVER_KEY).unwrap(),
                    )
                    .unwrap();
                let mut client = ClientConnection::new(
                    Arc::new(client_config),
                    ServerName::try_from("localhost").unwrap().to_owned(),
                )
                .unwrap();
                let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
                handshake(&mut client, &mut server);
                assert_eq!(
                    client.protocol_version(),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                );
                assert_eq!(server.peer_certificates().is_some(), mtls);
            }
        }
    }

    #[test]
    fn openssl_expanded_key_requires_seed_consistency() {
        let key = PrivateKeyDer::from_pem_slice(SERVER_KEY).unwrap();
        let PrivateKeyDer::Pkcs8(pkcs8) = key else {
            panic!("OpenSSL fixture is not PKCS#8");
        };
        let bytes = pkcs8.secret_pkcs8_der();
        let info = PrivateKeyInfoRef::from_der(bytes).unwrap();
        assert!(load_openssl_key::<MlDsa65>(&info).is_ok());

        let fields: &SequenceRef = Decode::from_der(info.private_key.as_bytes()).unwrap();
        let mut reader = SliceReader::new(fields.as_bytes()).unwrap();
        let _: &OctetStringRef = reader.decode().unwrap();
        let expanded: &OctetStringRef = reader.decode().unwrap();
        let offset = bytes
            .windows(expanded.as_bytes().len())
            .position(|slice| slice == expanded.as_bytes())
            .unwrap();
        let mut corrupted = bytes.to_vec();
        corrupted[offset + expanded.as_bytes().len() - 1] ^= 1;
        let provider = crate::tls_provider::provider_for_cpu(false);
        assert!(provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(corrupted.into()))
            .is_err());
        assert!(provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(
                bytes[..bytes.len() - 1].to_vec().into()
            ))
            .is_err());
    }

    #[test]
    fn all_three_seed_only_keys_load_and_verify() {
        let provider = crate::tls_provider::provider_for_cpu(false);
        macro_rules! case {
            ($params:ty, $scheme:expr, $verifier:expr, $seed:expr) => {{
                let seed: ml_dsa::Seed = [$seed; 32].into();
                let key = SigningKey::<$params>::from_seed(&seed);
                let der = key.to_pkcs8_der().unwrap();
                let loaded = provider
                    .key_provider
                    .load_private_key(PrivateKeyDer::Pkcs8(der.as_bytes().to_vec().into()))
                    .unwrap();
                let signer = loaded.choose_scheme(&[$scheme]).unwrap();
                let signature = signer.sign(b"TLS CertificateVerify message").unwrap();
                assert_eq!(signer.scheme(), $scheme);
                let public = key.verifying_key().encode();
                $verifier
                    .verify_signature(&public, b"TLS CertificateVerify message", &signature)
                    .unwrap();
                assert!($verifier
                    .verify_signature(&public, b"altered message", &signature)
                    .is_err());
                let mut malformed = signature;
                malformed.pop();
                assert!($verifier
                    .verify_signature(&public, b"TLS CertificateVerify message", &malformed)
                    .is_err());
            }};
        }
        case!(MlDsa44, SignatureScheme::ML_DSA_44, ML_DSA_44_VERIFY, 0x44);
        case!(MlDsa65, SignatureScheme::ML_DSA_65, ML_DSA_65_VERIFY, 0x65);
        case!(MlDsa87, SignatureScheme::ML_DSA_87, ML_DSA_87_VERIFY, 0x87);
    }

    // Run this additional independent implementation check when OpenSSL 3.5+
    // is available. The committed OpenSSL certificate test above runs in CI
    // even when OpenSSL is older.
    #[test]
    fn signatures_interoperate_with_openssl() {
        use std::process::Command;
        let available = Command::new("openssl")
            .args(["list", "-signature-algorithms"])
            .output();
        let Ok(available) = available else { return };
        if !available.status.success()
            || !String::from_utf8_lossy(&available.stdout).contains("ML-DSA-87")
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!("httpd-rs-ml-dsa-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let message = dir.join("message");
        std::fs::write(&message, b"TLS CertificateVerify message").unwrap();
        let provider = crate::tls_provider::provider_for_cpu(false);
        for (name, scheme, verifier) in [
            (
                "ML-DSA-44",
                SignatureScheme::ML_DSA_44,
                &ML_DSA_44_VERIFY as &dyn SignatureVerificationAlgorithm,
            ),
            ("ML-DSA-65", SignatureScheme::ML_DSA_65, &ML_DSA_65_VERIFY),
            ("ML-DSA-87", SignatureScheme::ML_DSA_87, &ML_DSA_87_VERIFY),
        ] {
            let key_file = dir.join(format!("{name}.key"));
            let pub_file = dir.join(format!("{name}.pub"));
            let their_sig = dir.join(format!("{name}.openssl.sig"));
            let our_sig = dir.join(format!("{name}.rust.sig"));
            let run = |args: &[&std::ffi::OsStr]| {
                let output = Command::new("openssl").args(args).output().unwrap();
                assert!(
                    output.status.success(),
                    "openssl {name}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            };
            run(&[
                "genpkey".as_ref(),
                "-algorithm".as_ref(),
                name.as_ref(),
                "-out".as_ref(),
                key_file.as_os_str(),
            ]);
            run(&[
                "pkey".as_ref(),
                "-in".as_ref(),
                key_file.as_os_str(),
                "-pubout".as_ref(),
                "-outform".as_ref(),
                "DER".as_ref(),
                "-out".as_ref(),
                pub_file.as_os_str(),
            ]);
            run(&[
                "pkeyutl".as_ref(),
                "-sign".as_ref(),
                "-rawin".as_ref(),
                "-inkey".as_ref(),
                key_file.as_os_str(),
                "-in".as_ref(),
                message.as_os_str(),
                "-out".as_ref(),
                their_sig.as_os_str(),
            ]);
            let spki = std::fs::read(&pub_file).unwrap();
            let spki = SubjectPublicKeyInfoRef::from_der(&spki).unwrap();
            let public = spki.subject_public_key.as_bytes().unwrap();
            verifier
                .verify_signature(
                    public,
                    b"TLS CertificateVerify message",
                    &std::fs::read(&their_sig).unwrap(),
                )
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(&std::fs::read(&key_file).unwrap()).unwrap();
            let loaded = provider.key_provider.load_private_key(key).unwrap();
            let signature = loaded
                .choose_scheme(&[scheme])
                .unwrap()
                .sign(b"TLS CertificateVerify message")
                .unwrap();
            std::fs::write(&our_sig, signature).unwrap();
            run(&[
                "pkeyutl".as_ref(),
                "-verify".as_ref(),
                "-rawin".as_ref(),
                "-pubin".as_ref(),
                "-inkey".as_ref(),
                pub_file.as_os_str(),
                "-in".as_ref(),
                message.as_os_str(),
                "-sigfile".as_ref(),
                our_sig.as_os_str(),
            ]);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}

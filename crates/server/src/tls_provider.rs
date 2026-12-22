//! TLS crypto provider selection and the portable hybrid key exchange.

use ::ring::rand::{SecureRandom, SystemRandom};
use libcrux_ml_kem::mlkem768;
use rustls::crypto::{
    ring, ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use std::sync::{Arc, OnceLock};

const MLKEM_PUBLIC_KEY_BYTES: usize = 1184;
const MLKEM_CIPHERTEXT_BYTES: usize = 1088;
const X25519_BYTES: usize = 32;
const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Both providers put the hybrid group first, including for outbound TLS.
/// Select once so a reload cannot change the provider of an existing listener.
pub(crate) fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(provider_for_cpu(graviola_supported()))))
}

pub(crate) fn provider_for_cpu(graviola_capable: bool) -> CryptoProvider {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    if graviola_capable {
        return crate::tls_ml_dsa::extend_provider(rustls_graviola::default_provider(), true);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = graviola_capable;
    let mut provider = ring::default_provider();
    provider.kx_groups.insert(0, &PORTABLE_X25519_MLKEM768);
    crate::tls_ml_dsa::extend_provider(provider, false)
}

#[cfg(target_arch = "x86_64")]
fn graviola_supported() -> bool {
    std::arch::is_x86_feature_detected!("aes")
        && std::arch::is_x86_feature_detected!("ssse3")
        && std::arch::is_x86_feature_detected!("avx")
        && std::arch::is_x86_feature_detected!("avx2")
        && std::arch::is_x86_feature_detected!("adx")
        && std::arch::is_x86_feature_detected!("bmi2")
        && std::arch::is_x86_feature_detected!("pclmulqdq")
}

#[cfg(target_arch = "aarch64")]
fn graviola_supported() -> bool {
    std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("sha2")
        && std::arch::is_aarch64_feature_detected!("pmull")
        && std::arch::is_aarch64_feature_detected!("neon")
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn graviola_supported() -> bool {
    false
}

/// Ring handles X25519, while libcrux handles ML-KEM-768 on CPUs that cannot
/// execute Graviola. The TLS wire layout and secret order follow the TLS
/// X25519MLKEM768 group: ML-KEM first, then X25519.
#[derive(Debug)]
struct PortableX25519MlKem768;

static PORTABLE_X25519_MLKEM768: PortableX25519MlKem768 = PortableX25519MlKem768;

impl SupportedKxGroup for PortableX25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = ring::kx_group::X25519.start()?;
        let pair = mlkem768::generate_key_pair(random_bytes()?);
        let (private_key, public_key) = pair.into_parts();

        let mut public_share = Vec::with_capacity(MLKEM_PUBLIC_KEY_BYTES + X25519_BYTES);
        public_share.extend_from_slice(public_key.as_slice());
        public_share.extend_from_slice(classical.pub_key());
        Ok(Box::new(PortableActive {
            classical,
            private_key,
            public_share,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != MLKEM_PUBLIC_KEY_BYTES + X25519_BYTES {
            return Err(INVALID_KEY_SHARE);
        }
        let (mlkem_share, x25519_share) = client_share.split_at(MLKEM_PUBLIC_KEY_BYTES);
        let public_key =
            mlkem768::MlKem768PublicKey::try_from(mlkem_share).map_err(|_| INVALID_KEY_SHARE)?;
        if !mlkem768::validate_public_key(&public_key) {
            return Err(INVALID_KEY_SHARE);
        }

        let classical = ring::kx_group::X25519.start_and_complete(x25519_share)?;
        let (ciphertext, pq_secret) = mlkem768::encapsulate(&public_key, random_bytes()?);
        let mut server_share = Vec::with_capacity(MLKEM_CIPHERTEXT_BYTES + X25519_BYTES);
        server_share.extend_from_slice(ciphertext.as_slice());
        server_share.extend_from_slice(&classical.pub_key);

        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: server_share,
            secret: combined_secret(pq_secret.as_slice(), classical.secret.secret_bytes()),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct PortableActive {
    classical: Box<dyn ActiveKeyExchange>,
    private_key: mlkem768::MlKem768PrivateKey,
    public_share: Vec<u8>,
}

impl ActiveKeyExchange for PortableActive {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != MLKEM_CIPHERTEXT_BYTES + X25519_BYTES {
            return Err(INVALID_KEY_SHARE);
        }
        let (mlkem_share, x25519_share) = server_share.split_at(MLKEM_CIPHERTEXT_BYTES);
        let ciphertext =
            mlkem768::MlKem768Ciphertext::try_from(mlkem_share).map_err(|_| INVALID_KEY_SHARE)?;
        let classical_secret = self.classical.complete(x25519_share)?;
        let pq_secret = mlkem768::decapsulate(&self.private_key, &ciphertext);
        Ok(combined_secret(
            pq_secret.as_slice(),
            classical_secret.secret_bytes(),
        ))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_share
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((
            NamedGroup::X25519,
            &self.public_share[MLKEM_PUBLIC_KEY_BYTES..],
        ))
    }

    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.classical.complete(peer)
    }
}

fn combined_secret(pq: &[u8], classical: &[u8]) -> SharedSecret {
    let mut bytes = Vec::with_capacity(pq.len() + classical.len());
    bytes.extend_from_slice(pq);
    bytes.extend_from_slice(classical);
    SharedSecret::from(bytes)
}

fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::FailedToGetRandomBytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn fixed_seed<const N: usize>(mut state: u64) -> [u8; N] {
        std::array::from_fn(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
    }

    /// Both libraries receive the same explicit FIPS 203 key-generation seed
    /// and the same encapsulation randomness. Compare all observable KEM bytes,
    /// including the implicit-rejection result for a corrupted ciphertext.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn libcrux_mlkem_matches_graviola_with_fixed_seeds() {
        use graviola::key_agreement::mlkem768::{
            Ciphertext as GraviolaCiphertext, DecapKey, EncapKey, Message,
        };

        if !graviola_supported() {
            return;
        }
        let mut seeds = vec![
            ([0u8; 64], [0u8; 32]),
            ([0xffu8; 64], [0xffu8; 32]),
            (
                std::array::from_fn(|index| index as u8),
                std::array::from_fn(|index| (31 - index) as u8),
            ),
            ([0xa5u8; 64], [0x5au8; 32]),
        ];
        for case in 0..32u64 {
            seeds.push((
                fixed_seed::<64>(0x4d4c_4b45_4d37_3638 ^ case),
                fixed_seed::<32>(0x4752_4156_494f_4c41 ^ case),
            ));
        }

        for (case, (keygen_seed, encaps_seed)) in seeds.into_iter().enumerate() {
            let graviola_key = DecapKey::keygen_internal(&keygen_seed);
            let libcrux_pair = mlkem768::generate_key_pair(keygen_seed);
            let public_key = graviola_key.encapsulation_key();
            assert!(
                public_key.as_bytes().as_slice() == libcrux_pair.pk(),
                "keygen public {case}"
            );
            assert!(
                graviola_key.as_bytes().as_slice() == libcrux_pair.sk(),
                "keygen secret {case}"
            );

            let (graviola_secret, graviola_ciphertext) =
                public_key.encaps_internal(Message(encaps_seed));
            let (libcrux_ciphertext, libcrux_secret) =
                mlkem768::encapsulate(libcrux_pair.public_key(), encaps_seed);
            assert!(
                graviola_ciphertext.as_ref() == libcrux_ciphertext.as_slice(),
                "encapsulation ciphertext {case}"
            );
            assert!(
                graviola_secret.as_ref() == libcrux_secret.as_slice(),
                "encapsulation secret {case}"
            );
            assert!(
                graviola_key.decaps_internal(&graviola_ciphertext).as_ref()
                    == libcrux_secret.as_slice(),
                "Graviola decapsulation {case}"
            );
            assert!(
                mlkem768::decapsulate(libcrux_pair.private_key(), &libcrux_ciphertext).as_slice()
                    == graviola_secret.as_ref(),
                "libcrux decapsulation {case}"
            );

            let mut corrupt_ciphertext = *graviola_ciphertext.as_ref();
            corrupt_ciphertext[0] ^= 1;
            let graviola_rejected =
                graviola_key.decaps_internal(&GraviolaCiphertext::from(corrupt_ciphertext));
            let libcrux_corrupt =
                mlkem768::MlKem768Ciphertext::try_from(corrupt_ciphertext.as_slice()).unwrap();
            let libcrux_rejected =
                mlkem768::decapsulate(libcrux_pair.private_key(), &libcrux_corrupt);
            assert!(
                graviola_rejected.as_ref() == libcrux_rejected.as_slice(),
                "implicit rejection {case}"
            );
            assert!(
                graviola_rejected.as_ref() != graviola_secret.as_ref(),
                "modified ciphertext {case}"
            );

            let mut noncanonical_key = *libcrux_pair.pk();
            noncanonical_key[0] = 0xff;
            noncanonical_key[1] = (noncanonical_key[1] & 0xf0) | 0x0f;
            assert!(EncapKey::from_bytes(&noncanonical_key).is_err());
            let invalid_key =
                mlkem768::MlKem768PublicKey::try_from(noncanonical_key.as_slice()).unwrap();
            assert!(!mlkem768::validate_public_key(&invalid_key));
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn hybrid_share_admission_matches_graviola_with_fixed_inputs() {
        use graviola::key_agreement::{mlkem768, x25519};

        if !graviola_supported() {
            return;
        }
        let graviola = rustls_graviola::kx::X25519MLKEM768;
        let portable = &PORTABLE_X25519_MLKEM768;
        let client_mlkem = mlkem768::DecapKey::keygen_internal(&[0x53; 64]);
        let client_x25519 = x25519::StaticPrivateKey::from_array(&[0x37; 32]);
        let mut client_share = client_mlkem.encapsulation_key().as_bytes().to_vec();
        client_share.extend_from_slice(&client_x25519.public_key().as_bytes());
        assert_eq!(client_share.len(), MLKEM_PUBLIC_KEY_BYTES + X25519_BYTES);

        let server_mlkem = client_mlkem
            .encapsulation_key()
            .encaps_internal(mlkem768::Message([0xa5; 32]));
        let server_x25519 = x25519::StaticPrivateKey::from_array(&[0x19; 32]);
        let mut server_share = server_mlkem.1.as_ref().to_vec();
        server_share.extend_from_slice(&server_x25519.public_key().as_bytes());
        assert_eq!(server_share.len(), MLKEM_CIPHERTEXT_BYTES + X25519_BYTES);

        let client_admission = |share: &[u8]| {
            assert_eq!(
                portable.start_and_complete(share).is_ok(),
                graviola.start_and_complete(share).is_ok(),
                "client share length {}",
                share.len()
            );
        };
        let server_admission = |share: &[u8]| {
            assert_eq!(
                portable.start().unwrap().complete(share).is_ok(),
                graviola.start().unwrap().complete(share).is_ok(),
                "server share length {}",
                share.len()
            );
        };

        client_admission(&client_share);
        server_admission(&server_share);
        for length in [
            0, 1, 31, 32, 1087, 1088, 1119, 1120, 1183, 1184, 1215, 1217, 1218,
        ] {
            if length < client_share.len() {
                let truncated = &client_share[..length];
                client_admission(truncated);
                assert!(portable.start_and_complete(truncated).is_err());
            }
            if length < server_share.len() {
                let truncated = &server_share[..length];
                server_admission(truncated);
                assert!(portable.start().unwrap().complete(truncated).is_err());
            }
        }
        let mut overlong_client = client_share.clone();
        overlong_client.push(0);
        client_admission(&overlong_client);
        assert!(portable.start_and_complete(&overlong_client).is_err());
        let mut overlong_server = server_share.clone();
        overlong_server.push(0);
        server_admission(&overlong_server);
        assert!(portable
            .start()
            .unwrap()
            .complete(&overlong_server)
            .is_err());

        let mut noncanonical = client_share.clone();
        noncanonical[0] = 0xff;
        noncanonical[1] = (noncanonical[1] & 0xf0) | 0x0f;
        client_admission(&noncanonical);
        assert!(portable.start_and_complete(&noncanonical).is_err());

        let mut low_order_client = client_share.clone();
        low_order_client[MLKEM_PUBLIC_KEY_BYTES..].fill(0);
        client_admission(&low_order_client);
        assert!(portable.start_and_complete(&low_order_client).is_err());

        let mut low_order_server = server_share.clone();
        low_order_server[MLKEM_CIPHERTEXT_BYTES..].fill(0);
        server_admission(&low_order_server);
        assert!(portable
            .start()
            .unwrap()
            .complete(&low_order_server)
            .is_err());

        for (position, mask) in [
            (0, 0x01),
            (1, 0x80),
            (MLKEM_PUBLIC_KEY_BYTES - 1, 0x40),
            (MLKEM_PUBLIC_KEY_BYTES, 0x01),
            (client_share.len() - 1, 0x80),
        ] {
            let mut changed = client_share.clone();
            changed[position] ^= mask;
            client_admission(&changed);
        }
        for (position, mask) in [
            (0, 0x01),
            (MLKEM_CIPHERTEXT_BYTES - 1, 0x80),
            (MLKEM_CIPHERTEXT_BYTES, 0x01),
            (server_share.len() - 1, 0x40),
        ] {
            let mut changed = server_share.clone();
            changed[position] ^= mask;
            server_admission(&changed);
        }
    }

    #[test]
    fn portable_hybrid_rejects_malformed_shares() {
        assert!(PORTABLE_X25519_MLKEM768
            .start_and_complete(&[0; 1215])
            .is_err());
        assert!(PORTABLE_X25519_MLKEM768
            .start_and_complete(&[0xff; 1216])
            .is_err());
        let active = PORTABLE_X25519_MLKEM768.start().unwrap();
        assert!(active.complete(&[0; 1119]).is_err());
    }

    #[test]
    fn portable_hybrid_agrees_with_graviola() {
        let portable = provider_for_cpu(false);
        assert_eq!(portable.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert!(!portable.kx_groups[0].usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(portable.kx_groups[0].usable_for_version(ProtocolVersion::TLSv1_3));

        let first = portable.kx_groups[0].start().unwrap();
        let result = portable.kx_groups[0]
            .start_and_complete(first.pub_key())
            .unwrap();
        assert_eq!(
            first.complete(&result.pub_key).unwrap().secret_bytes(),
            result.secret.secret_bytes()
        );

        if graviola_supported() {
            let graviola = provider_for_cpu(true);
            assert_eq!(graviola.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
            for (client, server) in [(&portable, &graviola), (&graviola, &portable)] {
                let active = client.kx_groups[0].start().unwrap();
                let response = server.kx_groups[0]
                    .start_and_complete(active.pub_key())
                    .unwrap();
                assert_eq!(
                    active.complete(&response.pub_key).unwrap().secret_bytes(),
                    response.secret.secret_bytes()
                );
            }
        }
    }
}

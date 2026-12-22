#![no_main]

//! Exact ML-KEM-768 differential for the two production TLS providers.
//!
//! Bytes 0..64 are the FIPS 203 key-generation seed, 64..96 the encapsulation
//! seed, and byte 96 selects how the remaining bytes alter a public key and a
//! ciphertext. Missing bytes are zero. Both implementations receive identical
//! inputs; their complete outputs must agree, including implicit rejection.

use graviola::key_agreement::mlkem768::{
    Ciphertext as GraviolaCiphertext, DecapKey, EncapKey, Message,
};
use libcrux_ml_kem::mlkem768;
use libfuzzer_sys::fuzz_target;

const KEYGEN_SEED_BYTES: usize = 64;
const ENCAP_SEED_BYTES: usize = 32;
const CONTROL_OFFSET: usize = KEYGEN_SEED_BYTES + ENCAP_SEED_BYTES;
const PAYLOAD_OFFSET: usize = CONTROL_OFFSET + 7;
const PUBLIC_KEY_BYTES: usize = 1184;
const CIPHERTEXT_BYTES: usize = 1088;

fn seed<const N: usize>(data: &[u8], offset: usize) -> [u8; N] {
    let mut result = [0; N];
    let available = data.get(offset..).unwrap_or_default();
    let count = available.len().min(N);
    result[..count].copy_from_slice(&available[..count]);
    result
}

fn byte(data: &[u8], offset: usize) -> u8 {
    data.get(offset).copied().unwrap_or(0)
}

fn graviola_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("ssse3")
            && std::arch::is_x86_feature_detected!("avx")
            && std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("adx")
            && std::arch::is_x86_feature_detected!("bmi2")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("sha2")
            && std::arch::is_aarch64_feature_detected!("pmull")
            && std::arch::is_aarch64_feature_detected!("neon")
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

fn compare(data: &[u8]) {
    let keygen_seed = seed::<KEYGEN_SEED_BYTES>(data, 0);
    let encaps_seed = seed::<ENCAP_SEED_BYTES>(data, KEYGEN_SEED_BYTES);
    let mode = byte(data, CONTROL_OFFSET);
    let payload = data.get(PAYLOAD_OFFSET..).unwrap_or_default();

    let graviola_key = DecapKey::keygen_internal(&keygen_seed);
    let libcrux_pair = mlkem768::generate_key_pair(keygen_seed);
    let public_key = graviola_key.encapsulation_key();
    let mut changed_public_key = public_key.as_bytes();
    assert!(
        changed_public_key.as_slice() == libcrux_pair.pk(),
        "public key"
    );
    assert!(
        graviola_key.as_bytes().as_slice() == libcrux_pair.sk(),
        "private key"
    );

    let (graviola_secret, graviola_ciphertext) = public_key.encaps_internal(Message(encaps_seed));
    let (libcrux_ciphertext, libcrux_secret) =
        mlkem768::encapsulate(libcrux_pair.public_key(), encaps_seed);
    assert!(
        graviola_ciphertext.as_ref() == libcrux_ciphertext.as_slice(),
        "ciphertext"
    );
    assert!(
        graviola_secret.as_ref() == libcrux_secret.as_slice(),
        "encapsulation shared secret"
    );
    assert!(
        graviola_key.decaps_internal(&graviola_ciphertext).as_ref() == libcrux_secret.as_slice(),
        "Graviola valid decapsulation"
    );
    assert!(
        mlkem768::decapsulate(libcrux_pair.private_key(), &libcrux_ciphertext).as_slice()
            == graviola_secret.as_ref(),
        "libcrux valid decapsulation"
    );

    // A valid ciphertext with varied point mutations and optional arbitrary
    // replacement bytes exercises the implicit-rejection paths of both KEMs.
    let mut changed_ciphertext = *graviola_ciphertext.as_ref();
    let ct_offset = u16::from_le_bytes([
        byte(data, CONTROL_OFFSET + 1),
        byte(data, CONTROL_OFFSET + 2),
    ]) as usize
        % CIPHERTEXT_BYTES;
    changed_ciphertext[ct_offset] ^= byte(data, CONTROL_OFFSET + 3).max(1);
    if mode & 1 != 0 {
        for (destination, source) in changed_ciphertext.iter_mut().zip(payload) {
            *destination = *source;
        }
    }
    let graviola_corrupt =
        graviola_key.decaps_internal(&GraviolaCiphertext::from(changed_ciphertext));
    let libcrux_corrupt =
        mlkem768::MlKem768Ciphertext::try_from(changed_ciphertext.as_slice()).unwrap();
    assert!(
        graviola_corrupt.as_ref()
            == mlkem768::decapsulate(libcrux_pair.private_key(), &libcrux_corrupt).as_slice(),
        "implicit rejection shared secret"
    );

    // Both public-key parsers must make the same admission decision. If they
    // admit a mutated key, compare the exact encapsulation result as well.
    let pk_offset = u16::from_le_bytes([
        byte(data, CONTROL_OFFSET + 4),
        byte(data, CONTROL_OFFSET + 5),
    ]) as usize
        % PUBLIC_KEY_BYTES;
    changed_public_key[pk_offset] ^= byte(data, CONTROL_OFFSET + 6).max(1);
    if mode & 2 != 0 {
        for (destination, source) in changed_public_key.iter_mut().zip(payload) {
            *destination = *source;
        }
    }
    if mode & 4 != 0 {
        changed_public_key[0] = 0xff;
        changed_public_key[1] |= 0x0f;
    }
    let graviola_key = EncapKey::from_bytes(&changed_public_key);
    let libcrux_key = mlkem768::MlKem768PublicKey::try_from(changed_public_key.as_slice()).unwrap();
    let libcrux_valid = mlkem768::validate_public_key(&libcrux_key);
    assert_eq!(graviola_key.is_ok(), libcrux_valid, "public-key admission");
    if let Ok(graviola_key) = graviola_key {
        let (graviola_secret, graviola_ciphertext) =
            graviola_key.encaps_internal(Message(encaps_seed));
        let (libcrux_ciphertext, libcrux_secret) = mlkem768::encapsulate(&libcrux_key, encaps_seed);
        assert!(
            graviola_ciphertext.as_ref() == libcrux_ciphertext.as_slice(),
            "mutated-key ciphertext"
        );
        assert!(
            graviola_secret.as_ref() == libcrux_secret.as_slice(),
            "mutated-key shared secret"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    // Production selects the portable provider on these CPUs. Exit explicitly
    // so a long campaign is not misreported as useful differential coverage.
    if !graviola_supported() {
        eprintln!("pq_kem_differential: skipped; this CPU cannot run Graviola");
        std::process::exit(0);
    }
    compare(data);
});

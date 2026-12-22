---
doc_type: project
audience: security-reviewer
status: dated-audit
reviewed: 2026-12-22
---

# RustCrypto ML-DSA 0.1.3 candidate review

This is a bounded source and integration review of RustCrypto's `ml-dsa` crate
for possible use in httpd-rs TLS. It is **not** an independent cryptographic
audit, a constant-time proof, a FIPS validation, or approval to accept ML-DSA
certificates in production. The crate's own [README] says it has never been
independently audited.

## Reviewed artifact and checks

- Published crate: `ml-dsa` 0.1.3, archive SHA-256
  `38e28827319205698f363692c269e81a627ed8a4817b0e2e94e26a062c39614f`.
  This matches the crates.io sparse-index checksum obtained by Cargo.
- Source: [RustCrypto/signatures tag `ml-dsa/v0.1.3`], commit
  `358f4a76d033b9e440d1e2caf3f916af009b4ea1`. The published `src/` files
  match that tag. The published package excludes the NIST ACVP tests and JSON
  vectors, so those checks require the tagged repository.
- `cargo test -p ml-dsa --locked --all-features` passed on Rust 1.99.1 after
  initializing the pinned Wycheproof Git submodule. This includes NIST ACVP
  key-generation, signing, and verification vectors; Wycheproof signature
  vectors; PKCS#8/SPKI tests; property tests; and unit tests. The upstream
  [test-vector notes] identify the NIST ACVP source and commit.
- An additional local probe exercised each of ML-DSA-44/65/87 with 512 mutated
  valid signatures, 512 pseudorandom signature encodings, 64 mutated public
  keys, and a truncated signature. It found no panic or accepted mutation.
  This is a small malformed-input check, not a fuzz campaign.

## Findings

| Finding | Evidence | Consequence for httpd-rs |
| --- | --- | --- |
| The implementation has no independent audit. | [README] | Passing known-answer vectors and a source review cannot establish resistance to cryptanalysis, fault attacks, or all timing leakage. Treat this as a candidate, with an explicit dependency assumption. |
| Known timing issues were repaired in the selected release. | [RUSTSEC-2025-0144] is patched from `0.1.0-rc.3`; [0.1.3 changelog] records an additional Cortex-M3 long-multiply repair. The pinned dependency versions also exceed the patched floors in [ctutils], [cmov], and [keccak] advisories. | Pin and review the exact dependency graph. Upstream's BINSEC checks are useful evidence, but they do not prove constant time for every build, processor, or compiler. We did not run BINSEC. |
| The crate's own source contains no `unsafe`, but its dependency closure does. | `cmov` and `hybrid-array` contain unsafe code; `keccak` has an AArch64 intrinsics backend. | “Pure Rust” means no C dependency here; it does not mean a fully safe-Rust or fully audited dependency closure. This review did not audit those unsafe blocks in depth. |
| The default `Signer::try_sign` path is deterministic. | [`SigningKey` implementation] | TLS integration should explicitly choose the fallible randomized signing API, handle RNG failure as a handshake failure, and sign the exact TLS `CertificateVerify` input. Do not accidentally use the deterministic convenience trait method or prehash the input. Deterministic ML-DSA is permitted by FIPS 204, but the choice should be deliberate. |
| `zeroize` is optional and is absent from the default features. | [Manifest] and [`SigningKey` implementation] | Enable `zeroize`. The feature wipes stored secret-key fields and SHAKE state on drop, but some temporary key-derived arrays, including `rhopp` during signing, are not explicitly wiped. Do not claim complete erasure of stack/register copies. |
| The deprecated expanded-private-key decoder can panic on malformed input. | [`ExpandedSigningKey::from_expanded`] and [upstream issue] | The adapter never calls it. Seed-only PKCS#8 uses the crate decoder. OpenSSL's seed-plus-expanded PKCS#8 is accepted only after strict DER parsing, seed rederivation and constant-time comparison of the full expanded form. Raw expanded-only keys and inconsistent forms are rejected. |
| Public inputs have fixed serialized sizes and canonical signature checks. | [`Signature::decode`], [`Hint::bit_unpack`], and [`VerifyingKey::decode`] | The checked decode path rejects noncanonical hints and out-of-range `z`, and malformed-length signatures fail. An ML-DSA-65 public key is 1,952 bytes and a signature is 3,309 bytes. Public-key decoding expands a matrix and is relatively expensive; TLS certificate count, total bytes, and handshake work still need httpd-rs resource budgets. Signing rejection sampling is finite but has a large worst-case iteration cap. Verification's SHAKE rejection samplers are variable-time and do not provide a deterministic CPU bound, although a pathological output is computationally implausible. |
| `ml-dsa` does not by itself enable ML-DSA in our TLS stack. | [rustls ML-DSA schemes] versus the original Graviola and Ring provider tables | Both provider paths now use an adapter for PKCS#8 loading, TLS signing and certificate-chain verification. MTC proof and trust handling remain separate missing layers. |

## Decision and acceptance work

`ml-dsa` 0.1.3 remains an **experimental/staging** cryptographic dependency.
The adapter is integrated into both production provider paths, but this source
review and its tests do not amount to an independent cryptographic audit or a
FIPS validation. Operators choosing ML-DSA certificates must account for that
assumption.

The adapter uses randomized fallible signing and `zeroize`. Tests exercise all
three parameter sets with seed-only keys, malformed signatures, OpenSSL
seed-plus-expanded keys and inconsistency rejection. OpenSSL 3.5.7 verifies
adapter signatures and the adapter verifies OpenSSL signatures for all three
sets. An OpenSSL-generated ML-DSA-65 certificate chain completes TLS 1.3
server-authentication and mTLS handshakes through the portable and selected
provider paths. A committed test fixture makes those handshake checks
independent of the system OpenSSL version.

The TLS dependency profile now includes ML-DSA and charges separate ingress
and outbound work/workspace leases. A local debug-build comparison measured
16 ordinary handshakes at 0.62 CPU seconds for ML-DSA-65 versus 0.13 for
P-256, and eight successful mTLS handshakes with seven ambiguous intermediates
at 2.18 CPU seconds for ML-DSA-65 versus 0.08 for P-256. These are calibration
samples, not worst-case proofs or portable performance claims. Expanded
malformed-chain fuzzing, release-build calibration and a dependency-level
constant-time assessment remain useful before relying on the new algorithm in
high-exposure production. MTC/ACME handling is still absent.

[README]: https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.3/ml-dsa/README.md
[RustCrypto/signatures tag `ml-dsa/v0.1.3`]: https://github.com/RustCrypto/signatures/tree/ml-dsa/v0.1.3/ml-dsa
[test-vector notes]: https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.3/ml-dsa/tests/README.md
[RUSTSEC-2025-0144]: https://github.com/rustsec/advisory-db/blob/main/crates/ml-dsa/RUSTSEC-2025-0144.md
[0.1.3 changelog]: https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.3/ml-dsa/CHANGELOG.md
[ctutils]: https://github.com/rustsec/advisory-db/blob/main/crates/ctutils/RUSTSEC-2026-0385.md
[cmov]: https://github.com/rustsec/advisory-db/blob/main/crates/cmov/RUSTSEC-2026-0003.md
[keccak]: https://github.com/rustsec/advisory-db/blob/main/crates/keccak/RUSTSEC-2026-0012.md
[`SigningKey` implementation]: https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.3/ml-dsa/src/signing.rs
[Manifest]: https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.3/ml-dsa/Cargo.toml
[`ExpandedSigningKey::from_expanded`]: https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.3/ml-dsa/src/signing.rs#L495
[upstream issue]: https://github.com/RustCrypto/signatures/issues/1449
[`Signature::decode`]: https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.3/ml-dsa/src/lib.rs
[`Hint::bit_unpack`]: https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.3/ml-dsa/src/hint.rs
[`VerifyingKey::decode`]: https://github.com/RustCrypto/signatures/blob/ml-dsa/v0.1.3/ml-dsa/src/verifying.rs
[rustls ML-DSA schemes]: https://github.com/rustls/rustls/blob/v/0.23.46/rustls/src/enums.rs

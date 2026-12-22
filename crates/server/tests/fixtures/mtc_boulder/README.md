# Local Boulder MTC test certificates

These are throwaway test certificates for `example.com`. The two leaves have
separate ML-DSA-44 seed-only PKCS#8 keys and share one locally generated
ML-DSA-44 MTC authority (`ca.pem`). The private keys here are public test data;
never deploy them. They were **not** issued by Let's Encrypt staging.

Generated with Go 1.27.4 from Boulder commit
`99f7d7c34c5c78db72b027f7f10468d0cfa9a0df` using the helpers in
`trees/mtx509/verifymtc_test.go`:

1. Change `mkMTCLE` to generate an ML-DSA-44 leaf key and return that key with
   the MTC log entry and subject public key info.
2. Call `newMTCA` once, then `newBasicInputs` and `mkStandalone` twice to create
   `first` and `renewed` with the same authority and fresh leaf keys.
3. Verify both certificate DER values with `VerifyStandalone(certDER, mtca.cert)`.
4. Encode the leaves and authority as PEM, and the two keys with
   `x509.MarshalPKCS8PrivateKey` as PEM.

The inclusion proofs use the upstream test helper's synthetic neighbor hashes,
with the resulting subtree hash signed by the local authority. Boulder verifies
both proofs. The helper fixes leaf validity to January 1–8, 2026, so these
certificates are expired; the TLS tests intentionally check presentation and
reload without certificate trust validation. This fixture does not establish
Let's Encrypt staging issuance or MTC client trust.

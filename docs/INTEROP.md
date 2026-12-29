# Interoperability

`kvca` emits standard X.509 / PKCS#8 via the Go 1.27 standard library (which
encodes ML-DSA natively). Every post-quantum artifact is verified against
**OpenSSL 3.5** (the first OpenSSL with native ML-DSA) as an independent oracle, so
a `kvca` cert parses and validates in a real post-quantum stack.

## Verified (OpenSSL 3.5.5)

| Artifact | Check | Result |
|----------|-------|--------|
| ML-DSA-44 / 65 / 87 self-signed CA cert | `openssl x509 -text` · `openssl verify` | parses; **signature verifies OK** |
| ML-DSA private key (seed PKCS#8) | `openssl pkey -text` | reads as `ML-DSA-xx Private-Key: seed: …` |

## Reproduce

```
kvca selfsign --algo ml-dsa-65 --cn "test" --out ca.pem --key key.pem
openssl verify -CAfile ca.pem ca.pem        # -> ca.pem: OK
openssl pkey -in key.pem -noout -text       # -> ML-DSA-65 Private-Key: seed: ...
```

## Encoding notes

- **Algorithm OIDs:** `id-ml-dsa-44/65/87` = `2.16.840.1.101.3.4.3.17/18/19`, with the
  `AlgorithmIdentifier` **parameters absent** (not NULL).
- **SubjectPublicKeyInfo:** `BIT STRING` of the raw ML-DSA public key (1312 / 1952 / 2592 bytes).
- **Signature:** pure ML-DSA (empty context) over the `TBSCertificate` DER.
- **PKCS#8 private key:** the 32-byte seed as `seed [0] OCTET STRING` — OpenSSL expands it on load.

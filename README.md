# kvca

A small command-line **certificate authority for testing post-quantum PKI**.

`kvca` generates keys and issues test certificates so you can experiment with
post-quantum certificates (**ML-DSA**, **SLH-DSA**) in your own internal
applications — without waiting for a public CA to support them.

It is a single, air-gapped, dependency-free binary (the `kvcbom` model): drop it
on any machine and issue certs. No service, no network, no secrets to configure.

> **Not a public-trust CA.** The certificates `kvca` issues are for **testing and
> internal/private PKI** only. Public browsers and operating systems will not trust
> them, and that is by design.

## Why this exists

"PKI is the slow half of a post-quantum migration" is true **for the public web
PKI**. For a PKI **you control**, you do not have to wait: you can issue ML-DSA
certificates today. `kvca` is the tool for exactly that — standing up a private,
post-quantum test PKI so you can validate that your internal apps can generate,
present and verify ML-DSA certificates before the public ecosystem catches up.

The remaining honest caveats:

- **The receiver has to support it.** Issuing an ML-DSA cert is the easy half; the
  consuming app's crypto stack must be able to *validate* one. Many stacks cannot
  yet. For broad internal use today, prefer **hybrid/composite** certs so
  classical-only clients still work.
- **Public web PKI is still the slow half** — public CAs do not issue ML-DSA at
  scale. `kvca` does not change that; it covers the private-PKI case.

## Build

```
go build -o kvca ./cmd/kvca
```

Go 1.25+ builds the classical features today. The post-quantum features (M2) use
`crypto/mldsa` and pull the Go 1.27 toolchain automatically.

## Usage

```
kvca keygen   --algo <algo> [--out key.pem]
kvca selfsign --algo <algo> --cn <name> [--out cert.pem] [--key key.pem] [--days N]
kvca version
```

Example — a classical test CA, verified with OpenSSL:

```
kvca selfsign --algo ed25519 --cn "kvca test root" --org kvelden --days 3650 \
      --out ca.pem --key ca-key.pem
openssl verify -CAfile ca.pem ca.pem        # -> ca.pem: OK
```

### Algorithms

| Class | Algorithms | Status |
|-------|------------|--------|
| Classical | `ed25519`, `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-3072` | available |
| Post-quantum | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `slh-dsa-*` | milestone M2 |
| Hybrid / composite | ML-DSA + classical | milestone M4 |

## How the post-quantum certificates are built

Go's `crypto/x509` does **not** encode post-quantum certificates yet (no ML-DSA
OIDs, and `CreateCertificate` rejects an ML-DSA signer). So `kvca` hand-builds the
X.509 ASN.1 — the PKCS#8 key, the `SubjectPublicKeyInfo`, the `TBSCertificate`, and
the signature — using `crypto/mldsa` for the signing primitive and the standard
`id-ml-dsa-*` OIDs. **Every artifact is verified against OpenSSL 3.5 as an interop
oracle** so a `kvca` cert parses and validates in a real post-quantum stack.

## Roadmap

- **M1 (done):** CLI, PEM I/O, classical `keygen` + self-signed CA, OpenSSL interop harness.
- **M2:** ML-DSA / SLH-DSA key generation (PKCS#8) and self-signed CA, verified vs OpenSSL.
- **M3:** `csr` (generate a CSR) + `issue` (CA signs a CSR into a leaf) + `inspect` (parse any cert, print a PQC verdict) + `verify` (chain).
- **M4:** Hybrid / composite certificates (ML-DSA + classical) for mixed-client fleets.
- **M5:** Intermediate CAs, SANs/usages, optional CRL; profiles for TLS server / client / code-signing.

## Security notes

- `kvca` prints and writes **private keys** — treat the output as secret. Keys are
  written with `0600`. The repo's `.gitignore` excludes `*.pem` so you never commit one.
- For a CA you actually rely on, keep the CA private key off disk — in an HSM or a
  key manager (e.g. CipherTrust). `kvca` is for **testing**, where a file key is fine.
- These certificates are **not** for production public trust.

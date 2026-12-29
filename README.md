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

Requires **Go 1.27+** — ML-DSA landed in the standard library's `crypto/x509` and
`crypto/mldsa` there. The toolchain auto-downloads from the `go 1.27.5` directive.

## Usage

```
kvca <command> [flags]
```

Run `kvca help` for the full reference, or `kvca <command> -h` for one command's flags.

### Commands

| Command | What it does |
|---|---|
| `keygen` | Generate a private key |
| `selfsign` | Create a self-signed **CA** certificate (and optionally its key) |
| `csr` | Generate a certificate signing request (and optionally its key) |
| `issue` | Sign a CSR with a CA, producing a **leaf** certificate |
| `inspect` | Print a certificate's details and a post-quantum verdict |
| `verify` | Verify a certificate against a CA |
| `version` | Print the kvca version |
| `help` | Show the full help |

### Flags by command

| Command | Flags |
|---|---|
| `keygen` | `--algo` *(required)* · `--out` |
| `selfsign` | `--algo` *(default ed25519)* · `--cn` *(required)* · `--org` · `--days` *(365)* · `--out` · `--key` |
| `csr` | `--algo` *(default ml-dsa-65)* · `--cn` *(required)* · `--org` · `--out` · `--key` |
| `issue` | `--csr` *(required)* · `--ca-cert` *(required)* · `--ca-key` *(required)* · `--san a.com,b.com` · `--days` *(365)* · `--out` |
| `inspect` | `--in` *(required)* |
| `verify` | `--in` *(required)* · `--ca` *(required)* |

`--out`/`--key` default to stdout when omitted.

### Example — a post-quantum CA issuing a leaf to an internal app

```
kvca selfsign --algo ml-dsa-65 --cn "demo root" --org kvelden --out ca.pem --key ca-key.pem
kvca csr      --algo ml-dsa-65 --cn "api.internal" --out app.csr --key app-key.pem
kvca issue    --csr app.csr --ca-cert ca.pem --ca-key ca-key.pem --san api.internal --out leaf.pem
openssl verify -CAfile ca.pem leaf.pem      # -> leaf.pem: OK
kvca inspect  --in leaf.pem                  # -> Verdict: quantum-SAFE
kvca verify   --in leaf.pem --ca ca.pem      # -> OK
```

An ML-DSA CA can also issue to a leaf that still presents a **classical** key
(`--algo ecdsa-p256` on the CSR), so you can migrate the CA ahead of the fleet.

### Algorithms

| Class | Algorithms | Status |
|-------|------------|--------|
| Classical | `ed25519`, `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-3072` | available |
| Post-quantum | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | **available** (certs + keys verified vs OpenSSL 3.5) |
| Post-quantum | `slh-dsa-*` | deferred — no Go stdlib support yet (`crypto/slhdsa`); not in 1.27 / 1.28 |
| Hybrid / composite | ML-DSA + classical | later milestone |

## How it works

`kvca` is a thin, auditable CLI over the Go standard library. As of **Go 1.27**,
`crypto/x509` encodes, parses and verifies **ML-DSA** certificates natively (and
`crypto/mldsa` provides the keys), so the same `x509` code path issues both
classical and post-quantum certificates — no hand-rolled ASN.1. Every post-quantum
artifact is still checked against **OpenSSL 3.5** as an independent interop oracle,
so a `kvca` cert parses and validates in a real post-quantum stack too (see
`docs/INTEROP.md`).

## Roadmap

- **Done:** `keygen`, `selfsign`, `csr`, `issue`, `inspect`, `verify` for classical
  and **ML-DSA-44/65/87**, on the Go 1.27 standard library — every certificate and
  key verified against OpenSSL 3.5.
- **Next:** hybrid / composite certificates (ML-DSA + classical) for mixed-client
  fleets; intermediate CAs; richer key-usage / EKU profiles; optional CRL.
- **Deferred — SLH-DSA (SPHINCS+):** there is no Go standard-library support yet
  (checked 1.27.5 and 1.28rc1). Adding it today would need a third-party library
  (e.g. CIRCL) plus a hand-rolled X.509 path, reintroducing the dependency and ASN.1
  this tool deliberately avoids. Revisit when `crypto/slhdsa` lands in the stdlib.
  Until then, use ML-DSA (FIPS 204) — the primary post-quantum signature.

## Security notes

- `kvca` prints and writes **private keys** — treat the output as secret. Keys are
  written with `0600`. The repo's `.gitignore` excludes `*.pem` so you never commit one.
- For a CA you actually rely on, keep the CA private key off disk — in an HSM or a
  key manager (e.g. CipherTrust). `kvca` is for **testing**, where a file key is fine.
- These certificates are **not** for production public trust.

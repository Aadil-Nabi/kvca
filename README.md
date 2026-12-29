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
  consuming app's crypto stack must be able to _validate_ one. Many stacks cannot
  yet. For broad internal use today, prefer **hybrid/composite** certs so
  classical-only clients still work.
- **Public web PKI is still the slow half** — public CAs do not issue ML-DSA at
  scale. `kvca` does not change that; it covers the private-PKI case.

## Build

Requires **Go 1.27+** — ML-DSA landed in the standard library's `crypto/x509` and
`crypto/mldsa`. The toolchain auto-downloads from the `go 1.27.5` directive.

**Build for your own platform:**

```sh
# Linux / macOS   ->  ./kvca
go build -o kvca ./cmd/kvca

# Windows         ->  .\kvca.exe
go build -o kvca.exe ./cmd/kvca
```

**Cross-compile once, share the binary.** kvca is pure Go (no C), so you can build
for any target from any host and hand someone the matching file — they need no Go
and no dependencies to run it:

```sh
GOOS=linux   GOARCH=amd64 go build -o dist/kvca-linux-amd64       ./cmd/kvca
GOOS=windows GOARCH=amd64 go build -o dist/kvca-windows-amd64.exe ./cmd/kvca
GOOS=darwin  GOARCH=arm64 go build -o dist/kvca-darwin-arm64      ./cmd/kvca   # Apple Silicon
```

## Usage

How you invoke it depends on your platform:

```sh
./kvca <command> [flags]       # Linux / macOS
.\kvca.exe <command> [flags]   # Windows (PowerShell / CMD)
```

The examples below use `./kvca`; on Windows substitute `.\kvca.exe`. Run
`./kvca help` for the full reference, or `./kvca <command> -h` for one command's flags.

### Commands

| Command    | What it does                                                     |
| ---------- | ---------------------------------------------------------------- |
| `keygen`   | Generate a private key                                           |
| `selfsign` | Create a self-signed **CA** certificate (and optionally its key) |
| `csr`      | Generate a certificate signing request (and optionally its key)  |
| `issue`    | Sign a CSR with a CA, producing a **leaf** certificate           |
| `inspect`  | Print a certificate's details and a post-quantum verdict         |
| `verify`   | Verify a certificate against a CA                                |
| `version`  | Print the kvca version                                           |
| `help`     | Show the full help                                               |

### Flags by command

| Command    | Flags                                                                                                                                                                                |
| ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `keygen`   | `--algo` _(required)_ · `--out`                                                                                                                                                      |
| `selfsign` | `--algo` _(default ed25519)_ · `--cn` _(required)_ · `--org` · `--days` _(365)_ · `--out` · `--key`                                                                                  |
| `csr`      | `--algo` _(default ml-dsa-65)_ · `--cn` _(required)_ · `--org` · `--out` · `--key`                                                                                                   |
| `issue`    | `--csr` _(required)_ · `--ca-cert` _(required)_ · `--ca-key` _(required)_ · `--profile leaf\|server\|client\|ca` _(default leaf)_ · `--san a.com,b.com` · `--days` _(365)_ · `--out` |
| `inspect`  | `--in` _(required)_                                                                                                                                                                  |
| `verify`   | `--in` _(required)_ · `--ca` _(root, required)_ · `--chain` _(intermediates, optional)_                                                                                              |

`--out`/`--key` default to stdout when omitted.

### Example — a post-quantum CA issuing a leaf to an internal app

```
./kvca selfsign --algo ml-dsa-65 --cn "demo root" --org kvelden --out ca.pem --key ca-key.pem
./kvca csr      --algo ml-dsa-65 --cn "api.internal" --out app.csr --key app-key.pem
./kvca issue    --csr app.csr --ca-cert ca.pem --ca-key ca-key.pem --san api.internal --out leaf.pem
openssl verify -CAfile ca.pem leaf.pem        # -> leaf.pem: OK
./kvca inspect  --in leaf.pem                  # -> Verdict: quantum-SAFE
./kvca verify   --in leaf.pem --ca ca.pem      # -> OK
```

An ML-DSA CA can also issue to a leaf that still presents a **classical** key
(`--algo ecdsa-p256` on the CSR), so you can migrate the CA ahead of the fleet.

### End-to-end PKI: root → intermediate → server + client

A complete post-quantum PKI — a root, an optional intermediate issuing CA, and a
TLS **server** and **client** identity — using only kvca. The `--profile` flag sets
each certificate's role (CA, server, or client).

```sh
# (Linux/macOS shown with ./kvca; on Windows use .\kvca.exe)

# 1. Root CA — self-signed, long-lived, the trust anchor (strongest algorithm)
./kvca selfsign --algo ml-dsa-87 --cn "Root CA" --org kvelden --days 3650 --out root-ca.pem --key root-ca-key.pem

# 2. Intermediate CA (optional) — request a key/CSR, then the ROOT issues it as a CA
./kvca csr   --algo ml-dsa-65 --cn "Issuing CA" --org kvelden --out int.csr --key int-ca-key.pem
./kvca issue --csr int.csr --ca-cert root-ca.pem --ca-key root-ca-key.pem --profile ca --days 1825 --out int-ca.pem

# 3. Server certificate — issued by the INTERMEDIATE, with DNS SANs
./kvca csr   --algo ml-dsa-65 --cn "api.internal.example" --org kvelden --out server.csr --key server-key.pem
./kvca issue --csr server.csr --ca-cert int-ca.pem --ca-key int-ca-key.pem --profile server --san api.internal.example,www.internal.example --out server.pem

# 4. Client certificate — issued by the INTERMEDIATE (for mTLS)
./kvca csr   --algo ml-dsa-65 --cn "client-01" --org kvelden --out client.csr --key client-key.pem
./kvca issue --csr client.csr --ca-cert int-ca.pem --ca-key int-ca-key.pem --profile client --out client.pem

# 5. Verify the chain — root is the trust anchor, intermediate goes in --chain
./kvca verify --in server.pem --ca root-ca.pem --chain int-ca.pem   # -> OK
./kvca verify --in client.pem --ca root-ca.pem --chain int-ca.pem   # -> OK
# or with OpenSSL:
openssl verify -CAfile root-ca.pem -untrusted int-ca.pem server.pem   # -> OK
```

You now have the full PKI:

| File                              | Role                                    |
| --------------------------------- | --------------------------------------- |
| `root-ca.pem` / `root-ca-key.pem` | root CA — the trust anchor              |
| `int-ca.pem` / `int-ca-key.pem`   | intermediate CA — issues the leaf certs |
| `server.pem` / `server-key.pem`   | TLS **server** identity (+ SANs)        |
| `client.pem` / `client-key.pem`   | mTLS **client** identity                |

For TLS, a server usually presents its own cert **plus** the intermediate as a
chain: `cat server.pem int-ca.pem > server-chain.pem`. Skip step 2 (and issue the
leaves directly from `root-ca.pem`) if you don't need an intermediate.

### Algorithms

| Class              | Algorithms                                                    | Status                                                                    |
| ------------------ | ------------------------------------------------------------- | ------------------------------------------------------------------------- |
| Classical          | `ed25519`, `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-3072` | available                                                                 |
| Post-quantum       | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`                         | **available** (certs + keys verified vs OpenSSL 3.5)                      |
| Post-quantum       | `slh-dsa-*`                                                   | deferred — no Go stdlib support yet (`crypto/slhdsa`); not in 1.27 / 1.28 |
| Hybrid / composite | ML-DSA + classical                                            | later milestone                                                           |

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

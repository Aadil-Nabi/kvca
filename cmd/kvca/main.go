// Command kvca is a small command-line certificate authority for testing
// post-quantum PKI. It generates keys and issues test certificates so you can
// experiment with PQC certificates (ML-DSA) in your own internal applications
// without waiting for a public CA.
//
// It is NOT a public-trust CA: the certificates it issues are for testing and
// internal/private PKI only.
//
// Built on the Go standard library: crypto/x509 (Go 1.27+) handles ML-DSA keys,
// certificates, CSRs and verification natively, so kvca is a thin, auditable CLI
// over it. Every post-quantum artifact is verified against OpenSSL 3.5 (see
// docs/INTEROP.md).
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

const version = "0.3.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Printf("kvca %s\n", version)
	case "keygen":
		keygen(os.Args[2:])
	case "selfsign":
		selfsign(os.Args[2:])
	case "csr":
		cmdCSR(os.Args[2:])
	case "issue":
		cmdIssue(os.Args[2:])
	case "inspect":
		cmdInspect(os.Args[2:])
	case "verify":
		cmdVerify(os.Args[2:])
	case "help", "-h", "-help", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Printf(`kvca %s — a certificate authority for testing post-quantum PKI

USAGE
  kvca <command> [flags]

COMMANDS
  keygen      Generate a private key
  selfsign    Create a self-signed CA certificate (and optionally its key)
  csr         Generate a certificate signing request (and optionally its key)
  issue       Sign a CSR with a CA, producing a leaf certificate
  inspect     Print a certificate's details and a post-quantum verdict
  verify      Verify a certificate against a CA
  version     Print the kvca version
  help        Show this help

FLAGS BY COMMAND
  keygen    --algo <algo>              key algorithm (required)
            --out  <file>              write the key PEM here (default: stdout)

  selfsign  --algo <algo>              key algorithm (default: ed25519)
            --cn   <name>              subject common name (required)
            --org  <name>              subject organization
            --days <n>                 validity in days (default: 365)
            --out  <file>              write the certificate PEM here
            --key  <file>              also write the private key here

  csr       --algo <algo>              key algorithm (default: ml-dsa-65)
            --cn   <name>              subject common name (required)
            --org  <name>              subject organization
            --out  <file>              write the CSR PEM here
            --key  <file>              also write the private key here

  issue     --csr     <file>           CSR PEM to sign (required)
            --ca-cert <file>           CA certificate PEM (required)
            --ca-key  <file>           CA private key PEM (required)
            --profile <p>              leaf | server | client | ca  (default: leaf)
            --san     <a.com,b.com>    comma-separated DNS SANs
            --days    <n>              validity in days (default: 365)
            --out     <file>           write the certificate PEM here

  inspect   --in <file>                certificate PEM to inspect (required)

  verify    --in    <file>             certificate PEM to verify (required)
            --ca    <file>             trusted root CA certificate PEM (required)
            --chain <file>             intermediate certificate(s) PEM (optional)

ALGORITHMS
  classical     ed25519, ecdsa-p256, ecdsa-p384, rsa-2048, rsa-3072
  post-quantum  ml-dsa-44, ml-dsa-65, ml-dsa-87
                (SLH-DSA is deferred until the Go standard library supports it)

EXAMPLES
  # a post-quantum CA, a request from an app, and an issued leaf
  kvca selfsign --algo ml-dsa-65 --cn "demo root" --org kvelden --out ca.pem --key ca-key.pem
  kvca csr      --algo ml-dsa-65 --cn "api.internal" --out app.csr --key app-key.pem
  kvca issue    --csr app.csr --ca-cert ca.pem --ca-key ca-key.pem --san api.internal --out leaf.pem
  kvca inspect  --in leaf.pem
  kvca verify   --in leaf.pem --ca ca.pem

Run 'kvca <command> -h' for a single command's flags.
kvca issues TEST certificates for internal/private PQC experiments — NOT a public-trust CA.
`, version)
}

// generateKey returns a freshly generated private key for the named algorithm.
// Every returned key implements crypto.Signer, so the same x509 code path issues
// certificates for classical and post-quantum algorithms alike.
func generateKey(algo string) (crypto.Signer, error) {
	a := strings.ToLower(algo)
	if strings.HasPrefix(a, "slh-dsa") || strings.HasPrefix(a, "slhdsa") {
		return nil, fmt.Errorf("%s: SLH-DSA is not in the Go standard library yet, so kvca defers it. "+
			"Use ml-dsa-44/65/87 for post-quantum today (see the roadmap in README)", algo)
	}
	switch a {
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case "ecdsa-p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ecdsa-p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa-2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa-3072":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "ml-dsa-44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "ml-dsa-65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "ml-dsa-87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, fmt.Errorf("unknown algorithm %q (see `kvca help`)", algo)
}

func keygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	algo := fs.String("algo", "", "key algorithm (see `kvca help`)")
	out := fs.String("out", "", "output PEM file (default: stdout)")
	_ = fs.Parse(args)
	if *algo == "" {
		die("keygen: --algo is required")
	}
	key, err := generateKey(*algo)
	if err != nil {
		die(err.Error())
	}
	writeKey(*out, key)
	fmt.Fprintf(os.Stderr, "generated %s private key%s\n", strings.ToLower(*algo), dest(*out))
}

func selfsign(args []string) {
	fs := flag.NewFlagSet("selfsign", flag.ExitOnError)
	algo := fs.String("algo", "ed25519", "key algorithm")
	cn := fs.String("cn", "", "subject common name")
	org := fs.String("org", "", "subject organization")
	out := fs.String("out", "", "certificate PEM out (default: stdout)")
	keyOut := fs.String("key", "", "also write the private key here")
	days := fs.Int("days", 365, "validity in days")
	_ = fs.Parse(args)
	if *cn == "" {
		die("selfsign: --cn is required")
	}
	key, err := generateKey(*algo)
	if err != nil {
		die(err.Error())
	}
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               name(*cn, *org),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(0, 0, *days),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		die("create certificate: " + err.Error())
	}
	if *keyOut != "" {
		writeKey(*keyOut, key)
	}
	writeBytes(*out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	fmt.Fprintf(os.Stderr, "self-signed %s CA certificate for CN=%s%s\n", strings.ToLower(*algo), *cn, dest(*out))
}

// --- shared helpers ---

func name(cn, org string) pkix.Name {
	n := pkix.Name{CommonName: cn}
	if org != "" {
		n.Organization = []string{org}
	}
	return n
}

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		die("serial: " + err.Error())
	}
	return n
}

func writeKey(path string, key crypto.Signer) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		die("marshal private key: " + err.Error())
	}
	writeBytes(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func writeBytes(path string, data []byte) {
	if path == "" {
		_, _ = os.Stdout.Write(data)
		return
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		die("write " + path + ": " + err.Error())
	}
}

func readPEM(path, want string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			return nil, fmt.Errorf("%s: no %q PEM block found", path, want)
		}
		if blk.Type == want {
			return blk.Bytes, nil
		}
	}
}

func dest(path string) string {
	if path == "" {
		return ""
	}
	return " -> " + path
}

func die(msg string) {
	fmt.Fprintln(os.Stderr, "kvca: "+msg)
	os.Exit(1)
}

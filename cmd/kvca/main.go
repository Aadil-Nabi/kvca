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

const version = "0.2.0"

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
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Print(`kvca — a small certificate authority for testing post-quantum PKI

Usage:
  kvca keygen   --algo <algo> [--out key.pem]
  kvca selfsign --algo <algo> --cn <name> [--out cert.pem] [--key key.pem] [--org O] [--days N]
  kvca csr      --algo <algo> --cn <name> [--out csr.pem] [--key key.pem] [--org O]
  kvca issue    --csr <csr.pem> --ca-cert <ca.pem> --ca-key <ca-key.pem> [--out leaf.pem] [--san a.com,b.com] [--days N]
  kvca inspect  --in <cert.pem>
  kvca verify   --in <cert.pem> --ca <ca.pem>
  kvca version

Algorithms:
  classical     : ed25519, ecdsa-p256, ecdsa-p384, rsa-2048, rsa-3072
  post-quantum  : ml-dsa-44, ml-dsa-65, ml-dsa-87

kvca issues TEST certificates for internal/private PQC experiments.
It is NOT a public-trust certificate authority.
`)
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

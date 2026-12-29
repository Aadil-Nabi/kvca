package main

// The CA workflow on the standard library: generate a CSR, issue (sign) a CSR
// into a leaf certificate, inspect a certificate (with a post-quantum verdict),
// and verify a chain. crypto/x509 (Go 1.27+) handles ML-DSA and classical
// algorithms through the same code, so an ML-DSA CA can issue to a leaf that
// still presents a classical key.

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func cmdCSR(args []string) {
	fs := flag.NewFlagSet("csr", flag.ExitOnError)
	algo := fs.String("algo", "ml-dsa-65", "key algorithm")
	cn := fs.String("cn", "", "subject common name")
	org := fs.String("org", "", "subject organization")
	out := fs.String("out", "", "CSR PEM out (default: stdout)")
	keyOut := fs.String("key", "", "also write the private key here")
	_ = fs.Parse(args)
	if *cn == "" {
		die("csr: --cn is required")
	}
	key, err := generateKey(*algo)
	if err != nil {
		die(err.Error())
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: name(*cn, *org)}, key)
	if err != nil {
		die("create CSR: " + err.Error())
	}
	if *keyOut != "" {
		writeKey(*keyOut, key)
	}
	writeBytes(*out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	fmt.Fprintf(os.Stderr, "generated %s CSR for CN=%s%s\n", strings.ToLower(*algo), *cn, dest(*out))
}

func cmdIssue(args []string) {
	fs := flag.NewFlagSet("issue", flag.ExitOnError)
	csrPath := fs.String("csr", "", "CSR PEM to sign")
	caCertPath := fs.String("ca-cert", "", "CA certificate PEM")
	caKeyPath := fs.String("ca-key", "", "CA private key PEM")
	out := fs.String("out", "", "leaf certificate PEM out")
	days := fs.Int("days", 365, "validity in days")
	sanList := fs.String("san", "", "comma-separated DNS SANs")
	profile := fs.String("profile", "leaf", "certificate profile: leaf, server, client, or ca (intermediate)")
	_ = fs.Parse(args)
	for _, r := range []struct{ v, n string }{{*csrPath, "--csr"}, {*caCertPath, "--ca-cert"}, {*caKeyPath, "--ca-key"}} {
		if r.v == "" {
			die("issue: " + r.n + " is required")
		}
	}

	caCert := loadCert(*caCertPath)
	caKey := loadKey(*caKeyPath)
	csr := loadCSR(*csrPath)
	// Proof of possession: the CSR must be signed by the key it carries.
	if err := csr.CheckSignature(); err != nil {
		die("issue: CSR signature is invalid: " + err.Error())
	}

	var dnsSANs []string
	var ipSANs []net.IP
	if *sanList != "" {
		for _, s := range strings.Split(*sanList, ",") {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if ip := net.ParseIP(s); ip != nil {
				ipSANs = append(ipSANs, ip)
			} else {
				dnsSANs = append(dnsSANs, s)
			}
		}
	}

	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               csr.Subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(0, 0, *days),
		DNSNames:              dnsSANs,
		IPAddresses:           ipSANs,
		BasicConstraintsValid: true,
	}
	switch strings.ToLower(*profile) {
	case "ca": // an intermediate CA: may sign further certificates
		tmpl.IsCA = true
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
	case "server":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case "client":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case "leaf", "":
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	default:
		die("issue: unknown --profile " + *profile + " (want leaf, server, client, or ca)")
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, csr.PublicKey, caKey)
	if err != nil {
		die("issue: " + err.Error())
	}
	writeBytes(*out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	fmt.Fprintf(os.Stderr, "issued %s certificate, signed by %s%s\n", strings.ToLower(*profile), caCert.SignatureAlgorithm, dest(*out))
}

func cmdInspect(args []string) {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	in := fs.String("in", "", "certificate PEM to inspect")
	_ = fs.Parse(args)
	if *in == "" {
		die("inspect: --in is required")
	}
	c := loadCert(*in)
	sig := c.SignatureAlgorithm.String()
	pqc := strings.Contains(sig, "ML-DSA") || strings.Contains(sig, "SLH-DSA")

	fmt.Printf("Subject    : %s\n", c.Subject)
	fmt.Printf("Issuer     : %s\n", c.Issuer)
	fmt.Printf("Public key : %s\n", c.PublicKeyAlgorithm)
	fmt.Printf("Signature  : %s\n", sig)
	fmt.Printf("Validity   : %s to %s\n", c.NotBefore.Format("2006-01-02"), c.NotAfter.Format("2006-01-02"))
	if len(c.DNSNames) > 0 {
		fmt.Printf("DNS SANs   : %s\n", strings.Join(c.DNSNames, ", "))
	}
	switch {
	case pqc:
		fmt.Printf("Verdict    : quantum-SAFE (post-quantum signature)\n")
	default:
		fmt.Printf("Verdict    : quantum-VULNERABLE (classical asymmetric algorithm)\n")
	}
}

func cmdVerify(args []string) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	leafPath := fs.String("in", "", "certificate PEM to verify")
	caPath := fs.String("ca", "", "trusted (root) CA certificate PEM")
	chainPath := fs.String("chain", "", "intermediate certificate(s) PEM (optional)")
	_ = fs.Parse(args)
	if *leafPath == "" || *caPath == "" {
		die("verify: --in and --ca are required")
	}
	leaf := loadCert(*leafPath)

	roots := x509.NewCertPool()
	for _, c := range loadCerts(*caPath) {
		roots.AddCert(c)
	}
	inter := x509.NewCertPool()
	if *chainPath != "" {
		for _, c := range loadCerts(*chainPath) {
			inter.AddCert(c)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		fmt.Printf("verify: FAILED (%v)\n", err)
		os.Exit(1)
	}
	fmt.Printf("verify: OK (%s chain)\n", leaf.SignatureAlgorithm)
}

// --- loaders ---

func loadCert(path string) *x509.Certificate {
	der, err := readPEM(path, "CERTIFICATE")
	if err != nil {
		die(err.Error())
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		die("parse certificate " + path + ": " + err.Error())
	}
	return c
}

// loadCerts reads every CERTIFICATE block from a PEM file (root + intermediates).
func loadCerts(path string) []*x509.Certificate {
	data, err := os.ReadFile(path)
	if err != nil {
		die(err.Error())
	}
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				die("parse certificate " + path + ": " + err.Error())
			}
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		die(path + ": no CERTIFICATE PEM blocks found")
	}
	return out
}

func loadCSR(path string) *x509.CertificateRequest {
	der, err := readPEM(path, "CERTIFICATE REQUEST")
	if err != nil {
		die(err.Error())
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		die("parse CSR " + path + ": " + err.Error())
	}
	return csr
}

func loadKey(path string) crypto.Signer {
	der, err := readPEM(path, "PRIVATE KEY")
	if err != nil {
		die(err.Error())
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		die("parse private key " + path + ": " + err.Error())
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		die("private key " + path + " is not a signing key")
	}
	return signer
}

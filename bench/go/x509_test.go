// The same work as x509_bench.bx, with Go's crypto/x509: go test -bench .
package x509bench

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"testing"
	"time"
)

func file(name string) []byte {
	b, err := os.ReadFile("../../tests/data/openssl/" + name + ".pem")
	if err != nil {
		panic(err)
	}
	p, _ := pem.Decode(b)
	return p.Bytes
}

func cert(name string) *x509.Certificate {
	c, err := x509.ParseCertificate(file(name))
	if err != nil {
		panic(err)
	}
	return c
}

func BenchmarkParse1000(b *testing.B) {
	der := file("server_rsa")
	for i := 0; i < b.N; i++ {
		for k := 0; k < 1000; k++ {
			if _, err := x509.ParseCertificate(der); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func verify(b *testing.B, kind string) {
	roots := x509.NewCertPool()
	roots.AddCert(cert("ca_" + kind))
	c := cert("server_" + kind)
	o := x509.VerifyOptions{Roots: roots, DNSName: "www.shop.example", CurrentTime: time.Unix(1800000000, 0)}
	for i := 0; i < b.N; i++ {
		for k := 0; k < 100; k++ {
			if _, err := c.Verify(o); err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkVerifyRSA100(b *testing.B)     { verify(b, "rsa") }
func BenchmarkVerifyP256100(b *testing.B)    { verify(b, "p256") }
func BenchmarkVerifyEd25519100(b *testing.B) { verify(b, "ed25519") }

func BenchmarkIssueP256100(b *testing.B) {
	k, err := x509.ParsePKCS8PrivateKey(file("p256"))
	if err != nil {
		b.Fatal(err)
	}
	key := k.(*ecdsa.PrivateKey)
	now := time.Now()
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Montreal Test CA"}, NotBefore: now, NotAfter: now.AddDate(0, 3, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	t := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "shop.example"}, NotBefore: now, NotAfter: now.AddDate(0, 0, 9), DNSNames: []string{"shop.example"}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for i := 0; i < b.N; i++ {
		for j := 0; j < 100; j++ {
			der, err := x509.CreateCertificate(rand.Reader, t, ca, &key.PublicKey, key)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := x509.ParseCertificate(der); err != nil {
				b.Fatal(err)
			}
		}
	}
}

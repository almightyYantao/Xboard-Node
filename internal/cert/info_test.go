package cert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
)

func makeCert(t *testing.T, notAfter time.Time, names ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "Test CA"},
		NotBefore:    notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:     notAfter,
		DNSNames:     names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestInfoReportsTheLeafTheNodeIsServing(t *testing.T) {
	notAfter := time.Now().Add(20 * 24 * time.Hour).Truncate(time.Second)
	leaf := makeCert(t, notAfter, "hk1.example.com", "*.example.com")
	// A chain: the leaf comes first, an intermediate that expires later
	// follows. The report must be about the leaf.
	chain := append(append([]byte{}, leaf...), makeCert(t, notAfter.Add(365*24*time.Hour))...)

	m := NewManager(config.CertConfig{CertMode: "content"})
	m.storePEM(chain, []byte("key"))
	info := m.Info()
	if info == nil {
		t.Fatal("no info for a loaded certificate")
	}
	if info.NotAfter != notAfter.Unix() {
		t.Fatalf("not_after = %d, want the leaf's %d", info.NotAfter, notAfter.Unix())
	}
	if info.Mode != "content" || len(info.Names) != 2 || info.Issuer != "Test CA" {
		t.Fatalf("info = %+v", info)
	}
	if len(info.Fingerprint) != 16 {
		t.Fatalf("fingerprint %q", info.Fingerprint)
	}

	// A renewal changes the fingerprint and the expiry.
	m.storePEM(makeCert(t, notAfter.Add(60*24*time.Hour), "hk1.example.com"), []byte("key"))
	renewed := m.Info()
	if renewed.Fingerprint == info.Fingerprint || renewed.NotAfter <= info.NotAfter {
		t.Fatal("a renewed certificate reports the same identity")
	}
}

func TestInfoIsNilWithoutAUsableCertificate(t *testing.T) {
	m := NewManager(config.CertConfig{CertMode: "none"})
	if m.Info() != nil {
		t.Fatal("info for a node that serves no certificate")
	}
	m.storePEM([]byte("not a certificate"), []byte("key"))
	if m.Info() != nil {
		t.Fatal("info for garbage")
	}
}

func TestInfoCapsTheNameList(t *testing.T) {
	names := make([]string, 20)
	for i := range names {
		names[i] = string(rune('a'+i)) + ".example.com"
	}
	info := parseInfo(makeCert(t, time.Now().Add(time.Hour), names...), "file")
	if len(info.Names) != 8 {
		t.Fatalf("%d names reported", len(info.Names))
	}
}

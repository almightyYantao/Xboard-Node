package cert

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
)

// Info describes the certificate this node is serving right now. It is what
// the node reports to the panel, so that an expiring or expired certificate
// is noticed there instead of by the first user who cannot connect.
//
// The node is the one that reports it because only the node knows which
// certificate it actually loaded: the panel may not be able to reach the
// node's port, and for the file / ACME modes it never sees the certificate.
type Info struct {
	// Mode is how the certificate was obtained: file, content, http, dns, self.
	Mode string `json:"mode"`
	// NotBefore / NotAfter are unix seconds.
	NotBefore int64 `json:"not_before"`
	NotAfter  int64 `json:"not_after"`
	// Names are the DNS names the certificate covers (at most 8).
	Names []string `json:"names,omitempty"`
	// Issuer is the issuer's common name ("" for a bare self-signed one).
	Issuer string `json:"issuer,omitempty"`
	// Fingerprint is the SHA-256 of the leaf certificate, hex, first 16
	// characters: enough to tell "it was renewed" from "still the old one".
	Fingerprint string `json:"fp"`
}

// Info returns the leaf certificate's details, or nil when the node serves no
// certificate (TLS off, or nothing loaded yet) or it cannot be parsed.
func (m *Manager) Info() *Info {
	mat := m.mat.Load()
	if mat == nil || len(mat.certPEM) == 0 {
		return nil
	}
	return parseInfo(mat.certPEM, m.resolveMode())
}

func parseInfo(certPEM []byte, mode string) *Info {
	// The leaf is the first certificate in the chain.
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	names := leaf.DNSNames
	if len(names) > 8 {
		names = names[:8]
	}
	sum := sha256.Sum256(leaf.Raw)
	return &Info{
		Mode:        mode,
		NotBefore:   leaf.NotBefore.Unix(),
		NotAfter:    leaf.NotAfter.Unix(),
		Names:       names,
		Issuer:      leaf.Issuer.CommonName,
		Fingerprint: hex.EncodeToString(sum[:])[:16],
	}
}

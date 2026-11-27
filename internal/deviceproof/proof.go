// Package deviceproof implements the "handshake device proof" (握手设备证明):
// every connection must show, right after the TLS handshake and before the
// proxy protocol, that the peer holds the device private key registered for
// its session. A copied client config contains neither key, so it cannot
// connect.
//
// Two keys are involved so the hardware key is not touched per connection:
//
//   - device key (ECDSA P-256, in the Secure Enclave / TPM / Keystore) signs
//     a short-lived connection certificate for an ephemeral key;
//   - ephemeral key (Ed25519, in memory only) signs each handshake, bound to
//     this TLS session through the TLS exporter.
//
// Wire format, sent by the client as the first bytes inside TLS:
//
//	"LBDP1" | u16 certLen | cert | u64 ts | nonce[16] | sig[64]
//
//	cert = "LBDC1." + b64url(JSON{sid,dkid,epk,iat,exp}) + "." + b64url(sigDevice)
//	sigDevice = ECDSA-SHA256( "LBDC1." + b64url(JSON) )            (ASN.1 DER)
//	sig       = Ed25519( "lbdp-v1\n" + nodeID + "\n" + ts + "\n" +
//	                     hex(nonce) + "\n" + hex(tlsExporter) )
package deviceproof

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// Magic opens every preamble.
	Magic = "LBDP1"
	// CertPrefix opens every connection certificate.
	CertPrefix = "LBDC1"
	// ExporterLabel is the RFC 9266 channel-binding exporter label.
	ExporterLabel = "EXPORTER-Channel-Binding"
	// ExporterLen is how many exporter bytes are bound into the signature.
	ExporterLen = 32

	nonceLen   = 16
	maxCertLen = 2048
	tailLen    = 8 + nonceLen + ed25519.SignatureSize
)

var b64 = base64.RawURLEncoding

// CertClaims is the signed body of a connection certificate.
type CertClaims struct {
	SID  string `json:"sid"`  // session id
	DKID string `json:"dkid"` // device public key fingerprint
	EPK  string `json:"epk"`  // ephemeral Ed25519 public key, base64url
	IAT  int64  `json:"iat"`
	EXP  int64  `json:"exp"`
}

// DeviceKeyID is the fingerprint of a device public key: base64url of the
// SHA-256 of its SubjectPublicKeyInfo DER encoding.
func DeviceKeyID(pub *ecdsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return b64.EncodeToString(sum[:]), nil
}

// parsedCert is a certificate split into its parts, signature not yet checked.
type parsedCert struct {
	claims  CertClaims
	signed  []byte // the bytes the device key signed
	sig     []byte
	ephemPK ed25519.PublicKey
}

func parseCert(cert string) (*parsedCert, error) {
	parts := strings.Split(cert, ".")
	if len(parts) != 3 || parts[0] != CertPrefix {
		return nil, errors.New("malformed certificate")
	}
	body, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("certificate body: %w", err)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("certificate signature: %w", err)
	}
	var claims CertClaims
	if err := json.Unmarshal(body, &claims); err != nil {
		return nil, fmt.Errorf("certificate claims: %w", err)
	}
	epk, err := b64.DecodeString(claims.EPK)
	if err != nil || len(epk) != ed25519.PublicKeySize {
		return nil, errors.New("certificate ephemeral key")
	}
	return &parsedCert{
		claims:  claims,
		signed:  []byte(parts[0] + "." + parts[1]),
		sig:     sig,
		ephemPK: ed25519.PublicKey(epk),
	}, nil
}

// handshakeMessage is what the ephemeral key signs for one connection.
func handshakeMessage(nodeID string, ts uint64, nonce, exporter []byte) []byte {
	return []byte("lbdp-v1\n" + nodeID + "\n" + strconv.FormatUint(ts, 10) + "\n" +
		hex.EncodeToString(nonce) + "\n" + hex.EncodeToString(exporter))
}

func encodePreamble(cert string, ts uint64, nonce, sig []byte) []byte {
	out := make([]byte, 0, len(Magic)+2+len(cert)+tailLen)
	out = append(out, Magic...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(cert)))
	out = append(out, cert...)
	out = binary.BigEndian.AppendUint64(out, ts)
	out = append(out, nonce...)
	out = append(out, sig...)
	return out
}

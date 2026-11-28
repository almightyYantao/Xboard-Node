package deviceproof

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
)

// This file is the client half. The node only uses it in tests; it is kept
// here as the reference for the client kernel (mihomo fork) implementation.

// IssueCert has the device key sign a connection certificate for ephemPub.
// device is a crypto.Signer so a hardware-backed key works unchanged.
func IssueCert(device crypto.Signer, dkid, sid string, ephemPub ed25519.PublicKey, now time.Time, ttl time.Duration) (string, error) {
	body, err := json.Marshal(CertClaims{
		SID:  sid,
		DKID: dkid,
		EPK:  b64.EncodeToString(ephemPub),
		IAT:  now.Unix(),
		EXP:  now.Add(ttl).Unix(),
	})
	if err != nil {
		return "", err
	}
	signed := CertPrefix + "." + b64.EncodeToString(body)
	digest := sha256.Sum256([]byte(signed))
	sig, err := device.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return "", err
	}
	return signed + "." + b64.EncodeToString(sig), nil
}

// BuildPreamble signs one handshake with the ephemeral key. exporter is the
// TLS exporter value of the connection the preamble will be sent on.
func BuildPreamble(cert string, ephem ed25519.PrivateKey, nodeID string, exporter []byte, now time.Time) ([]byte, error) {
	if len(cert) > maxCertLen {
		return nil, errors.New("certificate too long")
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ts := uint64(now.Unix())
	sig := ed25519.Sign(ephem, handshakeMessage(nodeID, ts, nonce, exporter))
	return encodePreamble(cert, ts, nonce, sig), nil
}

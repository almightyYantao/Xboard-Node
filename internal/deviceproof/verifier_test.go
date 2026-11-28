package deviceproof

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"
)

const testNodeID = "node-7"

// fixture is one registered device plus a TLS server that runs the verifier
// on every accepted connection and then echoes whatever follows.
type fixture struct {
	t         *testing.T
	device    *ecdsa.PrivateKey
	dkid      string
	verifier  *Verifier
	failures  chan Failure
	addr      string
	clientTLS *tls.Config
}

func newFixture(t *testing.T, mode Mode) *fixture {
	t.Helper()
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dkid, err := DeviceKeyID(&device.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, device: device, dkid: dkid, failures: make(chan Failure, 16)}
	f.verifier = NewVerifier(mode, testNodeID, func(sid string) (*ecdsa.PublicKey, bool) {
		if sid == "sess-1" {
			return &device.PublicKey, true
		}
		return nil, false
	}, func(fl Failure) { f.failures <- fl })

	serverCert, pool := selfSigned(t)
	f.clientTLS = &tls.Config{RootCAs: pool, ServerName: "node.test"}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{serverCert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(tc *tls.Conn) {
				defer tc.Close()
				if err := tc.Handshake(); err != nil {
					return
				}
				next, err := f.verifier.AfterServerHandshake(context.Background(), tc)
				if err != nil {
					return
				}
				// Close what the hook returned, as sing-box does: it may be
				// a wrapper with its own bookkeeping.
				defer next.Close()
				io.Copy(next, next)
			}(c.(*tls.Conn))
		}
	}()
	return f
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "node.test"},
		DNSNames:     []string{"node.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

func (f *fixture) dial() *tls.Conn {
	f.t.Helper()
	c, err := tls.Dial("tcp", f.addr, f.clientTLS)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { c.Close() })
	return c
}

// preambleFor builds a valid preamble for conn, signed by signer for sid.
func (f *fixture) preambleFor(conn *tls.Conn, signer *ecdsa.PrivateKey, sid string, certAge, certTTL time.Duration) []byte {
	f.t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.t.Fatal(err)
	}
	cert, err := IssueCert(signer, f.dkid, sid, pub, time.Now().Add(-certAge), certTTL)
	if err != nil {
		f.t.Fatal(err)
	}
	state := conn.ConnectionState()
	exporter, err := state.ExportKeyingMaterial(ExporterLabel, nil, ExporterLen)
	if err != nil {
		f.t.Fatal(err)
	}
	p, err := BuildPreamble(cert, priv, testNodeID, exporter, time.Now())
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

// echoes reports whether the server accepted the connection and echoed data.
func echoes(conn *tls.Conn, first []byte) bool {
	payload := []byte("hello-through-the-tunnel")
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(append(first, payload...)); err != nil {
		return false
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return false
	}
	return string(got) == string(payload)
}

func (f *fixture) wantFailure(step string) {
	f.t.Helper()
	select {
	case fl := <-f.failures:
		if fl.Step != step {
			f.t.Fatalf("failure step = %q (%v), want %q", fl.Step, fl.Err, step)
		}
		if fl.Source == "" {
			f.t.Fatal("failure has no source address")
		}
	case <-time.After(3 * time.Second):
		f.t.Fatalf("no failure reported, want %q", step)
	}
}

func (f *fixture) wantNoFailure() {
	f.t.Helper()
	select {
	case fl := <-f.failures:
		f.t.Fatalf("unexpected failure %q: %v", fl.Step, fl.Err)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestValidProofIsAccepted(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	c := f.dial()
	if !echoes(c, f.preambleFor(c, f.device, "sess-1", 0, 10*time.Minute)) {
		t.Fatal("valid proof was rejected")
	}
	f.wantNoFailure()
}

// The stolen-config case: the attacker has every file but neither key, so the
// best they can do is speak the proxy protocol directly.
func TestNoProofIsRejectedWhenEnforcing(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	c := f.dial()
	if echoes(c, nil) {
		t.Fatal("connection without proof was accepted")
	}
	f.wantFailure(StepMissing)
}

func TestNoProofPassesInReportModeWithBytesIntact(t *testing.T) {
	f := newFixture(t, ModeReport)
	c := f.dial()
	if !echoes(c, nil) {
		t.Fatal("report mode dropped or corrupted an old client's data")
	}
	f.wantFailure(StepMissing)
}

func TestExpiredCertIsRejected(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	c := f.dial()
	if echoes(c, f.preambleFor(c, f.device, "sess-1", 20*time.Minute, 10*time.Minute)) {
		t.Fatal("expired certificate was accepted")
	}
	f.wantFailure(StepExpired)
}

func TestWrongDeviceKeyIsRejected(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := f.dial()
	if echoes(c, f.preambleFor(c, other, "sess-1", 0, 10*time.Minute)) {
		t.Fatal("certificate signed by another device was accepted")
	}
	f.wantFailure(StepDevice)
}

func TestUnknownSessionIsRejected(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	c := f.dial()
	if echoes(c, f.preambleFor(c, f.device, "sess-gone", 0, 10*time.Minute)) {
		t.Fatal("proof for an unregistered session was accepted")
	}
	f.wantFailure(StepDevice)
}

// A captured preamble replayed on a different TLS connection must fail: the
// exporter value differs per connection.
func TestProofMovedToAnotherConnectionIsRejected(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	first := f.dial()
	captured := f.preambleFor(first, f.device, "sess-1", 0, 10*time.Minute)
	second := f.dial()
	if echoes(second, captured) {
		t.Fatal("preamble from another connection was accepted")
	}
	f.wantFailure(StepBinding)
}

func TestNonceReuseIsRejected(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	var nonce [nonceLen]byte
	now := time.Now()
	if !f.verifier.rememberNonce(nonce, now.Unix(), now) {
		t.Fatal("fresh nonce refused")
	}
	if f.verifier.rememberNonce(nonce, now.Unix(), now) {
		t.Fatal("reused nonce accepted")
	}
}

func TestOffModeDoesNotTouchTheConnection(t *testing.T) {
	f := newFixture(t, ModeOff)
	c := f.dial()
	if !echoes(c, nil) {
		t.Fatal("off mode interfered with the connection")
	}
	f.wantNoFailure()
}

var _ net.Conn = (*replayConn)(nil)

// Exempt users (third-party-client allowlist) can only be told apart after
// the proxy protocol has authenticated them, so enforce mode has to let a
// connection without a proof through and remember it for the caller.
func TestEnforceWithDeferMissingLetsNoProofThroughAndRemembersIt(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	f.verifier.SetDeferMissing(true)
	c := f.dial()
	if !echoes(c, nil) {
		t.Fatal("deferred connection was dropped or its first bytes were lost")
	}
	peer := c.LocalAddr().(*net.TCPAddr).AddrPort()
	if !f.verifier.Unproven(peer) {
		t.Fatal("a connection without a proof was let through but not remembered")
	}
	// Nothing is reported here: the caller reports it with the user's name.
	f.wantNoFailure()

	c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for f.verifier.Unproven(peer) {
		if time.Now().After(deadline) {
			t.Fatal("a closed connection is still remembered; the table would grow forever")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProvenConnectionIsNotRememberedAsUnproven(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	f.verifier.SetDeferMissing(true)
	c := f.dial()
	if !echoes(c, f.preambleFor(c, f.device, "sess-1", 0, 10*time.Minute)) {
		t.Fatal("valid proof was rejected")
	}
	if f.verifier.Unproven(c.LocalAddr().(*net.TCPAddr).AddrPort()) {
		t.Fatal("a connection with a valid proof is marked as unproven")
	}
}

// A bad proof is not "no proof": deferring is for clients that cannot send
// one, not a way around a failed check.
func TestDeferMissingDoesNotExcuseABadProof(t *testing.T) {
	f := newFixture(t, ModeEnforce)
	f.verifier.SetDeferMissing(true)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := f.dial()
	if echoes(c, f.preambleFor(c, other, "sess-1", 0, 10*time.Minute)) {
		t.Fatal("a proof signed by the wrong device was accepted")
	}
	f.wantFailure(StepDevice)
}

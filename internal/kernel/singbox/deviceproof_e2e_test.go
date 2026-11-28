package singbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/deviceproof"
	"github.com/cedar2025/xboard-node/internal/model"
)

// These tests run a real sing-box instance with a Trojan-over-TLS inbound,
// built the same way the node builds it (boxContext + withDeviceProof), and
// connect to it as a client would.

const (
	e2ePassword = "e2e-test-password"
	e2eNodeID   = "node-e2e"
	e2eSession  = "sess-e2e"
)

// e2eProtocol is the inbound the e2e node runs. Trojan by default because the
// tests speak it by hand; the chain harness switches to anytls, which is what
// production nodes run, and lets a real client binary do the talking.
var e2eProtocol = "trojan"

// e2ePortOverride pins the listen port; the chain harness sets it so an
// external client binary can be pointed at the node.
var e2ePortOverride int

type e2eNode struct {
	box    *SingBox
	pubB64 string
	addr   string
	device *ecdsa.PrivateKey
	dkid   string
	echo   *net.TCPAddr
}

func startE2ENode(t testing.TB, mode string) *e2eNode {
	t.Helper()
	dir := t.TempDir()

	// The device registered for the session, written the way config expects.
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&device.PublicKey)
	devicesFile := filepath.Join(dir, "devices.json")
	devicesJSON, _ := json.Marshal(map[string]string{e2eSession: base64.StdEncoding.EncodeToString(spki)})
	if err := os.WriteFile(devicesFile, devicesJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	dkid, _ := deviceproof.DeviceKeyID(&device.PublicKey)

	certFile, keyFile := writeServerCert(t, dir)
	port := e2ePortOverride
	if port == 0 {
		port = freePort(t)
	}

	// mode "panel" = nothing in the node's own config; the test drives the
	// setting the way the panel would, through sync.
	var local config.DeviceProofConfig
	if mode != "panel" {
		local = config.DeviceProofConfig{Mode: mode, NodeID: e2eNodeID, DevicesFile: devicesFile}
	}
	s := New(config.KernelConfig{DeviceProof: local})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = s.withDeviceProof(boxContext(ctx))

	raw := fmt.Sprintf(`{
	  "log": {"disabled": true},
	  "inbounds": [{
	    "type": %q, "tag": "in", "listen": "127.0.0.1", "listen_port": %d,
	    "users": [{"name": "u", "password": %q}],
	    "tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
	  }],
	  "outbounds": [{"type": "direct", "tag": "direct"}]
	}`, e2eProtocol, port, e2ePassword, certFile, keyFile)
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, []byte(raw))
	if err != nil {
		t.Fatalf("parse options: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}
	if err := instance.Start(); err != nil {
		t.Fatalf("box start: %v", err)
	}
	t.Cleanup(func() { instance.Close() })

	return &e2eNode{
		box:    s,
		pubB64: base64.StdEncoding.EncodeToString(spki),
		addr:   fmt.Sprintf("127.0.0.1:%d", port),
		device: device,
		dkid:   dkid,
		echo:   startEcho(t),
	}
}

// connect opens a TLS connection, optionally sends a device proof, then sends
// a Trojan request for the echo server. It reports whether data came back.
func (n *e2eNode) connect(t *testing.T, proof func(*tls.Conn) []byte) bool {
	t.Helper()
	conn, err := tls.Dial("tcp", n.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	var out []byte
	if proof != nil {
		out = append(out, proof(conn)...)
	}
	out = append(out, trojanRequest(e2ePassword, n.echo)...)
	payload := []byte("data through the tunnel")
	out = append(out, payload...)
	if _, err := conn.Write(out); err != nil {
		return false
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return false
	}
	return string(got) == string(payload)
}

func (n *e2eNode) validProof(t testing.TB) func(*tls.Conn) []byte {
	return func(conn *tls.Conn) []byte {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		cert, err := deviceproof.IssueCert(n.device, n.dkid, e2eSession, pub, time.Now(), 10*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		state := conn.ConnectionState()
		exporter, err := state.ExportKeyingMaterial(deviceproof.ExporterLabel, nil, deviceproof.ExporterLen)
		if err != nil {
			t.Fatal(err)
		}
		p, err := deviceproof.BuildPreamble(cert, priv, e2eNodeID, exporter, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
}

// The baseline: with the feature off, the config file alone is enough. This
// is today's behaviour and the reason the feature exists.
func TestE2E_OffMode_CredentialAloneConnects(t *testing.T) {
	n := startE2ENode(t, "off")
	if !n.connect(t, nil) {
		t.Fatal("baseline broken: a correct Trojan credential could not connect with device proof off")
	}
}

// The stolen-config case: correct credential, no device key.
func TestE2E_Enforce_CredentialAloneIsRejected(t *testing.T) {
	n := startE2ENode(t, "enforce")
	if n.connect(t, nil) {
		t.Fatal("a connection with the right credential but no device proof got through")
	}
}

func TestE2E_Enforce_ValidProofConnects(t *testing.T) {
	n := startE2ENode(t, "enforce")
	if !n.connect(t, n.validProof(t)) {
		t.Fatal("a connection with a valid device proof was rejected")
	}
}

// A proof captured from one connection and replayed on another.
func TestE2E_Enforce_ProofFromAnotherConnectionIsRejected(t *testing.T) {
	n := startE2ENode(t, "enforce")
	var captured []byte
	if !n.connect(t, func(c *tls.Conn) []byte {
		captured = n.validProof(t)(c)
		return captured
	}) {
		t.Fatal("setup: the original connection should have been accepted")
	}
	if n.connect(t, func(*tls.Conn) []byte { return captured }) {
		t.Fatal("a proof replayed on a different TLS connection got through")
	}
}

// Report mode must not break clients that have not been upgraded yet.
func TestE2E_Report_OldClientStillConnects(t *testing.T) {
	n := startE2ENode(t, "report")
	if !n.connect(t, nil) {
		t.Fatal("report mode broke a client that sends no device proof")
	}
}

func trojanRequest(password string, dst *net.TCPAddr) []byte {
	sum := sha256.Sum224([]byte(password))
	req := []byte(hex.EncodeToString(sum[:]))
	req = append(req, '\r', '\n', 0x01, 0x01)
	req = append(req, dst.IP.To4()...)
	req = binary.BigEndian.AppendUint16(req, uint16(dst.Port))
	return append(req, '\r', '\n')
}

func startEcho(t testing.TB) *net.TCPAddr {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr)
}

func freePort(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func writeServerCert(t testing.TB, dir string) (certFile, keyFile string) {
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
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certFile, keyFile
}

// panelState is what the panel would send: the node's mode, and one user
// whose session has (or has not) an enrolled device key.
func (n *e2eNode) panelState(mode string, enrolled bool) (*model.NodeSpec, []model.UserSpec) {
	nc := &model.NodeSpec{}
	if mode != "off" {
		nc.DeviceProof = &model.DeviceProofSpec{Mode: mode, NodeID: e2eNodeID}
	}
	user := model.UserSpec{ID: 1, UUID: e2ePassword}
	if enrolled {
		user.DeviceProofs = []model.DeviceProofKey{{SID: e2eSession, PubKey: n.pubB64}}
	}
	return nc, []model.UserSpec{user}
}

// The whole point of driving this from the panel: switch a running node to
// enforce, and take one session away again, without restarting the kernel.
func TestE2E_PanelDriven_ModeAndSessionsFollowThePanel(t *testing.T) {
	n := startE2ENode(t, "panel")

	if !n.connect(t, nil) {
		t.Fatal("before the panel says anything, a plain credential must still connect")
	}

	n.box.deviceProof.sync(n.panelState("enforce", true))
	if n.connect(t, nil) {
		t.Fatal("after the panel switched to enforce, a credential without a proof got through")
	}
	if !n.connect(t, n.validProof(t)) {
		t.Fatal("the enrolled device was rejected after the panel switched to enforce")
	}

	// The user logs out (or the device is banned): the panel stops sending
	// that session's key.
	n.box.deviceProof.sync(n.panelState("enforce", false))
	if n.connect(t, n.validProof(t)) {
		t.Fatal("a session the panel no longer lists still got through")
	}

	n.box.deviceProof.sync(n.panelState("off", false))
	if !n.connect(t, nil) {
		t.Fatal("switching back to off did not restore plain connections")
	}
}

func TestDeviceProofSync_UnknownModeKeepsTheCurrentOne(t *testing.T) {
	d := newDeviceProof(config.DeviceProofConfig{})
	d.sync(&model.NodeSpec{DeviceProof: &model.DeviceProofSpec{Mode: "enforce", NodeID: "n"}}, nil)

	d.sync(&model.NodeSpec{DeviceProof: &model.DeviceProofSpec{Mode: "strict", NodeID: "n"}}, nil)

	if got := d.verifier.Mode(); got != deviceproof.ModeEnforce {
		t.Fatalf("mode = %q after an unknown mode from the panel, want it to stay enforce", got)
	}
}

func TestDeviceProofSync_BadKeyOnlyDropsThatSession(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	d := newDeviceProof(config.DeviceProofConfig{})

	d.sync(&model.NodeSpec{DeviceProof: &model.DeviceProofSpec{Mode: "enforce"}}, []model.UserSpec{{
		ID: 1,
		DeviceProofs: []model.DeviceProofKey{
			{SID: "bad", PubKey: "not base64 at all"},
			{SID: "good", PubKey: base64.StdEncoding.EncodeToString(spki)},
		},
	}})

	keys := *d.keys.Load()
	if _, ok := keys["good"]; !ok {
		t.Fatal("a bad entry took a valid session down with it")
	}
	if _, ok := keys["bad"]; ok {
		t.Fatal("an unparseable key was accepted")
	}
}

func TestDeviceProofSync_LocalConfigOverridesThePanel(t *testing.T) {
	d := newDeviceProof(config.DeviceProofConfig{Mode: "enforce", NodeID: "local", DevicesFile: "/nonexistent"})

	d.sync(&model.NodeSpec{}, nil) // the panel says "off"

	if got := d.verifier.Mode(); got != deviceproof.ModeEnforce {
		t.Fatalf("mode = %q, want the node's own config (enforce) to win", got)
	}
}

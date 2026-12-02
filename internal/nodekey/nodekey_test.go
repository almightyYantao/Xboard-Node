package nodekey

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// The panel rebuilds this string from the headers and verifies it with the
// enrolled public key. Field order, separators and encodings are the wire
// contract; this pins them from the node's side (the panel's own tests pin
// the other).
func TestSignedRequestVerifiesTheWayThePanelDoes(t *testing.T) {
	key, _ := Generate()
	key.MachineID = 7
	h := http.Header{}
	body := []byte(`{"metrics":{}}`)
	path := "/users/api/v2/server/report?machine_id=7"
	if err := key.Sign(h, "post", path, body); err != nil {
		t.Fatal(err)
	}
	if h.Get("X-LB-Node-Id") != "7" || h.Get("X-LB-Node-Path") != path {
		t.Fatalf("headers: %v", h)
	}
	sum := sha256.Sum256(body)
	msg := "lbnode-v1\nPOST\n" + path + "\n" + h.Get("X-LB-Node-Ts") + "\n" +
		h.Get("X-LB-Node-Nonce") + "\n" + hex.EncodeToString(sum[:])
	sig, err := base64.RawURLEncoding.DecodeString(h.Get("X-LB-Node-Sig"))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(key.PublicKey())
	if !ed25519.Verify(pub, []byte(msg), sig) {
		t.Fatal("signature does not verify over the documented input")
	}
	// A different body must not verify: the hash is part of what is signed.
	other := sha256.Sum256([]byte(`{"metrics":{"x":1}}`))
	tampered := msg[:len(msg)-64] + hex.EncodeToString(other[:])
	if ed25519.Verify(pub, []byte(tampered), sig) {
		t.Fatal("signature verified for a different body")
	}
}

func TestEveryRequestGetsItsOwnNonce(t *testing.T) {
	key, _ := Generate()
	key.MachineID = 1
	a, b := http.Header{}, http.Header{}
	_ = key.Sign(a, "GET", "/x", nil)
	_ = key.Sign(b, "GET", "/x", nil)
	if a.Get("X-LB-Node-Nonce") == b.Get("X-LB-Node-Nonce") {
		t.Fatal("two requests share a nonce; the second would be refused as a replay")
	}
}

func TestAKeyThatWasNeverEnrolledDoesNotSign(t *testing.T) {
	key, _ := Generate()
	if err := key.Sign(http.Header{}, "GET", "/x", nil); err == nil {
		t.Fatal("signed without a machine id")
	}
}

func TestSaveAndLoadKeepTheKeyPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "node.key")
	key, _ := Generate()
	key.MachineID = 42
	if err := key.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode is %o, want 600", info.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.MachineID != 42 || got.PublicKey() != key.PublicKey() || got.Fingerprint() != key.Fingerprint() {
		t.Fatal("the loaded key is not the one that was saved")
	}
}

func TestSourcePicksUpAKeyEnrolledLater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.key")
	src := NewSource(path)
	if src.Key() != nil {
		t.Fatal("a key appeared from nowhere")
	}
	key, _ := Generate()
	key.MachineID = 3
	if err := key.Save(path); err != nil {
		t.Fatal(err)
	}
	// Within the look interval nothing changes; once it has passed, the
	// running node finds the file without a restart.
	if src.Key() != nil {
		t.Fatal("the file was re-read on every request")
	}
	src.mu.Lock()
	src.lastLook = src.lastLook.Add(-2 * lookEvery)
	src.mu.Unlock()
	if got := src.Key(); got == nil || got.MachineID != 3 {
		t.Fatal("the key enrolled while running was not picked up")
	}
}

func TestADamagedKeyFileIsNotUsed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.key")
	if err := os.WriteFile(path, []byte(`{"machine_id":1,"key":"not a key"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("a damaged key file loaded")
	}
	if NewSource(path).Key() != nil {
		t.Fatal("a damaged key file produced a signer")
	}
}

func TestNilSourceIsSafe(t *testing.T) {
	var s *Source
	if s.Key() != nil {
		t.Fatal("nil source returned a key")
	}
}

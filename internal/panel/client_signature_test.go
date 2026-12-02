package panel

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/nodekey"
)

// seen is one request as the panel received it, after a reverse proxy that
// strips the "/users" prefix.
type seen struct {
	method, path, query string
	header              http.Header
	body                []byte
}

// panelVerifies repeats the panel's check: the signed path must end with the
// path received and carry the same query; the signature must cover method,
// that path, timestamp, nonce and the body's hash.
func panelVerifies(t *testing.T, pub string, r seen) {
	t.Helper()
	signedPath := r.header.Get("X-LB-Node-Path")
	p, q, _ := strings.Cut(signedPath, "?")
	if q != r.query || !strings.HasSuffix(p, r.path) {
		t.Fatalf("signed path %q does not match the request %s?%s", signedPath, r.path, r.query)
	}
	sum := sha256.Sum256(r.body)
	msg := "lbnode-v1\n" + r.method + "\n" + signedPath + "\n" + r.header.Get("X-LB-Node-Ts") + "\n" +
		r.header.Get("X-LB-Node-Nonce") + "\n" + hex.EncodeToString(sum[:])
	sig, err := base64.RawURLEncoding.DecodeString(r.header.Get("X-LB-Node-Sig"))
	if err != nil {
		t.Fatalf("signature encoding: %v", err)
	}
	key, _ := base64.StdEncoding.DecodeString(pub)
	if !ed25519.Verify(key, []byte(msg), sig) {
		t.Fatalf("%s %s: signature does not verify", r.method, r.path)
	}
}

func signingPanel(t *testing.T) (*httptest.Server, *[]seen) {
	t.Helper()
	var mu sync.Mutex
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, seen{
			method: r.Method,
			// What the panel sees behind a proxy that strips the prefix.
			path:   strings.TrimPrefix(r.URL.Path, "/users"),
			query:  r.URL.RawQuery,
			header: r.Header.Clone(),
			body:   body,
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[]}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

func TestEnrolledClientSignsEveryRequest(t *testing.T) {
	srv, got := signingPanel(t)
	keyFile := filepath.Join(t.TempDir(), "node.key")
	key, _ := nodekey.Generate()
	key.MachineID = 5
	if err := key.Save(keyFile); err != nil {
		t.Fatal(err)
	}

	c := NewClient(config.PanelConfig{
		URL: srv.URL + "/users", Token: "machine-token", MachineID: 5, NodeKeyFile: keyFile,
	}).ForNode(11)

	if _, err := c.GetUsers(); err != nil {
		t.Fatalf("GET: %v", err)
	}
	if err := c.PushTraffic(map[int][2]int64{1: {10, 20}}); err != nil {
		t.Fatalf("POST: %v", err)
	}
	if len(*got) != 2 {
		t.Fatalf("panel saw %d requests, want 2", len(*got))
	}
	for _, r := range *got {
		if r.header.Get("X-LB-Node-Id") != "5" {
			t.Fatalf("%s %s: machine id header %q", r.method, r.path, r.header.Get("X-LB-Node-Id"))
		}
		panelVerifies(t, key.PublicKey(), r)
		// The token still goes along; the panel decides when to stop taking it.
		if r.header.Get("Authorization") != "Bearer machine-token" {
			t.Fatalf("%s %s: token missing", r.method, r.path)
		}
	}
	if (*got)[0].header.Get("X-LB-Node-Nonce") == (*got)[1].header.Get("X-LB-Node-Nonce") {
		t.Fatal("two requests share a nonce")
	}
}

func TestUnenrolledClientSendsNoSignature(t *testing.T) {
	srv, got := signingPanel(t)
	c := NewClient(config.PanelConfig{
		URL: srv.URL, Token: "machine-token", MachineID: 5,
		NodeKeyFile: filepath.Join(t.TempDir(), "absent.key"),
	})
	if _, err := c.GetUsers(); err != nil {
		t.Fatal(err)
	}
	if h := (*got)[0].header; h.Get("X-LB-Node-Sig") != "" || h.Get("Authorization") == "" {
		t.Fatalf("an unenrolled node must behave exactly as before, got %v", h)
	}
}

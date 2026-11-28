package singbox

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/deviceproof"
)

// TestChainHarness is not a test: it stands up what an external client
// binary (the mihomo kernel) needs to be measured against, then waits.
//
//	LBDP_CHAIN=<seconds> LBDP_PROTO=anytls go test ./internal/kernel/singbox -run TestChainHarness -timeout 0
//
// It starts:
//   - a node with the device proof off on :24501, one enforcing it on :24502
//     (real sing-box Trojan-over-TLS inbounds, same as the other e2e tests);
//   - an HTTP target on :24600 — GET /dl?mb=N streams N MiB, POST /ul discards
//     the body, GET /ping answers "ok";
//   - a stand-in for the app on :24601 — GET /cert?epk=… returns a connection
//     certificate for that kernel key, signed by the enrolled device key.
func TestChainHarness(t *testing.T) {
	secs, _ := strconv.Atoi(os.Getenv("LBDP_CHAIN"))
	if secs <= 0 {
		t.Skip("set LBDP_CHAIN=<seconds> to run the chain harness")
	}

	// LBDP_PROTO picks the inbound protocol; production nodes are anytls.
	if proto := os.Getenv("LBDP_PROTO"); proto != "" {
		e2eProtocol = proto
		defer func() { e2eProtocol = "trojan" }()
	}

	e2ePortOverride = 24501
	startE2ENode(t, "off")
	e2ePortOverride = 24502
	enforcing := startE2ENode(t, "enforce")
	e2ePortOverride = 0

	mux := http.NewServeMux()
	zeros := make([]byte, 1<<20)
	mux.HandleFunc("/dl", func(w http.ResponseWriter, r *http.Request) {
		mb, _ := strconv.Atoi(r.URL.Query().Get("mb"))
		w.Header().Set("Content-Length", strconv.Itoa(mb<<20))
		for i := 0; i < mb; i++ {
			if _, err := w.Write(zeros); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/ul", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprintf(w, "%d", n)
	})
	mux.HandleFunc("/ping", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	serve(t, "127.0.0.1:24600", mux)

	app := http.NewServeMux()
	app.HandleFunc("/cert", func(w http.ResponseWriter, r *http.Request) {
		epk, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("epk"))
		if err != nil || len(epk) != ed25519.PublicKeySize {
			http.Error(w, "bad epk", http.StatusBadRequest)
			return
		}
		cert, err := deviceproof.IssueCert(enforcing.device, enforcing.dkid, e2eSession,
			ed25519.PublicKey(epk), time.Now(), 10*time.Minute)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		io.WriteString(w, cert)
	})
	serve(t, "127.0.0.1:24601", app)

	if out := os.Getenv("LBDP_CHAIN_INFO"); out != "" {
		os.WriteFile(out, []byte(e2ePassword+"\n"+e2eNodeID+"\n"), 0o600)
	}
	t.Logf("chain harness up for %ds", secs)
	time.Sleep(time.Duration(secs) * time.Second)
}

func serve(t *testing.T, addr string, h http.Handler) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen %s: %v", addr, err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
}

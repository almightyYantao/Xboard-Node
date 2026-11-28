package singbox

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
)

// Two users on one enforcing node, through a real sing-box inbound and the
// real connection tracker: one on the third-party-client allowlist, one not.
// Neither sends a proof.
const (
	exemptUser = "user-on-the-allowlist"
	plainUser  = "user-not-on-the-allowlist"
)

type exemptNode struct {
	*e2eNode
}

func startExemptNode(t *testing.T) *exemptNode {
	t.Helper()
	return startExemptNodeWith(t, "trojan")
}

func startExemptNodeWith(t *testing.T, protocol string) *exemptNode {
	t.Helper()
	dir := t.TempDir()
	certFile, keyFile := writeServerCert(t, dir)
	port := freePort(t)

	s := New(config.KernelConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = s.withDeviceProof(boxContext(ctx))

	// The node names each inbound user after its UUID, and the password is
	// the UUID too; that name is what the tracker gets back as metadata.User.
	raw := fmt.Sprintf(`{
	  "log": {"disabled": true},
	  "inbounds": [{
	    "type": %q, "tag": "in", "listen": "127.0.0.1", "listen_port": %d,
	    "users": [{"name": %q, "password": %q}, {"name": %q, "password": %q}],
	    "tls": {"enabled": true, "certificate_path": %q, "key_path": %q}
	  }],
	  "outbounds": [{"type": "direct", "tag": "direct"}]
	}`, protocol, port, exemptUser, exemptUser, plainUser, plainUser, certFile, keyFile)
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, []byte(raw))
	if err != nil {
		t.Fatalf("parse options: %v", err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("box.New: %v", err)
	}

	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{exemptUser: 1, plainUser: 2})
	tracker.SetProofGate(s.deviceProof.gate)
	service.FromContext[adapter.Router](ctx).AppendTracker(tracker)

	if err := instance.Start(); err != nil {
		t.Fatalf("box start: %v", err)
	}
	t.Cleanup(func() { instance.Close() })

	return &exemptNode{&e2eNode{box: s, addr: fmt.Sprintf("127.0.0.1:%d", port), echo: startEcho(t)}}
}

func (n *exemptNode) sync(mode string, exempt bool) {
	nc := &model.NodeSpec{}
	if mode != "off" {
		nc.DeviceProof = &model.DeviceProofSpec{Mode: mode, NodeID: e2eNodeID}
	}
	n.box.deviceProof.sync(nc, []model.UserSpec{
		{ID: 1, UUID: exemptUser, DeviceProofExempt: exempt},
		{ID: 2, UUID: plainUser},
	})
}

// connectAs speaks Trojan as the given user without any device proof.
func (n *exemptNode) connectAs(t *testing.T, user string) bool {
	t.Helper()
	conn, err := tls.Dial("tcp", n.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := []byte("data through the tunnel")
	if _, err := conn.Write(append(trojanRequest(user, n.echo), payload...)); err != nil {
		return false
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		return false
	}
	return string(got) == string(payload)
}

func TestE2E_Enforce_AllowlistedUserConnectsWithoutProof(t *testing.T) {
	n := startExemptNode(t)
	n.sync("enforce", true)

	if !n.connectAs(t, exemptUser) {
		t.Fatal("a user on the allowlist was rejected for having no device proof")
	}
	// The one that matters: being let past the handshake must not turn into
	// being let in. Same node, same moment, a user who is not on the list.
	if n.connectAs(t, plainUser) {
		t.Fatal("a user NOT on the allowlist got through an enforcing node without a proof")
	}
}

func TestE2E_Enforce_TakenOffTheAllowlistIsRejected(t *testing.T) {
	n := startExemptNode(t)
	n.sync("enforce", true)
	if !n.connectAs(t, exemptUser) {
		t.Fatal("precondition: allowlisted user should connect")
	}
	n.sync("enforce", false)
	if n.connectAs(t, exemptUser) {
		t.Fatal("a user taken off the allowlist still connects without a proof")
	}
}

// Report mode never rejects, whoever it is.
func TestE2E_Report_NobodyIsRejected(t *testing.T) {
	n := startExemptNode(t)
	n.sync("report", true)
	if !n.connectAs(t, exemptUser) || !n.connectAs(t, plainUser) {
		t.Fatal("report mode rejected a connection")
	}
}

// Every connection without a proof is remembered until it closes. If sing-box
// did not close the wrapper the hook handed it, the table would only grow.
func TestE2E_UnprovenTableEmptiesWhenConnectionsClose(t *testing.T) {
	n := startExemptNode(t)
	n.sync("enforce", true)
	for i := 0; i < 20; i++ {
		n.connectAs(t, exemptUser)
		n.connectAs(t, plainUser)
	}
	deadline := time.Now().Add(5 * time.Second)
	for n.box.deviceProof.verifier.UnprovenCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d closed connections are still remembered", n.box.deviceProof.verifier.UnprovenCount())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// connectAnyTLSAs goes through a real AnyTLS client: a second sing-box with a
// local proxy port and an AnyTLS outbound to the node. That is what a
// third-party client is, and it sends no device proof. AnyTLS multiplexes
// streams over one TLS session, so this also checks that the tracker matches
// a stream back to the session it came in on.
func (n *exemptNode) connectAnyTLSAs(t *testing.T, user string) bool {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(n.addr)
	local := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx = boxContext(ctx)
	raw := fmt.Sprintf(`{
	  "log": {"disabled": true},
	  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
	  "outbounds": [{
	    "type": "anytls", "tag": "out", "server": %q, "server_port": %s, "password": %q,
	    "tls": {"enabled": true, "insecure": true}
	  }]
	}`, local, host, portStr, user)
	opts, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, []byte(raw))
	if err != nil {
		t.Fatalf("parse client options: %v", err)
	}
	client, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatalf("client box.New: %v", err)
	}
	if err := client.Start(); err != nil {
		t.Fatalf("client box start: %v", err)
	}
	defer client.Close()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", local), 3*time.Second)
	if err != nil {
		t.Fatalf("dial local proxy: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", n.echo, n.echo)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		return false
	}
	payload := []byte("data through the tunnel")
	if _, err := conn.Write(payload); err != nil {
		return false
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		return false
	}
	return string(got) == string(payload)
}

// AnyTLS is what production runs.
func TestE2E_AnyTLS_Enforce_OnlyAllowlistedUserConnectsWithoutProof(t *testing.T) {
	n := startExemptNodeWith(t, "anytls")
	n.sync("off", false)
	if !n.connectAnyTLSAs(t, plainUser) {
		t.Fatal("precondition: with the proof off, the AnyTLS client must connect")
	}
	n.sync("enforce", true)
	if !n.connectAnyTLSAs(t, exemptUser) {
		t.Fatal("a user on the allowlist was rejected over AnyTLS")
	}
	if n.connectAnyTLSAs(t, plainUser) {
		t.Fatal("a user NOT on the allowlist got through over AnyTLS without a proof")
	}
}

// The panel needs to know who is connecting without a proof before anyone
// switches a node to enforce. Report mode lets them through and counts them,
// by user; the count is handed over once and then starts again.
func TestE2E_Report_CountsWhoConnectedWithoutProof(t *testing.T) {
	n := startExemptNode(t)
	n.sync("report", true)
	for i := 0; i < 3; i++ {
		if !n.connectAs(t, plainUser) {
			t.Fatal("report mode rejected a connection")
		}
	}
	n.connectAs(t, exemptUser)

	got := n.box.DrainDeviceProofUnproven()
	st, ok := got[2]
	if !ok || st.Count != 3 || st.Rejected || st.IP != "127.0.0.1" {
		t.Fatalf("user 2: got %+v (present=%v), want 3 unrejected connections from 127.0.0.1", st, ok)
	}
	// Someone on the allowlist is expected to have no proof; listing them
	// would bury the people who actually need to act.
	if _, listed := got[1]; listed {
		t.Fatal("an allowlisted user was reported as missing a proof")
	}
	if again := n.box.DrainDeviceProofUnproven(); again != nil {
		t.Fatalf("the tally was not reset after being handed over: %+v", again)
	}
}

func TestE2E_Enforce_CountsRejectedUsers(t *testing.T) {
	n := startExemptNode(t)
	n.sync("enforce", true)
	n.connectAs(t, plainUser)
	if st := n.box.DrainDeviceProofUnproven()[2]; st.Count != 1 || !st.Rejected {
		t.Fatalf("got %+v, want one rejected connection", st)
	}
}

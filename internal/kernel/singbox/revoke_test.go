package singbox

import (
	"context"
	"net"
	"testing"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/model"
)

// One user on two devices, each with its own credential, plus another user.
// Each has one open connection.
type revokeFixture struct {
	box                     *SingBox
	deviceA, deviceB, other *testConn
}

func newRevokeFixture(t *testing.T) *revokeFixture {
	t.Helper()
	s := New(config.KernelConfig{})
	s.connTracker = NewConnTracker(0)
	s.connTracker.SetUserMap(map[string]int{"device-a": 1, "device-b": 1, "other": 2})
	f := &revokeFixture{box: s, deviceA: &testConn{}, deviceB: &testConn{}, other: &testConn{}}
	for uuid, c := range map[string]*testConn{"device-a": f.deviceA, "device-b": f.deviceB, "other": f.other} {
		s.connTracker.RoutedConnection(context.Background(), c, testInboundContext(uuid, "1.1.1.1"), nil, nil)
	}
	return f
}

func before() []model.UserSpec {
	return []model.UserSpec{{ID: 1, UUID: "device-a"}, {ID: 1, UUID: "device-b"}, {ID: 2, UUID: "other"}}
}

// Device A signs out. Its credential is gone from the list and the panel
// names it as revoked: its connection is cut, device B's is not.
func TestRevokedCredentialLosesItsConnectionsOnly(t *testing.T) {
	f := newRevokeFixture(t)
	f.box.closeRevokedLocked(before(), []model.UserSpec{
		{ID: 1, UUID: "device-b", RevokedCredentials: []string{"device-a"}},
		{ID: 2, UUID: "other"},
	})
	if !f.deviceA.closed {
		t.Fatal("the connection of a revoked credential was left open")
	}
	if f.deviceB.closed || f.other.closed {
		t.Fatalf("unrelated connections were closed: deviceB=%v other=%v", f.deviceB.closed, f.other.closed)
	}
}

// A credential that only rotated out (the panel does not name it) keeps its
// connections: the client is already using the new one, but a long download
// or an SSH session started earlier still rides on the old one.
func TestRotatedOutCredentialKeepsItsConnections(t *testing.T) {
	f := newRevokeFixture(t)
	f.box.closeRevokedLocked(before(), []model.UserSpec{
		{ID: 1, UUID: "device-a-next"}, {ID: 1, UUID: "device-b"}, {ID: 2, UUID: "other"},
	})
	if f.deviceA.closed || f.deviceB.closed || f.other.closed {
		t.Fatal("a rotation closed connections")
	}
}

// A user with nothing left in the list (disabled, or their last credential
// ran out) loses every connection.
func TestUserWithNoCredentialLeftLosesAllConnections(t *testing.T) {
	f := newRevokeFixture(t)
	f.box.closeRevokedLocked(before(), []model.UserSpec{{ID: 2, UUID: "other"}})
	if !f.deviceA.closed || !f.deviceB.closed {
		t.Fatalf("a removed user still has open connections: deviceA=%v deviceB=%v", f.deviceA.closed, f.deviceB.closed)
	}
	if f.other.closed {
		t.Fatal("another user's connection was closed")
	}
}

// The panel looks for one credential in use from two places at once. The
// node reports, per credential, where its open connections come from.
func TestCredentialSourcesListsWhereEachCredentialIsInUse(t *testing.T) {
	tracker := NewConnTracker(0)
	tracker.SetUserMap(map[string]int{"device-a": 1, "device-b": 1})
	open := func(uuid, ip string) net.Conn {
		return tracker.RoutedConnection(context.Background(), &testConn{}, testInboundContext(uuid, ip), nil, nil)
	}
	open("device-a", "203.0.113.7")
	open("device-a", "203.0.113.7") // a second connection from the same place
	second := open("device-a", "198.51.100.9")
	open("device-b", "203.0.113.7")

	got := tracker.CredentialSources()
	if a := got["device-a"]; len(a) != 2 || a[0] != "198.51.100.9" || a[1] != "203.0.113.7" {
		t.Fatalf("device-a sources = %v, want the two distinct addresses, sorted", a)
	}
	if b := got["device-b"]; len(b) != 1 || b[0] != "203.0.113.7" {
		t.Fatalf("device-b sources = %v", b)
	}

	// Once the connections from the second place are gone, so is the address:
	// this is a snapshot of now, not a history.
	second.Close()
	if a := tracker.CredentialSources()["device-a"]; len(a) != 1 || a[0] != "203.0.113.7" {
		t.Fatalf("after closing, device-a sources = %v, want only the remaining address", a)
	}
}

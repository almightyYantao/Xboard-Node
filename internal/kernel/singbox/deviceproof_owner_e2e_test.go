package singbox

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/deviceproof"
	"github.com/cedar2025/xboard-node/internal/model"
)

// A device proof says "the peer holds the device enrolled for session S".
// The proxy protocol then says "the peer is user U". These tests are about
// the join between the two: user 2, on their own enrolled device, holding a
// copy of user 1's configuration.
const ownerSession = "session-of-user-2"

type ownerNode struct {
	*exemptNode
	device *ecdsa.PrivateKey
	dkid   string
	pubB64 string
}

func startOwnerNode(t *testing.T, mode string) *ownerNode {
	t.Helper()
	device, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&device.PublicKey)
	dkid, _ := deviceproof.DeviceKeyID(&device.PublicKey)
	n := &ownerNode{
		exemptNode: startExemptNode(t),
		device:     device,
		dkid:       dkid,
		pubB64:     base64.StdEncoding.EncodeToString(spki),
	}
	n.syncOwner(mode, false)
	return n
}

// syncOwner: user 2 has an enrolled session; user 1 has none (and may be on
// the third-party-client allowlist).
func (n *ownerNode) syncOwner(mode string, user1Exempt bool) {
	nc := &model.NodeSpec{DeviceProof: &model.DeviceProofSpec{Mode: mode, NodeID: e2eNodeID}}
	n.box.deviceProof.sync(nc, []model.UserSpec{
		{ID: 1, UUID: exemptUser, DeviceProofExempt: user1Exempt},
		{ID: 2, UUID: plainUser, DeviceProofs: []model.DeviceProofKey{{SID: ownerSession, PubKey: n.pubB64}}},
	})
}

// connectWithProofAs sends user 2's (valid) device proof, then authenticates
// to Trojan as the given user.
func (n *ownerNode) connectWithProofAs(t *testing.T, user string) bool {
	t.Helper()
	conn, err := tls.Dial("tcp", n.addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	cert, err := deviceproof.IssueCert(n.device, n.dkid, ownerSession, pub, time.Now(), 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	state := conn.ConnectionState()
	exporter, err := state.ExportKeyingMaterial(deviceproof.ExporterLabel, nil, deviceproof.ExporterLen)
	if err != nil {
		t.Fatal(err)
	}
	out, err := deviceproof.BuildPreamble(cert, priv, e2eNodeID, exporter, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("data through the tunnel")
	out = append(out, trojanRequest(user, n.echo)...)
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

func TestE2E_Enforce_OwnProofWithOwnCredentialsConnects(t *testing.T) {
	n := startOwnerNode(t, "enforce")
	if !n.connectWithProofAs(t, plainUser) {
		t.Fatal("a user with their own proof and their own credentials was rejected")
	}
	if got := n.box.DrainDeviceProofUnproven(); got != nil {
		t.Fatalf("a normal connection was reported: %+v", got)
	}
}

// The gap this closes: any enrolled user could present their own proof and
// then use someone else's copied credentials.
func TestE2E_Enforce_OwnProofWithSomeoneElsesCredentialsIsRejected(t *testing.T) {
	n := startOwnerNode(t, "enforce")
	if n.connectWithProofAs(t, exemptUser) {
		t.Fatal("user 2's device proof was accepted for user 1's credentials")
	}
	st, ok := n.box.DrainDeviceProofUnproven()[1]
	if !ok || st.ProofUser != 2 || !st.Rejected || st.Count != 1 {
		t.Fatalf("user 1: got %+v (present=%v), want one rejected connection carrying user 2's proof", st, ok)
	}
}

// The allowlist is for clients that cannot produce a proof. A connection
// that did produce one — for another user — is not what it excuses.
func TestE2E_Enforce_AllowlistDoesNotExcuseAnotherUsersProof(t *testing.T) {
	n := startOwnerNode(t, "enforce")
	n.syncOwner("enforce", true)
	if !n.connectAs(t, exemptUser) {
		t.Fatal("precondition: the allowlisted user connects without a proof")
	}
	if n.connectWithProofAs(t, exemptUser) {
		t.Fatal("user 2's device proof was accepted for allowlisted user 1's credentials")
	}
}

func TestE2E_Report_MismatchIsLetThroughAndCounted(t *testing.T) {
	n := startOwnerNode(t, "report")
	if !n.connectWithProofAs(t, exemptUser) {
		t.Fatal("report mode rejected a connection")
	}
	st, ok := n.box.DrainDeviceProofUnproven()[1]
	if !ok || st.ProofUser != 2 || st.Rejected {
		t.Fatalf("user 1: got %+v (present=%v), want an unrejected connection carrying user 2's proof", st, ok)
	}
}

// Connections with a verified proof are remembered until they close. If
// sing-box did not close the wrapper the hook handed it, the table would
// only grow — and a later connection from a reused source port could be
// compared against a stale session.
func TestE2E_ProvenTableEmptiesWhenConnectionsClose(t *testing.T) {
	n := startOwnerNode(t, "enforce")
	for i := 0; i < 20; i++ {
		n.connectWithProofAs(t, plainUser)
		n.connectWithProofAs(t, exemptUser)
	}
	v := n.box.deviceProof.verifier
	deadline := time.Now().Add(5 * time.Second)
	for v.ProvenCount() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d closed connections are still remembered", v.ProvenCount())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

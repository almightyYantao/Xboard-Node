package singbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	sbtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing/service"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/deviceproof"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// deviceProofState runs the handshake device proof for one kernel instance.
//
// The verifier is always installed, even when the feature is off: sing-box
// reads the hook from the context the instance was built with, so a node that
// started with the proof off could otherwise never have it turned on without
// a full restart. In off mode the hook returns immediately.
//
// Mode, node id and the session → device key table normally come from the
// panel (node config + user list) and are refreshed by sync. A device_proof
// block in the node's own config file overrides the panel entirely; that is
// for standalone nodes and local testing.
type deviceProofState struct {
	verifier *deviceproof.Verifier
	local    bool
	keys     atomic.Pointer[map[string]*ecdsa.PublicKey]
	// exempt: users the panel allows to connect without a proof.
	exempt atomic.Pointer[map[int]struct{}]
	// owner: session → the user it belongs to, for comparing a verified
	// proof's session with the user the proxy protocol authenticated.
	owner atomic.Pointer[map[string]int]

	warnMu   sync.Mutex
	lastWarn map[int]time.Time // user → last "connected without a proof" log

	// unproven: per user, connections that arrived without a proof since the
	// last report to the panel. This is what tells an operator who would be
	// (or is being) cut off, without reading node logs.
	unprovenMu sync.Mutex
	unproven   map[int]*UnprovenStat
}

// UnprovenStat is one user's connections without a device proof since the
// last report.
type UnprovenStat struct {
	Count    uint64 `json:"n"`
	IP       string `json:"ip"`       // most recent source address
	Rejected bool   `json:"rejected"` // false = report mode, it was let through
	// ProofUser is set when the connection did carry a valid proof, but for
	// a session of this other user: someone on their own enrolled device
	// using this user's credentials. Zero for a connection with no proof.
	ProofUser int `json:"proof_user,omitempty"`
}

// maxUnprovenUsers bounds the table between two reports.
const maxUnprovenUsers = 20_000

func newDeviceProof(cfg config.DeviceProofConfig) *deviceProofState {
	d := &deviceProofState{}
	empty := map[string]*ecdsa.PublicKey{}
	d.keys.Store(&empty)
	noExempt := map[int]struct{}{}
	d.exempt.Store(&noExempt)
	noOwner := map[string]int{}
	d.owner.Store(&noOwner)
	d.lastWarn = make(map[int]time.Time)
	d.verifier = deviceproof.NewVerifier(deviceproof.ModeOff, "",
		func(sid string) (*ecdsa.PublicKey, bool) {
			pub, ok := (*d.keys.Load())[sid]
			return pub, ok
		},
		func(f deviceproof.Failure) {
			nlog.Core().Warn("device proof failed",
				"step", f.Step, "session", f.SID, "source", f.Source, "error", f.Err)
		})

	mode, err := deviceproof.ParseMode(cfg.Mode)
	if err != nil {
		nlog.Core().Error("device proof: invalid mode in node config, ignoring the local block", "error", err)
		return d
	}
	if mode == deviceproof.ModeOff {
		return d
	}

	// Local override. An unreadable devices file fails closed: the verifier
	// still runs with no registered devices, so in enforce mode every
	// connection is rejected rather than silently let through.
	d.local = true
	devices, err := loadDeviceKeys(cfg.DevicesFile)
	if err != nil {
		nlog.Core().Error("device proof: cannot load devices file; no session will pass", "error", err)
		devices = map[string]*ecdsa.PublicKey{}
	}
	d.keys.Store(&devices)
	d.verifier.SetNodeID(cfg.NodeID)
	d.verifier.SetMode(mode)
	nlog.Core().Info("device proof enabled from node config", "mode", string(mode), "sessions", len(devices))
	return d
}

// sync applies what the panel sent. Called whenever the node config or the
// user list changes.
func (d *deviceProofState) sync(nc *model.NodeSpec, users []model.UserSpec) {
	if d == nil || d.local {
		return
	}
	mode, nodeID := deviceproof.ModeOff, ""
	if nc != nil && nc.DeviceProof != nil {
		parsed, err := deviceproof.ParseMode(nc.DeviceProof.Mode)
		if err != nil {
			// Do not guess. Keep whatever was in force: dropping to off would
			// silently disable the check, jumping to enforce could cut
			// everyone off.
			nlog.Core().Error("device proof: panel sent an unknown mode, keeping the current one", "error", err)
			return
		}
		mode, nodeID = parsed, nc.DeviceProof.NodeID
	}

	keys := make(map[string]*ecdsa.PublicKey)
	exempt := make(map[int]struct{})
	owner := make(map[string]int)
	if mode != deviceproof.ModeOff {
		for _, u := range users {
			if u.DeviceProofExempt {
				exempt[u.ID] = struct{}{}
			}
			for _, k := range u.DeviceProofs {
				pub, err := parseDeviceKey(k.PubKey)
				if err != nil {
					// One bad entry must not take the other sessions down
					// with it; that session simply will not pass.
					nlog.Core().Warn("device proof: skipping unusable device key", "session", k.SID, "error", err)
					continue
				}
				keys[k.SID] = pub
				owner[k.SID] = u.ID
			}
		}
	}

	// Keys first, then node id, then mode: when the proof is being switched
	// on, the table is already in place by the time connections are checked.
	d.keys.Store(&keys)
	d.exempt.Store(&exempt)
	d.owner.Store(&owner)
	// With nobody exempt, a connection without a proof is rejected at the
	// handshake, before the proxy protocol reads a byte. With exempt users
	// it has to get as far as authentication to learn whose it is; gate
	// rejects the rest there.
	d.verifier.SetDeferMissing(len(exempt) > 0)
	d.verifier.SetNodeID(nodeID)
	if d.verifier.Mode() != mode {
		nlog.Core().Info("device proof mode changed", "mode", string(mode), "sessions", len(keys), "exempt_users", len(exempt))
	}
	d.verifier.SetMode(mode)
}

// gate is asked for every routed connection, once the proxy protocol has
// identified the user. It reports whether the connection must be closed:
//
//   - it arrived without a device proof and the user is not on the allowlist;
//   - or its proof was for a session of a different user. A proof shows the
//     peer holds some enrolled device; without this comparison any enrolled
//     user could present their own proof and then authenticate with someone
//     else's copied credentials. Being on the allowlist does not excuse it:
//     the allowlist is for clients that cannot produce a proof, and this one
//     did.
func (d *deviceProofState) gate(peer netip.AddrPort, userID int) bool {
	if d == nil {
		return false
	}
	mode := d.verifier.Mode()
	if mode == deviceproof.ModeOff {
		return false
	}
	if sid, ok := d.verifier.ProvenSession(peer); ok {
		// A session no longer in the table was signed out after this
		// connection was made; closing its connections is the revocation
		// path's job, not this comparison's.
		owner, known := (*d.owner.Load())[sid]
		if !known || owner == userID {
			return false
		}
		d.warnMismatch(userID, owner, peer, mode)
		d.countUnproven(userID, owner, peer, mode == deviceproof.ModeEnforce)
		return mode == deviceproof.ModeEnforce
	}
	if !d.verifier.Unproven(peer) {
		return false
	}
	if _, ok := (*d.exempt.Load())[userID]; ok {
		return false
	}
	d.warnUnproven(userID, peer, mode)
	d.countUnproven(userID, 0, peer, mode == deviceproof.ModeEnforce)
	return mode == deviceproof.ModeEnforce
}

func (d *deviceProofState) countUnproven(userID, proofUser int, peer netip.AddrPort, rejected bool) {
	d.unprovenMu.Lock()
	defer d.unprovenMu.Unlock()
	if d.unproven == nil {
		d.unproven = make(map[int]*UnprovenStat)
	}
	st := d.unproven[userID]
	if st == nil {
		if len(d.unproven) >= maxUnprovenUsers {
			return
		}
		st = &UnprovenStat{}
		d.unproven[userID] = st
	}
	st.Count++
	st.IP = peer.Addr().Unmap().String()
	st.Rejected = rejected
	// Sticky within a report: a mismatch is the stronger finding, and the
	// same user may also have ordinary proof-less connections in the window.
	if proofUser != 0 {
		st.ProofUser = proofUser
	}
}

// drainUnproven hands over what was counted since the last call and starts
// a fresh tally. Nil when there is nothing to report.
func (d *deviceProofState) drainUnproven() map[int]UnprovenStat {
	if d == nil {
		return nil
	}
	d.unprovenMu.Lock()
	defer d.unprovenMu.Unlock()
	if len(d.unproven) == 0 {
		return nil
	}
	out := make(map[int]UnprovenStat, len(d.unproven))
	for uid, st := range d.unproven {
		out[uid] = *st
	}
	d.unproven = nil
	return out
}

// warnMismatch logs a connection whose proof and credentials belong to
// different users, at most once a minute per authenticated user.
func (d *deviceProofState) warnMismatch(userID, proofUser int, peer netip.AddrPort, mode deviceproof.Mode) {
	if !d.shouldWarn(-userID) {
		return
	}
	nlog.Core().Warn("device proof: proof belongs to a different user than the credentials",
		"user_id", userID, "proof_user_id", proofUser, "source", peer.Addr().String(),
		"rejected", mode == deviceproof.ModeEnforce)
}

// shouldWarn rate-limits per key to one line a minute.
func (d *deviceProofState) shouldWarn(key int) bool {
	now := time.Now()
	d.warnMu.Lock()
	defer d.warnMu.Unlock()
	if last, ok := d.lastWarn[key]; ok && now.Sub(last) < time.Minute {
		return false
	}
	if len(d.lastWarn) > 10_000 {
		d.lastWarn = make(map[int]time.Time)
	}
	d.lastWarn[key] = now
	return true
}

// warnUnproven names the user, which the handshake-time log cannot. In report
// mode this is the list of people who would be cut off by enforce. At most
// one line per user a minute: it fires for every connection they open.
func (d *deviceProofState) warnUnproven(userID int, peer netip.AddrPort, mode deviceproof.Mode) {
	if !d.shouldWarn(userID) {
		return
	}
	nlog.Core().Warn("device proof: user connected without a proof",
		"user_id", userID, "source", peer.Addr().String(),
		"rejected", mode == deviceproof.ModeEnforce)
}

func parseDeviceKey(b64 string) (*ecdsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("not an ECDSA public key")
	}
	return pub, nil
}

// loadDeviceKeys reads the local devices file: {"<sid>": "<base64 SPKI>"}.
func loadDeviceKeys(path string) (map[string]*ecdsa.PublicKey, error) {
	if path == "" {
		return nil, fmt.Errorf("device_proof.devices_file is not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var encoded map[string]string
	if err := json.Unmarshal(raw, &encoded); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	keys := make(map[string]*ecdsa.PublicKey, len(encoded))
	for sid, b64 := range encoded {
		pub, err := parseDeviceKey(b64)
		if err != nil {
			return nil, fmt.Errorf("session %s: %w", sid, err)
		}
		keys[sid] = pub
	}
	return keys, nil
}

// withDeviceProof registers the verifier as sing-box's post-TLS-handshake
// hook, so it runs before any proxy protocol reads from the connection.
func (s *SingBox) withDeviceProof(ctx context.Context) context.Context {
	if s.deviceProof == nil {
		return ctx
	}
	return service.ContextWith[sbtls.ServerHandshakeHook](ctx, s.deviceProof.verifier)
}

package deviceproof

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	aTLS "github.com/sagernet/sing/common/tls"
)

// Mode is the rollout stage.
type Mode string

const (
	ModeOff     Mode = "off"     // do not look at the connection at all
	ModeReport  Mode = "report"  // verify and report failures, never reject
	ModeEnforce Mode = "enforce" // reject connections without a valid proof
)

// ParseMode maps a config string to a Mode; empty means off.
func ParseMode(s string) (Mode, error) {
	switch Mode(s) {
	case "", ModeOff:
		return ModeOff, nil
	case ModeReport:
		return ModeReport, nil
	case ModeEnforce:
		return ModeEnforce, nil
	}
	return ModeOff, fmt.Errorf("unknown device_proof mode %q", s)
}

// Failure steps, reported so the panel can tell an old client from an attack.
const (
	StepMissing  = "missing"  // no preamble at all
	StepFormat   = "format"   // preamble or certificate malformed
	StepDevice   = "device"   // unknown session, wrong device, bad device signature
	StepExpired  = "expired"  // certificate outside its validity window
	StepClock    = "clock"    // handshake timestamp too far from node time
	StepReplay   = "replay"   // nonce already seen
	StepBinding  = "binding"  // handshake signature does not match this TLS session
	StepInternal = "internal" // the node could not complete the check
)

// Failure describes one rejected (or, in report mode, would-be rejected) proof.
type Failure struct {
	Step   string
	SID    string
	Source string
	Err    error
}

// DeviceLookup returns the device public key registered for a session.
type DeviceLookup func(sid string) (*ecdsa.PublicKey, bool)

const (
	readTimeout   = 10 * time.Second
	clockSkew     = 60 * time.Second
	nonceWindow   = 2 * clockSkew
	nonceCapacity = 200_000
)

// Verifier checks handshake device proofs. It implements sing-box's
// tls.ServerHandshakeHook.
type Verifier struct {
	nodeID atomic.Value // string
	lookup DeviceLookup
	onFail func(Failure)
	now    func() time.Time
	mode   atomic.Value // Mode

	mu     sync.Mutex
	nonces map[[nonceLen]byte]int64 // nonce → handshake ts

	// deferMissing: in enforce mode, let a connection without a proof through
	// to the proxy protocol instead of rejecting it at the handshake. Set
	// when some users are exempt: who the connection belongs to is only
	// known after the protocol has authenticated it, so the caller must then
	// ask Unproven and reject everyone who is not exempt.
	deferMissing atomic.Bool

	unprovenMu sync.Mutex
	unproven   map[netip.AddrPort]int // live connections that sent no proof, by peer address
	// proven: live connections whose proof verified, by peer address → the
	// session the proof was for. The proof says "this is session S's
	// device"; the proxy protocol then says "this is user U". Nothing ties
	// the two together at the handshake, so the caller compares them once
	// the user is known (see ProvenSession).
	proven map[netip.AddrPort]provenPeer
}

type provenPeer struct {
	sid string
	n   int
}

// NewVerifier builds a verifier. onFail may be nil.
func NewVerifier(mode Mode, nodeID string, lookup DeviceLookup, onFail func(Failure)) *Verifier {
	v := &Verifier{
		lookup:   lookup,
		onFail:   onFail,
		now:      time.Now,
		nonces:   make(map[[nonceLen]byte]int64),
		unproven: make(map[netip.AddrPort]int),
		proven:   make(map[netip.AddrPort]provenPeer),
	}
	v.mode.Store(mode)
	v.nodeID.Store(nodeID)
	return v
}

// SetNodeID changes the node identifier proofs must be signed for.
func (v *Verifier) SetNodeID(id string) { v.nodeID.Store(id) }

// SetMode switches the rollout stage for new connections.
func (v *Verifier) SetMode(m Mode) { v.mode.Store(m) }

// Mode returns the current rollout stage.
func (v *Verifier) Mode() Mode { return v.mode.Load().(Mode) }

// SetDeferMissing chooses what enforce mode does with a connection that sent
// no proof: false rejects it at the handshake, true lets it through and
// leaves the decision to the caller (see Unproven).
func (v *Verifier) SetDeferMissing(on bool) { v.deferMissing.Store(on) }

// Unproven reports whether a live connection from this peer address was let
// through without a proof. The caller checks it once the proxy protocol has
// identified the user.
func (v *Verifier) Unproven(peer netip.AddrPort) bool {
	v.unprovenMu.Lock()
	defer v.unprovenMu.Unlock()
	return v.unproven[normalizePeer(peer)] > 0
}

func normalizePeer(p netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(p.Addr().Unmap().WithZone(""), p.Port())
}

func peerOf(conn net.Conn) (netip.AddrPort, bool) {
	switch a := conn.RemoteAddr().(type) {
	case *net.TCPAddr:
		if ap := a.AddrPort(); ap.IsValid() {
			return normalizePeer(ap), true
		}
	case nil:
		return netip.AddrPort{}, false
	default:
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			return normalizePeer(ap), true
		}
	}
	return netip.AddrPort{}, false
}

// ProvenSession returns the session a live connection from this peer address
// proved itself as. ok is false when the connection sent no proof, or one
// that did not verify (report mode).
func (v *Verifier) ProvenSession(peer netip.AddrPort) (sid string, ok bool) {
	v.unprovenMu.Lock()
	defer v.unprovenMu.Unlock()
	p, ok := v.proven[normalizePeer(peer)]
	return p.sid, ok
}

// ProvenCount is the number of peer addresses with a verified proof currently
// remembered.
func (v *Verifier) ProvenCount() int {
	v.unprovenMu.Lock()
	defer v.unprovenMu.Unlock()
	return len(v.proven)
}

// UnprovenCount is the number of peer addresses currently remembered.
func (v *Verifier) UnprovenCount() int {
	v.unprovenMu.Lock()
	defer v.unprovenMu.Unlock()
	return len(v.unproven)
}

// AfterServerHandshake is called by sing-box once the TLS handshake is done.
func (v *Verifier) AfterServerHandshake(ctx context.Context, conn aTLS.Conn) (aTLS.Conn, error) {
	mode := v.Mode()
	if mode == ModeOff {
		return conn, nil
	}
	_ = conn.SetReadDeadline(v.now().Add(readTimeout))
	defer conn.SetReadDeadline(time.Time{})

	magic := make([]byte, len(Magic))
	if _, err := io.ReadFull(conn, magic); err != nil {
		// The peer went away before sending anything useful; nothing to pass on.
		return nil, v.fail(conn, Failure{Step: StepMissing, Err: err})
	}
	if string(magic) != Magic {
		missing := Failure{Step: StepMissing, Err: errors.New("no device proof")}
		if mode == ModeEnforce && !v.deferMissing.Load() {
			return nil, v.fail(conn, missing)
		}
		// From here the connection goes on to the proxy protocol without a
		// proof: always in report mode, and in enforce mode when some users
		// are exempt. It is remembered by peer address so that the caller
		// can decide once it knows whose connection this is.
		peer, ok := peerOf(conn)
		if !ok {
			if mode == ModeEnforce {
				// Cannot be matched to a user later, so it could never be
				// rejected: refuse now rather than let it through unchecked.
				return nil, v.fail(conn, Failure{Step: StepInternal, Err: errors.New("peer address unavailable")})
			}
			_ = v.fail(conn, missing)
			return &replayConn{Conn: conn, pending: magic}, nil
		}
		if mode == ModeReport {
			_ = v.fail(conn, missing)
		}
		v.unprovenMu.Lock()
		v.unproven[peer]++
		v.unprovenMu.Unlock()
		// These bytes belong to the proxy protocol, hand them back.
		return &replayConn{Conn: conn, pending: magic, onClose: func() {
			v.unprovenMu.Lock()
			if v.unproven[peer] <= 1 {
				delete(v.unproven, peer)
			} else {
				v.unproven[peer]--
			}
			v.unprovenMu.Unlock()
		}}, nil
	}

	sid, failure := v.verify(conn)
	if failure != nil {
		err := v.fail(conn, *failure)
		if mode == ModeEnforce {
			return nil, err
		}
		// Report mode: carry on. Nothing is remembered for this connection,
		// so there is no session to compare the user against later.
		return conn, nil
	}
	// The preamble was consumed whole; the proxy protocol follows directly.
	peer, ok := peerOf(conn)
	if !ok {
		// Cannot be found again once the user is known. The proof itself
		// was good, so let it through; only the session ↔ user comparison
		// is skipped.
		return conn, nil
	}
	v.unprovenMu.Lock()
	p := v.proven[peer]
	v.proven[peer] = provenPeer{sid: sid, n: p.n + 1}
	v.unprovenMu.Unlock()
	return &provenConn{Conn: conn, onClose: func() {
		v.unprovenMu.Lock()
		if p := v.proven[peer]; p.n <= 1 {
			delete(v.proven, peer)
		} else {
			v.proven[peer] = provenPeer{sid: p.sid, n: p.n - 1}
		}
		v.unprovenMu.Unlock()
	}}, nil
}

func (v *Verifier) fail(conn aTLS.Conn, f Failure) error {
	if addr := conn.RemoteAddr(); addr != nil {
		f.Source = addr.String()
	}
	if v.onFail != nil {
		v.onFail(f)
	}
	return fmt.Errorf("device proof: %s: %w", f.Step, f.Err)
}

// verify reads the rest of the preamble and checks it, returning the session
// the proof is for. It always consumes the full preamble when the framing is
// intact, so report mode can carry on.
func (v *Verifier) verify(conn aTLS.Conn) (string, *Failure) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return "", &Failure{Step: StepFormat, Err: err}
	}
	certLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if certLen == 0 || certLen > maxCertLen {
		return "", &Failure{Step: StepFormat, Err: fmt.Errorf("certificate length %d", certLen)}
	}
	rest := make([]byte, certLen+tailLen)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return "", &Failure{Step: StepFormat, Err: err}
	}
	certRaw, tail := string(rest[:certLen]), rest[certLen:]
	ts := binary.BigEndian.Uint64(tail[:8])
	var nonce [nonceLen]byte
	copy(nonce[:], tail[8:8+nonceLen])
	sig := tail[8+nonceLen:]

	cert, err := parseCert(certRaw)
	if err != nil {
		return "", &Failure{Step: StepFormat, Err: err}
	}
	sid := cert.claims.SID

	// 1. The certificate was signed by the device registered for this session.
	devicePub, ok := v.lookup(sid)
	if !ok {
		return "", &Failure{Step: StepDevice, SID: sid, Err: errors.New("session has no registered device")}
	}
	if dkid, err := DeviceKeyID(devicePub); err != nil || dkid != cert.claims.DKID {
		return "", &Failure{Step: StepDevice, SID: sid, Err: errors.New("device key id mismatch")}
	}
	digest := sha256.Sum256(cert.signed)
	if !ecdsa.VerifyASN1(devicePub, digest[:], cert.sig) {
		return "", &Failure{Step: StepDevice, SID: sid, Err: errors.New("bad device signature")}
	}

	// 2. Certificate validity and handshake freshness.
	now := v.now()
	if now.Unix() < cert.claims.IAT-int64(clockSkew/time.Second) || now.Unix() > cert.claims.EXP {
		return "", &Failure{Step: StepExpired, SID: sid, Err: errors.New("certificate not valid now")}
	}
	if d := now.Sub(time.Unix(int64(ts), 0)); d > clockSkew || d < -clockSkew {
		return "", &Failure{Step: StepClock, SID: sid, Err: fmt.Errorf("handshake timestamp off by %s", d)}
	}

	// 3. The handshake signature is bound to this TLS session.
	state := conn.ConnectionState()
	exporter, err := state.ExportKeyingMaterial(ExporterLabel, nil, ExporterLen)
	if err != nil {
		return "", &Failure{Step: StepInternal, SID: sid, Err: fmt.Errorf("tls exporter: %w", err)}
	}
	if !ed25519.Verify(cert.ephemPK, handshakeMessage(v.nodeID.Load().(string), ts, nonce[:], exporter), sig) {
		return "", &Failure{Step: StepBinding, SID: sid, Err: errors.New("handshake signature does not match this connection")}
	}

	// 4. One-time nonce. Checked last so only otherwise-valid proofs use a slot.
	if !v.rememberNonce(nonce, int64(ts), now) {
		return "", &Failure{Step: StepReplay, SID: sid, Err: errors.New("nonce reused")}
	}
	return sid, nil
}

// rememberNonce records a nonce and reports whether it was new.
func (v *Verifier) rememberNonce(nonce [nonceLen]byte, ts int64, now time.Time) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, seen := v.nonces[nonce]; seen {
		return false
	}
	if len(v.nonces) >= nonceCapacity {
		cutoff := now.Add(-nonceWindow).Unix()
		for k, t := range v.nonces {
			if t < cutoff {
				delete(v.nonces, k)
			}
		}
		if len(v.nonces) >= nonceCapacity {
			// Still full of fresh nonces: refuse rather than forget one.
			return false
		}
	}
	v.nonces[nonce] = ts
	return true
}

// provenConn exists only to learn when a connection with a verified proof
// closes, so its entry can be dropped. It adds nothing to the data path: it
// declares itself replaceable, so sing-box reads from and writes to the TLS
// connection underneath directly, exactly as it would without the wrapper.
type provenConn struct {
	aTLS.Conn

	onClose   func()
	closeOnce sync.Once
}

func (c *provenConn) Close() error {
	c.closeOnce.Do(c.onClose)
	return c.Conn.Close()
}

func (c *provenConn) Upstream() any           { return c.Conn }
func (c *provenConn) ReaderReplaceable() bool { return true }
func (c *provenConn) WriterReplaceable() bool { return true }

// replayConn hands back bytes that were read while looking for a preamble.
//
// It deliberately has no Upstream method: sing-box unwraps connections that
// expose one and would then read from the TLS connection directly, skipping
// the pending bytes.
type replayConn struct {
	aTLS.Conn
	pending []byte

	onClose   func()
	closeOnce sync.Once
}

func (c *replayConn) Close() error {
	if c.onClose != nil {
		c.closeOnce.Do(c.onClose)
	}
	return c.Conn.Close()
}

func (c *replayConn) Read(p []byte) (int, error) {
	if len(c.pending) == 0 {
		return c.Conn.Read(p)
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	if n == len(p) {
		return n, nil
	}
	// Keep reading into the same buffer. Some inbounds (Trojan) take their
	// whole header from the first Read and treat a short one as a bad
	// request, so the pending bytes must not come back on their own. This
	// can only block if the client sent nothing beyond the pending bytes,
	// which no proxy protocol's first flight does.
	m, err := c.Conn.Read(p[n:])
	if m > 0 {
		err = nil
	}
	return n + m, err
}

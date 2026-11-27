package singbox

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"

	sbtls "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing/service"

	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/deviceproof"
	"github.com/cedar2025/xboard-node/internal/nlog"
)

// newDeviceProof builds the handshake device-proof verifier from config, or
// returns nil when the feature is off.
//
// A bad mode or an unreadable devices file fails closed: in enforce mode the
// verifier still runs with no registered devices, so every connection is
// rejected rather than silently let through.
func newDeviceProof(cfg config.DeviceProofConfig) *deviceproof.Verifier {
	mode, err := deviceproof.ParseMode(cfg.Mode)
	if err != nil {
		nlog.Core().Error("device proof: invalid mode, treating as off", "error", err)
		return nil
	}
	if mode == deviceproof.ModeOff {
		return nil
	}
	devices, err := loadDeviceKeys(cfg.DevicesFile)
	if err != nil {
		nlog.Core().Error("device proof: cannot load devices file; no session will pass", "error", err)
		devices = nil
	}
	nlog.Core().Info("device proof enabled", "mode", string(mode), "sessions", len(devices))
	return deviceproof.NewVerifier(mode, cfg.NodeID,
		func(sid string) (*ecdsa.PublicKey, bool) {
			pub, ok := devices[sid]
			return pub, ok
		},
		func(f deviceproof.Failure) {
			nlog.Core().Warn("device proof failed",
				"step", f.Step, "session", f.SID, "source", f.Source, "error", f.Err)
		})
}

// loadDeviceKeys reads the prototype devices file: {"<sid>": "<base64 SPKI>"}.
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
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return nil, fmt.Errorf("session %s: %w", sid, err)
		}
		parsed, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			return nil, fmt.Errorf("session %s: %w", sid, err)
		}
		pub, ok := parsed.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("session %s: not an ECDSA public key", sid)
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
	return service.ContextWith[sbtls.ServerHandshakeHook](ctx, s.deviceProof)
}

package nodekey

import (
	"errors"
	"os"
	"sync"
	"time"

	"github.com/cedar2025/xboard-node/internal/nlog"
)

// Source hands out the node key, looking for the file again now and then
// while there is none. That way a node enrolled while it is running starts
// signing within a minute, without a restart.
type Source struct {
	path string

	mu       sync.Mutex
	key      *Key
	lastLook time.Time
	warned   bool
}

const lookEvery = 30 * time.Second

// NewSource watches path (DefaultFile when empty).
func NewSource(path string) *Source {
	if path == "" {
		path = DefaultFile
	}
	return &Source{path: path}
}

// Key returns the key, or nil when the node has not been enrolled.
func (s *Source) Key() *Key {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key != nil || time.Since(s.lastLook) < lookEvery {
		return s.key
	}
	s.lastLook = time.Now()
	key, err := Load(s.path)
	switch {
	case err == nil:
		s.key = key
		nlog.Core().Info("node key loaded, panel requests are now signed",
			"machine_id", key.MachineID, "fingerprint", key.Fingerprint())
	case errors.Is(err, os.ErrNotExist):
		// Not enrolled. Normal.
	case !s.warned:
		// An unreadable or damaged key is worth one line, not one per request.
		s.warned = true
		nlog.Core().Error("node key cannot be used, requests go out unsigned", "path", s.path, "error", err)
	}
	return s.key
}

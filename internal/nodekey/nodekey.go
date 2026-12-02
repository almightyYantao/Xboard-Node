// Package nodekey is the node's own identity towards the panel (节点请求签名).
//
// A machine token is a bearer secret: whoever reads it from a config file or
// captures one request can act as the machine until someone rotates it. This
// replaces it with an Ed25519 key generated on the machine, whose private
// half never leaves it, and a signature on every request:
//
//	X-LB-Node-Id:    machine id
//	X-LB-Node-Ts:    unix seconds
//	X-LB-Node-Nonce: 16 random bytes, base64url
//	X-LB-Node-Path:  the path and query exactly as sent
//	X-LB-Node-Sig:   base64url(Ed25519(
//	    "lbnode-v1\n" + METHOD + "\n" + path + "\n" + ts + "\n" + nonce + "\n" +
//	    hex(sha256(body))))
//
// A captured request is useless: it is valid for a minute, its nonce is
// accepted once, and it covers one method, one path and one body.
//
// The path travels in a header because the panel may sit behind a reverse
// proxy that strips a prefix: the panel cannot rebuild the string the node
// signed, so the node states it and the panel checks that it ends with the
// path it actually received.
package nodekey

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DefaultFile is where `xbctl enroll` writes the key.
const DefaultFile = "/etc/xboard-node/node.key"

// file is the on-disk form. The machine id is stored with the key: the key
// only means something for the machine it was enrolled as.
type file struct {
	MachineID int    `json:"machine_id"`
	Seed      string `json:"key"` // Ed25519 seed, standard base64
}

// Key is a loaded node key.
type Key struct {
	MachineID int
	priv      ed25519.PrivateKey
}

// Generate makes a new key. It is not bound to a machine until enrolled.
func Generate() (*Key, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Key{priv: priv}, nil
}

// Load reads a key file. os.ErrNotExist when there is none, which is the
// normal state of a node that has not been enrolled.
func Load(path string) (*Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("node key %s: %w", path, err)
	}
	seed, err := base64.StdEncoding.DecodeString(f.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("node key %s: not an Ed25519 key", path)
	}
	return &Key{MachineID: f.MachineID, priv: ed25519.NewKeyFromSeed(seed)}, nil
}

// Save writes the key, readable by its owner only. It goes through a
// temporary file so a crash cannot leave half a key behind.
func (k *Key) Save(path string) error {
	body, err := json.Marshal(file{
		MachineID: k.MachineID,
		Seed:      base64.StdEncoding.EncodeToString(k.priv.Seed()),
	})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(body, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// PublicKey is what the panel stores: the 32-byte key in standard base64.
func (k *Key) PublicKey() string {
	return base64.StdEncoding.EncodeToString(k.priv.Public().(ed25519.PublicKey))
}

// Fingerprint is the short form shown in the console, for comparing by eye.
func (k *Key) Fingerprint() string {
	sum := sha256.Sum256(k.priv.Public().(ed25519.PublicKey))
	return hex.EncodeToString(sum[:])[:16]
}

func signingInput(method, path, ts, nonce string, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte("lbnode-v1\n" + strings.ToUpper(method) + "\n" + path + "\n" + ts + "\n" +
		nonce + "\n" + hex.EncodeToString(sum[:]))
}

// Sign adds the signature headers for a request with this method, path
// (including the query string, exactly as it will be sent) and body.
func (k *Key) Sign(h http.Header, method, path string, body []byte) error {
	if k.MachineID <= 0 {
		return errors.New("node key is not enrolled")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := base64.RawURLEncoding.EncodeToString(raw[:])
	sig := ed25519.Sign(k.priv, signingInput(method, path, ts, nonce, body))
	h.Set("X-LB-Node-Id", strconv.Itoa(k.MachineID))
	h.Set("X-LB-Node-Ts", ts)
	h.Set("X-LB-Node-Nonce", nonce)
	h.Set("X-LB-Node-Path", path)
	h.Set("X-LB-Node-Sig", base64.RawURLEncoding.EncodeToString(sig))
	return nil
}

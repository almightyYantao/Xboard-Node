package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cedar2025/xboard-node/internal/nodekey"
)

// runEnroll registers this machine's request-signing key with the panel.
//
// The key is generated here and the private half never leaves this machine;
// the panel only ever receives the public half. The enrolment code is the
// one-time credential for that hand-over: an administrator generates it for
// a specific machine in the console, it is valid for 15 minutes and for one
// use.
//
// Running it again reuses the existing key (re-registering it needs a fresh
// code), so a node that is already signing does not lose its identity because
// someone ran the command twice.
func runEnroll(args []string) error {
	if err := ensureRoot("enroll"); err != nil {
		return err
	}
	var panelURL, code string
	keyFile := filepath.Join(installRootDefault, "node.key")
	for i := 0; i < len(args); i++ {
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch args[i] {
		case "--panel", "--panel-url":
			panelURL = next()
		case "--code":
			code = next()
		case "--key-file":
			keyFile = next()
		default:
			return fmt.Errorf("unknown argument: %s", args[i])
		}
	}
	if panelURL == "" || code == "" || keyFile == "" {
		return errors.New("usage: xbctl enroll --panel URL --code CODE [--key-file PATH]")
	}

	key, err := nodekey.Load(keyFile)
	switch {
	case err == nil:
		fmt.Printf("Using the existing node key %s (fingerprint %s)\n", keyFile, key.Fingerprint())
	case errors.Is(err, os.ErrNotExist):
		if key, err = nodekey.Generate(); err != nil {
			return fmt.Errorf("generate node key: %w", err)
		}
	default:
		// A damaged key file is not silently replaced: the panel may still
		// trust the key that was in it.
		return fmt.Errorf("%w\n  Move the file away to enrol with a new key", err)
	}

	machineID, err := enrollWithPanel(panelURL, code, key)
	if err != nil {
		return err
	}
	key.MachineID = machineID
	if err := key.Save(keyFile); err != nil {
		return fmt.Errorf("the panel accepted the key but it could not be saved to %s: %w\n"+
			"  Fix the cause and enrol again with a new code", keyFile, err)
	}
	fmt.Printf("Enrolled as machine %d. Key fingerprint: %s\n", machineID, key.Fingerprint())
	fmt.Println("Compare the fingerprint with the one shown in the console.")
	fmt.Println("A running node starts signing its requests within a minute; no restart needed.")
	return nil
}

func enrollWithPanel(panelURL, code string, key *nodekey.Key) (int, error) {
	hostname, _ := os.Hostname()
	body, _ := json.Marshal(map[string]string{
		"code":     code,
		"pubkey":   key.PublicKey(),
		"hostname": hostname,
		"version":  version,
	})
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Post(
		strings.TrimRight(panelURL, "/")+"/api/v2/server/machine/enroll",
		"application/json", bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("cannot reach the panel: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Detail any `json:"detail"`
		}
		_ = json.Unmarshal(raw, &e)
		if msg, ok := e.Detail.(string); ok && msg != "" {
			return 0, fmt.Errorf("the panel refused (HTTP %d): %s", resp.StatusCode, msg)
		}
		return 0, fmt.Errorf("the panel refused (HTTP %d)", resp.StatusCode)
	}
	var out struct {
		MachineID int `json:"machine_id"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.MachineID <= 0 {
		return 0, errors.New("the panel's answer has no machine id (is the panel up to date?)")
	}
	return out.MachineID, nil
}

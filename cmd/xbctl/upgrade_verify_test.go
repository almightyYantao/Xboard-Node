package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/lbsig"
)

// A release root for the tests, and the envelope the offline tool would
// write next to an artifact.
func testRoot(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv, "root-a=" + base64.StdEncoding.EncodeToString(pub)
}

func signFor(priv ed25519.PrivateKey, purpose string, body []byte) string {
	iat := time.Now().Unix()
	sum := sha256.Sum256(body)
	msg := fmt.Sprintf("lbsig-v1\n%s\nroot-a\n%d\n0\n%s", purpose, iat, hex.EncodeToString(sum[:]))
	return fmt.Sprintf("LBSIG1.root-a.%d.0.%s", iat, base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(msg))))
}

// serve hands out files by path; a missing key is a 404.
func serve(t *testing.T, files map[string]string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[strings.TrimPrefix(r.URL.Path, "/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func download(t *testing.T, base, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := downloadFile(base+"/"+name, path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSignedReleaseIsAccepted(t *testing.T) {
	priv, spec := testRoot(t)
	roots, _ := lbsig.ParseRoots(spec)
	binary := "\x7fELF the real release"
	base := serve(t, map[string]string{
		"node":       binary,
		"node.lbsig": signFor(priv, "node-binary", []byte(binary)) + "\n",
	})
	path := download(t, base, "node")
	if err := verifyDownload(path, base+"/node", roots, signatureEnforce); err != nil {
		t.Fatalf("a correctly signed release was refused: %v", err)
	}
	if _, err := os.Stat(path + ".lbsig"); !os.IsNotExist(err) {
		t.Error("the downloaded signature file was left behind")
	}
}

// The cases that must never be installed when enforcing: someone replaced
// the binary, there is no signature at all, the signature is for something
// else, or it comes from a key that is not ours.
func TestTamperedUnsignedAndMisSignedReleasesAreRefused(t *testing.T) {
	priv, spec := testRoot(t)
	roots, _ := lbsig.ParseRoots(spec)
	other, _ := testRoot(t)
	binary := "\x7fELF the real release"
	good := signFor(priv, "node-binary", []byte(binary))

	for name, files := range map[string]map[string]string{
		"binary swapped after signing": {"node": binary + " plus a backdoor", "node.lbsig": good},
		"no signature published":       {"node": binary},
		"empty signature file":         {"node": binary, "node.lbsig": "\n"},
		"signed for another purpose":   {"node": binary, "node.lbsig": signFor(priv, "module-release", []byte(binary))},
		"signed by someone else":       {"node": binary, "node.lbsig": signFor(other, "node-binary", []byte(binary))},
		"signature of another file":    {"node": binary, "node.lbsig": signFor(priv, "node-binary", []byte("something else"))},
	} {
		base := serve(t, files)
		path := download(t, base, "node")
		if err := verifyDownload(path, base+"/node", roots, signatureEnforce); err == nil {
			t.Errorf("%s: installed anyway", name)
		}
	}
}

func TestReportModeWarnsButLetsItThrough(t *testing.T) {
	_, spec := testRoot(t)
	roots, _ := lbsig.ParseRoots(spec)
	base := serve(t, map[string]string{"node": "unsigned"})
	path := download(t, base, "node")
	if err := verifyDownload(path, base+"/node", roots, signatureReport); err != nil {
		t.Fatalf("report mode must not block: %v", err)
	}
}

func TestSigningConfiguration(t *testing.T) {
	_, spec := testRoot(t)
	old := builtinSigningRoots
	t.Cleanup(func() { builtinSigningRoots = old })

	// Nothing configured: unchecked, as before this feature existed.
	builtinSigningRoots = ""
	t.Setenv("LB_NODE_SIGNING_ROOTS", "")
	t.Setenv("LB_NODE_UPDATE_SIGNATURE", "")
	if _, mode, err := upgradeSigning(); err != nil || mode != signatureOff {
		t.Fatalf("no roots: mode=%s err=%v", mode, err)
	}

	// Roots present: enforce unless report is asked for.
	t.Setenv("LB_NODE_SIGNING_ROOTS", spec)
	if roots, mode, err := upgradeSigning(); err != nil || mode != signatureEnforce || len(roots) != 1 {
		t.Fatalf("roots from env: mode=%s roots=%d err=%v", mode, len(roots), err)
	}
	t.Setenv("LB_NODE_UPDATE_SIGNATURE", "report")
	if _, mode, _ := upgradeSigning(); mode != signatureReport {
		t.Fatalf("report requested: mode=%s", mode)
	}

	// Built-in roots win: the environment cannot swap them for others.
	_, builtIn := testRoot(t)
	builtinSigningRoots = builtIn
	t.Setenv("LB_NODE_UPDATE_SIGNATURE", "")
	roots, _, _ := upgradeSigning()
	want, _ := lbsig.ParseRoots(builtIn)
	if !roots["root-a"].Equal(want["root-a"]) {
		t.Fatal("the environment replaced the built-in roots")
	}

	// A typo must stop the upgrade, not quietly turn checking off.
	builtinSigningRoots = ""
	t.Setenv("LB_NODE_SIGNING_ROOTS", "root-a=not-a-key")
	if _, _, err := upgradeSigning(); err == nil {
		t.Fatal("a malformed root was accepted")
	}
}

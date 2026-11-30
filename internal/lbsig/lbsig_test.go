package lbsig

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// The same vectors the panel generates and the client app checks. If these
// fail after a format change on the panel side, regenerate the fixture there
// (backend/tests/test_lbsig.py) and copy it here.
type vectors struct {
	Now    int64             `json:"now"`
	Roots  map[string]string `json:"roots"`
	List   SignedKeyList     `json:"key_list"`
	Revoke SignedKeyList     `json:"key_list_revoking_on_1"`
	Body   string            `json:"body_b64"`
	Valid  struct {
		Purpose  string `json:"purpose"`
		Envelope string `json:"envelope"`
	} `json:"valid"`
	Invalid []struct {
		Name     string `json:"name"`
		Purpose  string `json:"purpose"`
		Envelope string `json:"envelope"`
		Reason   string `json:"reason"`
	} `json:"invalid"`
	RootSigned struct {
		Purpose  string `json:"purpose"`
		Envelope string `json:"envelope"`
	} `json:"root_signed"`
}

func load(t *testing.T) (vectors, Roots, []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/lbsig_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	spec := ""
	for kid, pub := range v.Roots {
		spec += kid + "=" + pub + ","
	}
	roots, err := ParseRoots(spec)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := base64.StdEncoding.DecodeString(v.Body)
	return v, roots, body
}

func reason(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Reason
	}
	if err == nil {
		return "accepted"
	}
	return "other: " + err.Error()
}

func TestAcceptsWhatThePanelSigned(t *testing.T) {
	v, roots, body := load(t)
	list, err := VerifyKeyList(v.List, roots, 0)
	if err != nil {
		t.Fatal(err)
	}
	env, err := Verify(v.Valid.Envelope, v.Valid.Purpose, body, list.KeyFor(v.Now), v.Now, 0)
	if err != nil || env.Kid != "on-1" {
		t.Fatalf("env=%+v err=%v", env, err)
	}
}

func TestRejectsEveryVectorForTheSameReasonAsThePanel(t *testing.T) {
	v, roots, body := load(t)
	list, _ := VerifyKeyList(v.List, roots, 0)
	for _, c := range v.Invalid {
		_, err := Verify(c.Envelope, c.Purpose, body, list.KeyFor(v.Now), v.Now, 0)
		if got := reason(err); got != c.Reason {
			t.Errorf("%s: got %q, want %q", c.Name, got, c.Reason)
		}
	}
}

func TestChangedBodyRollbackAndRevocation(t *testing.T) {
	v, roots, body := load(t)
	list, _ := VerifyKeyList(v.List, roots, 0)
	changed := append([]byte{}, body...)
	changed[0] ^= 1
	if _, err := Verify(v.Valid.Envelope, "subscription", changed, list.KeyFor(v.Now), v.Now, 0); reason(err) != "signature" {
		t.Errorf("changed body: %v", err)
	}
	if _, err := Verify(v.Valid.Envelope, "subscription", body, list.KeyFor(v.Now), v.Now, v.Now+1); reason(err) != "rollback" {
		t.Errorf("rollback: %v", err)
	}
	revoked, err := VerifyKeyList(v.Revoke, roots, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(v.Valid.Envelope, "subscription", body, revoked.KeyFor(v.Now), v.Now, 0); reason(err) != "revoked" {
		t.Errorf("revoked key: %v", err)
	}
}

func TestKeyListChecks(t *testing.T) {
	v, roots, _ := load(t)
	other := Roots{"root-b": roots["root-a"]}
	if _, err := VerifyKeyList(v.List, other, 0); reason(err) != "unknown-root" {
		t.Errorf("unknown root: %v", err)
	}
	swapped := v.List
	swapped.Payload = v.Revoke.Payload
	if _, err := VerifyKeyList(swapped, roots, 0); reason(err) != "signature" {
		t.Errorf("swapped payload: %v", err)
	}
	// An older list would bring a revoked key back.
	if _, err := VerifyKeyList(v.List, roots, 8); reason(err) != "rollback" {
		t.Errorf("serial rollback: %v", err)
	}
	if _, err := VerifyKeyList(SignedKeyList{}, roots, 0); reason(err) != "format" {
		t.Errorf("empty list: %v", err)
	}
}

// Node binaries are signed by a root directly. An online key, even a valid
// one, must not be able to stand in for it.
func TestOnlyARootCanSignANodeBinary(t *testing.T) {
	v, roots, body := load(t)
	env, err := Verify(v.RootSigned.Envelope, "node-binary", body, RootKeyFor(roots), v.Now*2, 0)
	if err != nil || env.Kid != "root-a" || env.Exp != 0 {
		t.Fatalf("root-signed binary: env=%+v err=%v", env, err)
	}
	list, _ := VerifyKeyList(v.List, roots, 0)
	if _, err := list.KeyFor(v.Now)("on-1", "node-binary"); reason(err) != "purpose" {
		t.Errorf("online key for node-binary: %v", err)
	}
	// The panel's subscription signature presented as a binary signature.
	if _, err := Verify(v.Valid.Envelope, "node-binary", body, RootKeyFor(roots), v.Now, 0); reason(err) != "unknown-root" {
		t.Errorf("online signature as binary signature: %v", err)
	}
}

func TestParseRoots(t *testing.T) {
	if r, err := ParseRoots(""); err != nil || len(r) != 0 {
		t.Fatalf("empty: %v %v", r, err)
	}
	for _, bad := range []string{"root-a", "=AAAA", "root-a=not-base64!", "root-a=AAAA"} {
		if _, err := ParseRoots(bad); err == nil {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func TestMalformedEnvelopes(t *testing.T) {
	_, roots, body := load(t)
	for _, junk := range []string{"", "LBSIG1.a.b", "LBSIG2.root-a.1.2.AAAA", "LBSIG1.root-a.x.2.AAAA", "LBSIG1.root-a.-1.2.AAAA"} {
		if _, err := Verify(junk, "node-binary", body, RootKeyFor(roots), 1, 0); reason(err) != "format" {
			t.Errorf("%q: %v", junk, err)
		}
	}
}

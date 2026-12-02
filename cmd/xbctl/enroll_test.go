package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cedar2025/xboard-node/internal/nodekey"
)

func TestEnrollSendsOnlyThePublicKey(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/users/api/v2/server/machine/enroll" {
			t.Errorf("path %s", r.URL.Path)
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"machine_id": 9}`))
	}))
	defer srv.Close()

	key, _ := nodekey.Generate()
	id, err := enrollWithPanel(srv.URL+"/users/", "one-time-code", key)
	if err != nil || id != 9 {
		t.Fatalf("id=%d err=%v", id, err)
	}
	if got["code"] != "one-time-code" || got["pubkey"] != key.PublicKey() {
		t.Fatalf("sent %v", got)
	}
	for k := range got {
		if k != "code" && k != "pubkey" && k != "hostname" && k != "version" {
			t.Fatalf("unexpected field %q sent to the panel", k)
		}
	}
}

func TestEnrollReportsThePanelsReason(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"detail":"入网码无效或已过期，请在控制台重新生成"}`))
	}))
	defer srv.Close()
	key, _ := nodekey.Generate()
	_, err := enrollWithPanel(srv.URL, "used-code", key)
	if err == nil || !strings.Contains(err.Error(), "入网码无效或已过期") {
		t.Fatalf("err = %v", err)
	}
}

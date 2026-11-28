package panel

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/config"
)

func eventsClient(url string) *Client {
	return NewClient(config.PanelConfig{URL: url, Token: "tok", NodeID: 7})
}

func TestWatchEvents_DeliversSignalsAndIgnoresEverythingElse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != eventsPath || r.URL.Query().Get("node_id") != "7" || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "event: hello\ndata: ok\n\n")
		fmt.Fprint(w, "data: users\n\n")
		fmt.Fprint(w, ": keepalive\n\n")
		fmt.Fprint(w, "data: config\n\n")
		fmt.Fprint(w, "data: something-new\n\n")
	}))
	defer srv.Close()

	var got []string
	err := eventsClient(srv.URL).WatchEvents(context.Background(), func(kind string) { got = append(got, kind) })

	if err == nil {
		t.Fatal("a closed stream must return an error so the caller reconnects")
	}
	if fmt.Sprint(got) != "[users config]" {
		t.Fatalf("signals = %v, want [users config]", got)
	}
}

func TestWatchEvents_OldPanelIsReportedAsUnsupported(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	err := eventsClient(srv.URL).WatchEvents(context.Background(), func(string) {})

	if !errors.Is(err, ErrEventsUnsupported) {
		t.Fatalf("err = %v, want ErrEventsUnsupported", err)
	}
}

// A stream that stays open but goes silent (a dead connection that never
// reports an error) must be abandoned, or the node would wait on it forever.
func TestWatchEvents_GivesUpOnASilentStream(t *testing.T) {
	old := eventsIdleTimeout
	eventsIdleTimeout = 100 * time.Millisecond
	defer func() { eventsIdleTimeout = old }()

	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "event: hello\ndata: ok\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)

	done := make(chan error, 1)
	go func() { done <- eventsClient(srv.URL).WatchEvents(context.Background(), func(string) {}) }()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected an error from a silent stream")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WatchEvents kept waiting on a stream that went silent")
	}
}

func TestWatchEvents_StaysOpenLongerThanTheNormalRequestTimeout(t *testing.T) {
	// The ordinary client has a hard overall timeout; the stream must not
	// inherit it. Shorten it here and check a slower signal still arrives.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "event: hello\ndata: ok\n\n")
		w.(http.Flusher).Flush()
		time.Sleep(300 * time.Millisecond)
		fmt.Fprint(w, "data: users\n\n")
	}))
	defer srv.Close()

	c := eventsClient(srv.URL)
	c.httpClient.Timeout = 100 * time.Millisecond
	var got []string
	_ = c.WatchEvents(context.Background(), func(kind string) { got = append(got, kind) })

	if fmt.Sprint(got) != "[users]" {
		t.Fatalf("signals = %v, want [users]: the stream was cut by the request timeout", got)
	}
}

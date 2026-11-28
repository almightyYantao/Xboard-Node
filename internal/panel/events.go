package panel

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// The panel's "something changed, pull now" signal stream.
//
// The node learns about config and user changes by polling, every tens of
// seconds. Two changes cannot wait that long: a device that has just enrolled
// is refused until the node has its key (the user logs in, hits connect, and
// it fails), and a session that has just been revoked should stop working
// now, not one poll later.
//
// The stream carries signals only, never data: on a signal the node runs an
// ordinary poll. Polling keeps running regardless, so a dropped stream only
// costs latency.

// ErrEventsUnsupported means the panel has no signal stream (an older panel).
var ErrEventsUnsupported = errors.New("panel has no event stream")

// eventsIdleTimeout is how long the stream may stay silent before it is
// treated as dead. The panel sends a keepalive every 15 seconds.
var eventsIdleTimeout = 45 * time.Second

const eventsPath = "/api/v2/server/events"

// WatchEvents holds the signal stream open and calls onEvent with the kind
// ("users" or "config") of every signal. It returns when the stream ends, the
// panel goes quiet for too long, or ctx is cancelled; the caller reconnects.
func (c *Client) WatchEvents(ctx context.Context, onEvent func(kind string)) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		c.baseURL+eventsPath+"?"+c.authQuery().Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	// Not c.httpClient: that one has a 30-second overall timeout, which would
	// cut a long-lived stream. Share its transport, drop the timeout.
	stream := &http.Client{Transport: c.httpClient.Transport}
	resp, err := stream.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return ErrEventsUnsupported
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("event stream: unexpected status %d", resp.StatusCode)
	}

	// A connection that silently died delivers neither data nor an error.
	// Every line, keepalives included, pushes the deadline back; if it ever
	// fires, cancelling the context unblocks the read below.
	idle := time.AfterFunc(eventsIdleTimeout, cancel)
	defer idle.Stop()

	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		idle.Reset(eventsIdleTimeout)
		line := scanner.Text()
		// Server-sent events: only "data:" lines carry a signal. Comment
		// lines (": keepalive") and "event:" lines are liveness only.
		if kind, ok := strings.CutPrefix(line, "data:"); ok {
			switch kind = strings.TrimSpace(kind); kind {
			case "users", "config":
				onEvent(kind)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return errors.New("event stream closed by panel")
}

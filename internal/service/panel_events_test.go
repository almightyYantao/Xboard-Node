package service

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/panel"
)

// signalSource is a control plane whose polls are counted and whose signal
// stream the test drives.
type signalSource struct {
	controlplane.ControlPlane
	polls atomic.Int32
	// pollGate, when set, blocks Poll until it is closed.
	pollGate chan struct{}

	mu      sync.Mutex
	watches int
	// watch is what each WatchEvents call does; index = call number.
	watch func(call int, ctx context.Context, onEvent func(string)) error
}

func (f *signalSource) SupportsPolling() bool { return true }

func (f *signalSource) Poll(context.Context) (controlplane.Snapshot, error) {
	f.polls.Add(1)
	if f.pollGate != nil {
		<-f.pollGate
	}
	return controlplane.Snapshot{}, nil
}

func (f *signalSource) WatchEvents(ctx context.Context, onEvent func(string)) error {
	f.mu.Lock()
	call := f.watches
	f.watches++
	f.mu.Unlock()
	return f.watch(call, ctx, onEvent)
}

func newSignalService(src *signalSource) *Service {
	s := newTestService(&fakeKernel{})
	s.source = src
	s.pullResults = make(chan pullResult, 1)
	s.pokeCh = make(chan struct{}, 1)
	return s
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// drainPokes plays the service loop's part for the poke channel.
func drainPokes(ctx context.Context, s *Service) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.pokeCh:
			s.pullOnPoke(ctx)
		case <-s.pullResults:
		}
	}
}

func TestPanelSignalTriggersAnImmediatePull(t *testing.T) {
	src := &signalSource{}
	src.watch = func(call int, ctx context.Context, onEvent func(string)) error {
		if call == 0 {
			onEvent("users")
		}
		<-ctx.Done()
		return ctx.Err()
	}
	s := newSignalService(src)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go drainPokes(ctx, s)
	go s.watchPanelEvents(ctx)

	waitFor(t, "a pull after the signal", func() bool { return src.polls.Load() >= 1 })
}

// A signal that lands while a pull is in flight must not be lost: that pull
// may have read the panel before the change the signal is about.
func TestSignalDuringAPullIsRetriedNotDropped(t *testing.T) {
	src := &signalSource{pollGate: make(chan struct{})}
	s := newSignalService(src)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go drainPokes(ctx, s)

	s.pullViaAPIAsync(ctx) // a pull is now blocked inside Poll
	waitFor(t, "the first pull to start", func() bool { return src.polls.Load() == 1 })

	s.poke() // the signal arrives mid-pull
	time.Sleep(20 * time.Millisecond)
	if got := src.polls.Load(); got != 1 {
		t.Fatalf("polls = %d while the first pull is still running, want 1", got)
	}

	close(src.pollGate) // the first pull finishes
	waitFor(t, "the retried pull", func() bool { return src.polls.Load() >= 2 })
}

func TestSignalStreamIsReconnectedAfterItDrops(t *testing.T) {
	src := &signalSource{}
	src.watch = func(call int, ctx context.Context, onEvent func(string)) error {
		if call == 0 {
			return errors.New("connection reset")
		}
		<-ctx.Done()
		return ctx.Err()
	}
	s := newSignalService(src)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go drainPokes(ctx, s)
	go s.watchPanelEvents(ctx)

	waitFor(t, "a second connection attempt", func() bool {
		src.mu.Lock()
		defer src.mu.Unlock()
		return src.watches >= 2
	})
	// Something may have changed while the stream was down.
	waitFor(t, "a catch-up pull after the drop", func() bool { return src.polls.Load() >= 1 })
}

func TestOldPanelWithoutSignalStreamIsLeftAlone(t *testing.T) {
	src := &signalSource{}
	src.watch = func(int, context.Context, func(string)) error { return panel.ErrEventsUnsupported }
	s := newSignalService(src)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go drainPokes(ctx, s)
	go s.watchPanelEvents(ctx)

	time.Sleep(150 * time.Millisecond)
	src.mu.Lock()
	watches := src.watches
	src.mu.Unlock()
	if watches != 1 {
		t.Fatalf("connection attempts = %d against a panel with no stream, want 1 (then a long wait)", watches)
	}
	if got := src.polls.Load(); got != 0 {
		t.Fatalf("polls = %d, want 0: an unsupported stream must not cause extra pulls", got)
	}
}

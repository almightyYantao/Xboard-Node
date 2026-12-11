package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cedar2025/xboard-node/internal/acl"
	"github.com/cedar2025/xboard-node/internal/cert"
	"github.com/cedar2025/xboard-node/internal/cert/dnsproviders"
	"github.com/cedar2025/xboard-node/internal/config"
	"github.com/cedar2025/xboard-node/internal/controlplane"
	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/kernel/singbox"
	"github.com/cedar2025/xboard-node/internal/kernel/xray"
	"github.com/cedar2025/xboard-node/internal/limiter"
	"github.com/cedar2025/xboard-node/internal/localstats"
	"github.com/cedar2025/xboard-node/internal/model"
	"github.com/cedar2025/xboard-node/internal/monitor"
	"github.com/cedar2025/xboard-node/internal/nlog"
	"github.com/cedar2025/xboard-node/internal/panel"
	"github.com/cedar2025/xboard-node/internal/tracker"
)

type Service struct {
	cfg          *config.Config
	source       controlplane.Source
	sink         controlplane.Sink
	kernel       kernel.Kernel
	tracker      *tracker.Tracker
	limiter      *limiter.Limiter
	acl          *acl.Store
	speedTracker *limiter.SpeedTracker
	autoThrottle *limiter.AutoThrottle
	cert         *cert.Manager

	lastConfig *model.NodeSpec
	lastUsers  []model.UserSpec

	// nodeLog is the logger with node context for this service instance.
	nodeLog *nlog.NodeLog

	// appliedState tracks the configuration and users that are currently
	// successfully running in the kernel.
	appliedState struct {
		Config *model.NodeSpec
		Users  []model.UserSpec
	}

	pushInterval int // seconds
	pullInterval int // seconds

	lastUserHash   string     // hash of user list for change detection
	lastConfigHash string     // hash of full config for change detection
	pullBackoff    apiBackoff // backoff for panel pull failures
	pushBackoff    apiBackoff // backoff for panel push failures

	// pushActive prevents overlapping push/pull goroutines.
	pushActive atomic.Bool
	pullActive atomic.Bool
	// pullResults delivers async pullViaAPI results back to the main goroutine.
	pullResults chan pullResult

	// pokeCh carries the panel's "pull now" signals into the service loop.
	// Capacity 1: signals carry no data, so any number of them collapse into
	// a single extra pull.
	pokeCh chan struct{}

	wsClient         controlplane.PushClient        // Push client (nil if push is not enabled)
	wsEvents         chan controlplane.Event        // receives data events from push transport
	wsStatusCh       chan controlplane.StatusChange // receives push connectivity notifications
	wsCancel         context.CancelFunc             // cancels the WS client goroutine
	wsDisconnectAt   time.Time                      // when WS last disconnected (zero if connected)
	wsResyncPending  atomic.Bool
	machineMailbox   *controlplane.NodeMailbox
	machineMailboxCh <-chan struct{}

	// metricsMu: lastUsers, lastConfig, wsClient, wsDisconnectAt (buildMetrics vs main loop).
	metricsMu sync.RWMutex

	// Local stats endpoint (internal/localstats): panel call outcomes and
	// whether the panel currently has access logging on for this node.
	lastStartErr error // why the last kernel start failed (main goroutine only)

	// Quiet logs for the recurring panel calls: first failure WARN, then a
	// summary every 10 min, INFO on recovery (see nlog.Streak).
	pullLog   nlog.Streak
	pushLog   nlog.Streak
	accessLog nlog.Streak

	statPull    localstats.ConnStat
	statPush    localstats.ConnStat
	accessLogOn atomic.Bool
}

// pullResult carries the outcome of an async pullViaAPI back to the main goroutine.
type pullResult struct {
	config      *model.NodeSpec
	users       []model.UserSpec
	configHash  string
	userHash    string
	certChanged bool
}

// apiBackoff implements simple exponential backoff for API failures.
type apiBackoff struct {
	mu            sync.Mutex
	skipRemaining int
}

func (b *apiBackoff) shouldSkip() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.skipRemaining > 0 {
		b.skipRemaining--
		return true
	}
	return false
}

func (b *apiBackoff) onSuccess() {
	b.mu.Lock()
	b.skipRemaining = 0
	b.mu.Unlock()
}

func (b *apiBackoff) onFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.skipRemaining <= 0 {
		b.skipRemaining = 1
	} else if b.skipRemaining < 8 {
		b.skipRemaining *= 2
	}
}

func New(cfg *config.Config) *Service {
	var cp controlplane.ControlPlane
	if cfg.IsStandalone() {
		cp = controlplane.NewLocalControlPlane(cfg)
	} else {
		cp = controlplane.NewPanelControlPlane(cfg.Panel, cfg.WS, cfg.Kernel)
	}
	return newService(cfg, cp)
}

// NewWithControlPlane creates a Service with an externally-provided
// ControlPlane. Used by the machine orchestrator to inject a
// MachinePanelControlPlane with WS mux routing.
func NewWithControlPlane(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	return newService(cfg, cp)
}

func newService(cfg *config.Config, cp controlplane.ControlPlane) *Service {
	certMgr := cert.NewManager(cfg.Cert)

	var k kernel.Kernel
	switch cfg.Kernel.Type {
	case "singbox":
		k = singbox.New(cfg.Kernel)
	case "xray":
		k = xray.New(cfg.Kernel)
	default:
		nlog.Core().Warn("unsupported kernel type, defaulting to sing-box", "type", cfg.Kernel.Type)
		k = singbox.New(cfg.Kernel)
	}

	l := limiter.New()
	st := limiter.NewSpeedTracker(l)

	tr := tracker.New()
	if localstats.Enabled() {
		tr.EnableTotals() // per-user totals for the local stats endpoint
	}

	return &Service{
		cfg:          cfg,
		source:       cp,
		sink:         cp,
		kernel:       k,
		tracker:      tr,
		limiter:      l,
		acl:          acl.New(),
		speedTracker: st,
		autoThrottle: limiter.NewAutoThrottle(),
		cert:         certMgr,
		wsEvents:     make(chan controlplane.Event, 16),
		wsStatusCh:   make(chan controlplane.StatusChange, 4),
		pullResults:  make(chan pullResult, 1),
		pokeCh:       make(chan struct{}, 1),
		pullLog:      nlog.Streak{Name: "poll control plane"},
		pushLog:      nlog.Streak{Name: "push report"},
		accessLog:    nlog.Streak{Name: "push access log"},
	}
}

func (s *Service) Run(ctx context.Context) error {
	// Start cert manager (handles auto-TLS or manual cert verification)
	if err := s.cert.Start(ctx); err != nil {
		return fmt.Errorf("cert manager: %w", err)
	}
	defer s.cert.Stop()

	// Handshake: get WS config + initial data in one call
	if err := s.initialSetup(ctx); err != nil {
		return fmt.Errorf("initial setup: %w", err)
	}
	defer s.kernel.Stop()
	defer localstats.RegisterNode(s)()

	// Set up tickers
	trackTicker := time.NewTicker(time.Duration(s.cfg.Node.TrackInterval) * time.Second)
	pushInterval := time.Duration(math.Max(float64(s.pushInterval), 5)) * time.Second
	pullInterval := time.Duration(s.pullInterval) * time.Second
	reportTicker := time.NewTicker(pushInterval)
	pullTicker := time.NewTicker(pullInterval)
	deviceReportTicker := time.NewTicker(time.Duration(s.cfg.Node.DeviceReportInterval) * time.Second)

	// WS discovery: when in REST-only mode, periodically re-handshake to check
	// if WS has been enabled. When WS is disconnected for too long, re-check
	// if it's still available.
	wsDiscoveryTicker := time.NewTicker(time.Duration(s.cfg.WS.DiscoveryInterval) * time.Second)

	defer trackTicker.Stop()
	defer reportTicker.Stop()
	defer pullTicker.Stop()
	defer deviceReportTicker.Stop()
	defer wsDiscoveryTicker.Stop()

	s.startWSClient(ctx)
	go s.watchPanelEvents(ctx)

	for {
		select {
		case <-ctx.Done():
			s.pushReportSync()
			return nil

		case <-trackTicker.C:
			s.trackAndEnforce(ctx)

		case <-reportTicker.C:
			s.pushReportAsync()
			s.pushAccessLogAsync()

		case <-deviceReportTicker.C:
			s.reportDevices()

		case <-pullTicker.C:
			// When WebSocket is connected, skip REST polling entirely.
			// Config/user updates arrive via WS push.
			if s.wsClient != nil && s.wsClient.IsConnected() {
				continue
			}
			nlog.Core().Debug("polling from API (ws not connected)")
			s.pullViaAPIAsync(ctx)

		case result := <-s.pullResults:
			s.applyPullResult(ctx, result)

		case <-s.pokeCh:
			s.pullOnPoke(ctx)

		case <-wsDiscoveryTicker.C:
			s.wsDiscovery(ctx)

		case status := <-s.wsStatusCh:
			s.handleWSStatus(ctx, status)

		case <-s.machineMailboxCh:
			s.drainMachineMailbox(ctx)

		case event := <-s.wsEvents:
			s.handleWSEvent(ctx, event)
		}
	}
}

func (s *Service) initialSetup(ctx context.Context) error {
	// Register speed limit lookup with kernel unconditionally (before push/poll branch).
	s.kernel.SetSpeedLimitFunc(s.speedTracker.GetLimiter)
	s.kernel.SetDeviceLimitFunc(s.limiter.GetDeviceLimitByUUID)
	s.kernel.SetACLFunc(s.acl.Lookup)
	s.kernel.SetAccessLogEnabled(s.cfg.Node.AccessLog)
	s.accessLogOn.Store(s.cfg.Node.AccessLog)

	bootstrap, err := s.source.Initial(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		return err
	}

	if s.cfg.Node.PushInterval == 0 && bootstrap.PushInterval > 0 {
		s.pushInterval = bootstrap.PushInterval
	} else {
		s.pushInterval = s.cfg.Node.PushInterval
	}
	if s.pushInterval == 0 {
		s.pushInterval = 60
	}

	if s.cfg.Node.PullInterval == 0 && bootstrap.PullInterval > 0 {
		s.pullInterval = bootstrap.PullInterval
	} else {
		s.pullInterval = s.cfg.Node.PullInterval
	}
	if s.pullInterval == 0 {
		s.pullInterval = 60
	}

	if bootstrap.Push != nil {
		s.wsClient = bootstrap.Push
	}
	s.machineMailbox = bootstrap.Mailbox
	if s.machineMailbox != nil {
		s.machineMailboxCh = s.machineMailbox.NotifyCh()
	}
	if bootstrap.Config == nil {
		if bootstrap.Push != nil {
			// In machine mode a shared WS client may be available before the first
			// per-node snapshot arrives. In that case we wait for subsequent WS/REST
			// updates instead of failing startup.
			return nil
		}
		return fmt.Errorf("initial config is nil")
	}
	if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), bootstrap.Config, s.cert.TLSCert()); err != nil {
		return err
	}

	s.metricsMu.Lock()
	s.lastConfig = bootstrap.Config
	s.metricsMu.Unlock()
	s.lastConfigHash = computeConfigHash(bootstrap.Config)
	s.updateUserState(bootstrap.Users)

	nlog.Core().Info("initial snapshot ready",
		"protocol", bootstrap.Config.Protocol,
		"port", bootstrap.Config.ServerPort,
		"users", len(bootstrap.Users),
	)

	if len(bootstrap.Users) == 0 {
		nlog.Core().Warn("no users, kernel will not start until users are available")
		s.markMailboxReadyAndDrain(ctx)
		return nil
	}

	s.applyRemoteOverrides(ctx, bootstrap.Config)
	if !s.startKernel(bootstrap.Config, bootstrap.Users) {
		// Keep the cause (e.g. "listen tcp :443: bind: address already in use"):
		// the machine orchestrator logs it and the local stats show it.
		if s.lastStartErr != nil {
			return fmt.Errorf("start kernel: %w", s.lastStartErr)
		}
		return fmt.Errorf("start kernel")
	}
	s.markMailboxReadyAndDrain(ctx)
	return nil
}

// applyRemoteOverrides updates service-level settings (log level, cert config)
// from the panel's NodeConfig. Returns true if cert paths changed (kernel restart needed).
func (s *Service) applyRemoteOverrides(ctx context.Context, nc *model.NodeSpec) bool {
	if nc == nil {
		return false
	}

	// Dynamic Log Level (Kernel)
	if nc.KernelLogLevel != "" && nc.KernelLogLevel != s.cfg.Kernel.LogLevel {
		nlog.Core().Info("cert: kernel log level override", "old", s.cfg.Kernel.LogLevel, "new", nc.KernelLogLevel)
		s.cfg.Kernel.LogLevel = nc.KernelLogLevel
	}

	// Certificate configuration from panel (panel-first: takes precedence over local config)
	if nc.CertConfig != nil {
		return s.applyNodeCert(ctx, nc.CertConfig)
	}

	// Legacy fields (deprecated: prefer cert_config)
	if nc.AutoTLS != s.cfg.Cert.AutoTLS {
		nlog.Core().Info("cert: auto_tls policy changed (deprecated field)", "new", nc.AutoTLS)
		s.cfg.Cert.AutoTLS = nc.AutoTLS
	}
	if nc.Domain != "" && nc.Domain != s.cfg.Cert.Domain {
		s.cfg.Cert.Domain = nc.Domain
	}

	return false
}

// applyPanelCert converts a panel CertConfig into the local config format and
// reconfigures the cert manager. Reports whether cert paths changed.
func (s *Service) applyNodeCert(ctx context.Context, newCfg *config.CertConfig) bool {
	if newCfg == nil {
		return false
	}
	cfgCopy := *newCfg
	cfgCopy.CertDir = s.cfg.Cert.CertDir

	changed, err := s.cert.Reconfigure(ctx, cfgCopy)
	if err != nil {
		nlog.Core().Error("failed to apply runtime cert config", "mode", cfgCopy.CertMode, "error", err)
		return false
	}
	s.cfg.Cert = cfgCopy
	if changed {
		msg := fmt.Sprintf("cert: material updated, has_cert=%v", s.cert.HasCert())
		if s.nodeLog != nil {
			s.nodeLog.Info(msg)
		} else {
			nlog.Core().Info(msg)
		}
	}
	return changed
}

// startWSClient starts the push client goroutine if a client is configured.
func (s *Service) startWSClient(ctx context.Context) {
	if s.wsClient == nil {
		return
	}
	wsCtx, wsCancel := context.WithCancel(ctx)
	s.wsCancel = wsCancel
	go s.wsClient.Run(wsCtx)
}

func (s *Service) markMailboxReadyAndDrain(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	// Seed mailbox with bootstrap state so delta events can be applied
	// incrementally instead of always triggering REST reconciliation.
	s.metricsMu.RLock()
	users := s.lastUsers
	config := s.lastConfig
	s.metricsMu.RUnlock()
	s.machineMailbox.SeedBaseline(users, config)
	s.machineMailbox.MarkReady()
	s.drainMachineMailbox(ctx)
}

func (s *Service) drainMachineMailbox(ctx context.Context) {
	if s.machineMailbox == nil {
		return
	}
	state := s.machineMailbox.DrainIfReady()
	if state.HasConfig {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncConfig, Config: state.Config})
	}
	if state.HasUsers {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncUsers, Users: state.Users})
	}
	if state.HasDevices {
		s.handleWSEvent(ctx, controlplane.Event{Type: controlplane.EventSyncDevices, DeviceUsers: state.DeviceUsers})
	}
	if state.NeedsReconcile {
		s.requestWSResync(ctx, "machine_mailbox_reconcile")
	}
}

func (s *Service) requestWSResync(ctx context.Context, reason string) {
	if !s.wsResyncPending.CompareAndSwap(false, true) {
		return
	}
	if s.nodeLog != nil {
		s.nodeLog.Warn("ws state may be stale, scheduling REST reconciliation", "reason", reason)
	} else {
		nlog.Core().Warn("ws state may be stale, scheduling REST reconciliation", "reason", reason)
	}
	s.pullViaAPIAsync(ctx)
}

func (s *Service) wsMetrics() map[string]interface{} {
	status := monitor.Collect()
	m := s.buildMetrics(status)
	m["kernel_status"] = s.kernel.IsRunning()
	return m
}

// handleWSStatus reacts to WS connectivity changes.

// - On disconnect: record timestamp, immediately REST poll.
// - On reconnect: clear disconnect timestamp, REST poll to catch missed events.
func (s *Service) handleWSStatus(ctx context.Context, status controlplane.StatusChange) {
	if status.NeedsResync {
		s.requestWSResync(ctx, "drop_detected")
	}
	if status.Connected {
		s.metricsMu.Lock()
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		// Use nodeLog if available, otherwise core
		if s.nodeLog != nil {
			s.nodeLog.Info("ws connected")
		} else {
			nlog.Core().Info("ws connected")
		}
		// After reconnect, proactively pull once to ensure we haven't missed
		// any updates during the disconnection window.
		s.pullViaAPIAsync(ctx)
	} else {
		s.metricsMu.Lock()
		if s.wsDisconnectAt.IsZero() {
			s.wsDisconnectAt = time.Now()
		}
		s.metricsMu.Unlock()
		if s.nodeLog != nil {
			s.nodeLog.Info("ws disconnected")
		} else {
			nlog.Core().Info("ws disconnected")
		}
		// Clear global device state on disconnect
		s.kernel.ClearGlobalDevices()
		s.pullViaAPIAsync(ctx)
	}
}

// wsDiscovery periodically checks WS availability:
//
//  1. REST-only mode (wsClient == nil): Re-handshake to check if panel now has
//     WS enabled. If so, create and start a WS client. This handles the case
//     where WS was not enabled at startup but enabled later.
//
//  2. WS disconnected for >10 min: Re-handshake to check if WS config changed.
//     If WS is now disabled, stop the WS client and switch to REST-only.
//     If WS config changed (different URL/channel), restart with new config.
func (s *Service) wsDiscovery(ctx context.Context) {
	if !s.source.SupportsDiscovery() {
		return
	}

	needsCheck := false
	if s.wsClient == nil {
		needsCheck = true
		nlog.Core().Debug("push discovery: no push client, checking if control plane enabled push")
	} else if !s.wsDisconnectAt.IsZero() && time.Since(s.wsDisconnectAt) > 10*time.Minute {
		needsCheck = true
		nlog.Core().Debug("push discovery: push disconnected for >10min, re-checking")
	}
	if !needsCheck {
		return
	}

	pushClient, err := s.source.Discover(ctx, s.wsMetrics, s.wsEvents, s.wsStatusCh)
	if err != nil {
		nlog.Core().Debug("push discovery failed", "error", err)
		return
	}
	if s.source.SupportsPolling() {
		s.pullViaAPIAsync(ctx)
	}

	if pushClient != nil {
		if s.wsClient == nil {
			nlog.Core().Info("push discovery: control plane enabled push, creating client")
			s.metricsMu.Lock()
			s.wsClient = pushClient
			s.wsDisconnectAt = time.Time{}
			s.metricsMu.Unlock()
			s.startWSClient(ctx)
		}
	} else if s.wsClient != nil {
		nlog.Core().Info("push discovery: control plane disabled push, switching to polling")
		if s.wsCancel != nil {
			s.wsCancel()
		}
		s.metricsMu.Lock()
		s.wsClient = nil
		s.wsDisconnectAt = time.Time{}
		s.metricsMu.Unlock()
		s.wsCancel = nil
	}
}

// handleWSEvent processes data events received via WebSocket
func (s *Service) handleWSEvent(ctx context.Context, event controlplane.Event) {
	switch event.Type {
	case controlplane.EventSyncConfig:
		if event.Config == nil {
			return
		}
		newConfigHash := computeConfigHash(event.Config)
		if newConfigHash == s.lastConfigHash {
			return
		}
		if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), event.Config, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn("ws config validation failed, ignoring update", "error", err)
			return
		}
		// Initialize nodeLog on first config
		if s.nodeLog == nil {
			s.nodeLog = nlog.ForNode(event.Config.Protocol, event.Config.ServerPort)
		}
		s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(event.Users)))
		s.metricsMu.Lock()
		s.lastConfig = event.Config
		s.metricsMu.Unlock()
		s.lastConfigHash = newConfigHash
		s.applyRemoteOverrides(ctx, event.Config)
		s.applyChanges(ctx, true, false)

	case controlplane.EventSyncUsers:
		if event.Users == nil {
			return
		}
		newHash := computeUserHash(event.Users)
		if newHash == s.lastUserHash {
			return
		}
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users updated, %d users", len(event.Users)))
		}
		s.applyUserUpdate(ctx, event.Users, newHash)

	case controlplane.EventSyncUserDelta:
		if len(event.DeltaUsers) == 0 {
			return
		}
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("users delta: %s, %d users", event.DeltaAction, len(event.DeltaUsers)))
		}
		s.applyUserDelta(ctx, event.DeltaAction, event.DeltaUsers)

	case controlplane.EventSyncDevices:
		// Sync global device state
		if event.DeviceUsers != nil {
			s.kernel.UpdateGlobalDevices(event.DeviceUsers)
		}

	case controlplane.EventKickUser:
		// Panel-triggered force-close of a user's active connections.
		if len(event.KickUUIDs) == 0 {
			return
		}
		if s.nodeLog != nil {
			s.nodeLog.Info(fmt.Sprintf("kick user: %d users", len(event.KickUUIDs)))
		}
		for _, uuid := range event.KickUUIDs {
			if err := s.kernel.CloseUserConnections(ctx, uuid); err != nil {
				nlog.Core().Warn("kick user failed", "user", uuid, "error", err)
			}
		}

	default:
		nlog.Core().Debug(fmt.Sprintf("unknown ws event: %v", event.Type))
	}
}

// pullViaAPIAsync fetches config/users from the panel API in a background
// goroutine and sends the result to pullResults for the main goroutine to apply.
// poke asks the service loop for an immediate pull. Safe from any goroutine.
func (s *Service) poke() {
	select {
	case s.pokeCh <- struct{}{}:
	default: // one is already queued
	}
}

// pullOnPoke runs an immediate pull in response to a panel signal.
//
// If a pull is already in flight it may have read the panel's state before
// the change that triggered this signal, so its result cannot be trusted to
// include it. Ask again shortly instead of dropping the signal.
func (s *Service) pullOnPoke(ctx context.Context) {
	if s.pullActive.Load() {
		time.AfterFunc(pokeRetryDelay, s.poke)
		return
	}
	nlog.Core().Debug("pulling now on panel signal")
	s.pullViaAPIAsync(ctx)
}

// pokeRetryDelay is how soon a signal that arrived mid-pull is retried.
const pokeRetryDelay = 500 * time.Millisecond

// watchPanelEvents keeps the panel's signal stream open for the life of the
// service, reconnecting with backoff. It never affects correctness: polling
// runs regardless, the stream only shortens the wait.
func (s *Service) watchPanelEvents(ctx context.Context) {
	watcher, ok := s.source.(controlplane.EventWatcher)
	if !ok || !s.source.SupportsPolling() {
		return
	}
	const (
		minBackoff = time.Second
		maxBackoff = 30 * time.Second
		// An older panel has no stream at all; look again now and then in
		// case it gets upgraded, but do not hammer it.
		unsupportedBackoff = 5 * time.Minute
	)
	backoff := minBackoff
	for ctx.Err() == nil {
		started := time.Now()
		err := watcher.WatchEvents(ctx, func(string) { s.poke() })
		if ctx.Err() != nil {
			return
		}
		wait := backoff
		switch {
		case errors.Is(err, panel.ErrEventsUnsupported):
			wait = unsupportedBackoff
		case time.Since(started) > maxBackoff:
			// It was up for a while: this is an ordinary drop, start over.
			backoff, wait = minBackoff, minBackoff
		default:
			backoff = min(backoff*2, maxBackoff)
		}
		nlog.Core().Debug("panel event stream ended, reconnecting", "error", err, "in", wait)
		if !errors.Is(err, panel.ErrEventsUnsupported) {
			// The stream may have been down while something changed.
			s.poke()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (s *Service) pullViaAPIAsync(ctx context.Context) {
	if !s.source.SupportsPolling() {
		return
	}
	if !s.pullActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("pull already in progress, skipping")
		return
	}
	if s.pullBackoff.shouldSkip() {
		nlog.Core().Debug("skipping pull due to backoff")
		s.pullActive.Store(false)
		return
	}

	currentConfigHash := s.lastConfigHash
	certChanged := s.cert.CertRenewed()

	go func() {
		defer s.pullActive.Store(false)
		snapshot, err := s.source.Poll(ctx)
		if err != nil {
			s.pullLog.Fail(err)
			s.statPull.Fail(err)
			s.pullBackoff.onFailure()
			return
		}
		s.statPull.OK()
		s.pullLog.OK()
		s.pullBackoff.onSuccess()

		result := pullResult{certChanged: certChanged}
		if snapshot.Config != nil {
			result.config = snapshot.Config
			result.configHash = computeConfigHash(snapshot.Config)
			if result.configHash == currentConfigHash && !certChanged {
				result.config = nil
			}
		}
		if snapshot.Users != nil {
			result.users = snapshot.Users
			result.userHash = computeUserHash(snapshot.Users)
		}

		select {
		case s.pullResults <- result:
		case <-ctx.Done():
		}
	}()
}

// applyPullResult processes the result of an async pullViaAPI on the main goroutine.
func (s *Service) applyPullResult(ctx context.Context, result pullResult) {
	s.wsResyncPending.Store(false)
	configChanged := false

	if result.certChanged {
		nlog.Core().Info("certificate renewed, kernel restart needed")
		configChanged = true
	}

	if result.config != nil {
		if err := validateNodeRuntime(s.cfg, s.kernel.Protocols(), result.config, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn("runtime config validation failed", "error", err)
			result.config = nil
		} else {
			configChanged = true
			// Initialize or update node logger
			if s.nodeLog == nil {
				s.nodeLog = nlog.ForNode(result.config.Protocol, result.config.ServerPort)
			}
			s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(s.lastUsers)))
			s.metricsMu.Lock()
			s.lastConfig = result.config
			s.metricsMu.Unlock()
			s.lastConfigHash = result.configHash
			if s.applyRemoteOverrides(ctx, result.config) {
				configChanged = true
			}
		}
	}

	if result.users != nil {
		usersChanged := result.userHash != s.lastUserHash

		if usersChanged && !configChanged {
			s.applyUserUpdate(ctx, result.users, result.userHash)
		} else if usersChanged {
			s.updateUserState(result.users)
		}
	}

	if configChanged {
		s.applyChanges(ctx, true, false)
	}
}

// ─── User state helpers ─────────────────────────────────────────────────────

func (s *Service) updateUserState(users []model.UserSpec) {
	if users == nil {
		users = []model.UserSpec{}
	}
	_, _ = s.prepareUserState(users)
}

func (s *Service) prepareUserState(users []model.UserSpec) (prevUsers []model.UserSpec, prevHash string) {
	if users == nil {
		users = []model.UserSpec{}
	}

	s.metricsMu.RLock()
	prevUsers = append([]model.UserSpec(nil), s.lastUsers...)
	s.metricsMu.RUnlock()
	prevHash = s.lastUserHash

	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()

	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = computeUserHash(users)
	s.refreshACL()
	return prevUsers, prevHash
}

func (s *Service) restoreUserState(users []model.UserSpec, hash string) {
	if users == nil {
		users = []model.UserSpec{}
	}
	s.limiter.UpdateUsers(users)
	s.speedTracker.UpdateBuckets()
	s.metricsMu.Lock()
	s.lastUsers = append([]model.UserSpec(nil), users...)
	s.metricsMu.Unlock()
	s.lastUserHash = hash
	s.refreshACL()
}

// refreshACL recompiles the policy set from the current config and user list.
//
// This runs on every user-state change rather than only on config changes,
// because group membership travels with the users, not with the ACL config.
// A failed recompile leaves the previous policy live: dropping to "no policy"
// would quietly open a node the operator believes is locked down.
func (s *Service) refreshACL() {
	s.metricsMu.RLock()
	users := s.lastUsers
	s.metricsMu.RUnlock()

	var cfg *model.ACLConfig
	if s.lastConfig != nil {
		cfg = s.lastConfig.ACL
	}

	if err := s.acl.Update(cfg, users); err != nil {
		nlog.Core().Error("acl update rejected, keeping previous policy", "error", err)
	}
}

// startKernel starts (or restarts) the kernel with the given config/users and
// records the successfully applied state. Returns false on error.
func (s *Service) startKernel(nc *model.NodeSpec, users []model.UserSpec) bool {
	if err := s.kernel.Start(nc, users, s.cert.TLSCert()); err != nil {
		nlog.Core().Error("failed to start kernel", "error", err)
		s.lastStartErr = err
		return false
	}
	s.lastStartErr = nil

	s.appliedState.Config = nc
	s.appliedState.Users = users

	// Initialize node logger on first successful start
	if s.nodeLog == nil {
		s.nodeLog = nlog.ForNode(nc.Protocol, nc.ServerPort)
	}
	s.speedTracker.SetLogCallback(func(msg string) {
		fullMsg := fmt.Sprintf("speedtracker: %s active_limiters=%d", msg, s.speedTracker.LimitedUserCount())
		s.nodeLog.Info(fullMsg)
	})
	s.nodeLog.Info(fmt.Sprintf("started, %d users", len(users)))
	return true
}

// ensureRunning starts the kernel if it is not running and there are users +
// config available. Returns true if the kernel is running afterwards.
func (s *Service) ensureRunning() bool {
	if s.kernel.IsRunning() {
		return true
	}
	if len(s.lastUsers) > 0 && s.lastConfig != nil {
		return s.startKernel(s.lastConfig, s.lastUsers)
	}
	return false
}

// ─── User update entry points ───────────────────────────────────────────────

// applyUserUpdate replaces the full user set and hot-swaps the kernel.
// Called from WS sync.users and REST polling.
func (s *Service) applyUserUpdate(ctx context.Context, users []model.UserSpec, newHash string) {
	if !s.ensureRunning() {
		return
	}

	prevUsers, prevHash := s.prepareUserState(users)
	added, removed, err := s.kernel.UpdateUsers(users)
	if err != nil {
		nlog.Core().Warn(fmt.Sprintf("UpdateUsers failed, restarting kernel: %v", err))
		if !s.startKernel(s.lastConfig, users) {
			s.restoreUserState(prevUsers, prevHash)
		}
		return
	}
	if newHash != "" {
		s.lastUserHash = newHash
	}
	if s.nodeLog != nil && (added > 0 || removed > 0) {
		s.nodeLog.Info(fmt.Sprintf("users updated: +%d -%d", added, removed))
	}
}

// applyUserDelta applies an incremental user change (add or remove) directly
// via the kernel's atomic user API. Kernel updates run before updateUserState.
func (s *Service) applyUserDelta(ctx context.Context, action string, deltaUsers []model.UserSpec) {
	switch action {
	case "add":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		merged := mergeUsers(s.lastUsers, deltaUsers)

		if !s.ensureRunning() {
			return
		}

		for _, delta := range deltaUsers {
			for _, old := range s.lastUsers {
				if old.ID == delta.ID && old.UUID != delta.UUID {
					s.kernel.RemoveUsers([]model.UserSpec{old})
					break
				}
			}
		}

		prevUsers, prevHash := s.prepareUserState(merged)
		added, err := s.kernel.AddUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn(fmt.Sprintf("AddUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(merged); err != nil {
				nlog.Core().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				s.restoreUserState(prevUsers, prevHash)
				return
			}
		}
		if s.nodeLog != nil && added > 0 {
			s.nodeLog.Info(fmt.Sprintf("users added: +%d", added))
		}

	case "remove":
		// Defensive check for empty or nil deltaUsers
		if deltaUsers == nil || len(deltaUsers) == 0 {
			return
		}
		filtered := subtractUsers(s.lastUsers, deltaUsers)

		if !s.kernel.IsRunning() {
			return
		}

		prevUsers, prevHash := s.prepareUserState(filtered)
		removed, err := s.kernel.RemoveUsers(deltaUsers)
		if err != nil {
			nlog.Core().Warn(fmt.Sprintf("RemoveUsers failed: %v, falling back to UpdateUsers", err))
			if _, _, err := s.kernel.UpdateUsers(filtered); err != nil {
				nlog.Core().Error(fmt.Sprintf("UpdateUsers fallback failed: %v", err))
				s.restoreUserState(prevUsers, prevHash)
				return
			}
		}
		if s.nodeLog != nil && removed > 0 {
			s.nodeLog.Info(fmt.Sprintf("users removed: -%d", removed))
		}

	default:
		nlog.Core().Warn(fmt.Sprintf("unknown user delta action: %s", action))
	}
}

// mergeUsers overlays deltaUsers onto base (keyed by ID). New users are
// appended, existing users have their properties overwritten.
func mergeUsers(base, delta []model.UserSpec) []model.UserSpec {
	// Handle nil slices
	if base == nil {
		base = []model.UserSpec{}
	}
	if delta == nil {
		return base
	}

	m := make(map[int]model.UserSpec, len(base))
	for _, u := range base {
		m[u.ID] = u
	}
	for _, u := range delta {
		m[u.ID] = u
	}
	out := make([]model.UserSpec, 0, len(m))
	for _, u := range m {
		out = append(out, u)
	}
	return out
}

// subtractUsers returns base with all users in delta removed.
func subtractUsers(base, delta []model.UserSpec) []model.UserSpec {
	if base == nil {
		return nil
	}
	if delta == nil || len(delta) == 0 {
		return base
	}
	removeSet := make(map[int]struct{}, len(delta))
	for _, u := range delta {
		removeSet[u.ID] = struct{}{}
	}
	out := make([]model.UserSpec, 0, len(base))
	for _, u := range base {
		if _, ok := removeSet[u.ID]; !ok {
			out = append(out, u)
		}
	}
	return out
}

// applyChanges applies config changes to the kernel. User-only changes are
// handled by applyUserUpdate/applyUserDelta directly via the atomic user API.
func (s *Service) applyChanges(ctx context.Context, configChanged, usersChanged bool) {
	if !configChanged {
		return
	}

	// ACL lives outside the kernel, so it has to be refreshed even when the
	// kernel path below bails out (no users yet, or kernel stopped).
	s.refreshACL()

	if s.lastConfig == nil || len(s.lastUsers) == 0 {
		if len(s.lastUsers) == 0 {
			s.kernel.Stop()
			s.appliedState.Users = nil
		}
		return
	}

	// If config changed, delegate to kernel.Reload. The kernel implementation
	// decides whether to hot-swap users, reconstruct inbounds, or restart itself.
	if configChanged && s.kernel.IsRunning() {
		if err := s.kernel.Reload(s.lastConfig, s.lastUsers, s.cert.TLSCert()); err != nil {
			nlog.Core().Warn(fmt.Sprintf("reload failed, restarting: %v", err))
			s.startKernel(s.lastConfig, s.lastUsers)
		} else {
			s.appliedState.Config = s.lastConfig
			s.appliedState.Users = s.lastUsers
			if s.nodeLog != nil {
				s.nodeLog.Info(fmt.Sprintf("config updated, %d users", len(s.lastUsers)))
			}
		}
	} else if !s.kernel.IsRunning() {
		s.startKernel(s.lastConfig, s.lastUsers)
	}
}

func (s *Service) trackAndEnforce(ctx context.Context) {
	if !s.kernel.IsRunning() {
		return
	}

	traffic, aliveIPs, connCount, err := s.kernel.GetUserTraffic(ctx)
	if err != nil {
		nlog.Core().Debug("get user traffic failed", "error", err)
		return
	}

	s.tracker.Process(traffic, aliveIPs, connCount)

	// Auto-mitigation: throttle / kick users driving sustained heavy traffic.
	s.applyAutoThrottle(ctx)

	// Only log stats if there's actual traffic or connections
	if connCount > 0 || len(traffic) > 0 {
		if s.nodeLog != nil {
			s.nodeLog.Debug(fmt.Sprintf("tracker: %d conns, %d users online", connCount, len(traffic)))
		} else {
			nlog.TrackerStats(connCount, len(traffic))
		}
	}
}

// applyAutoThrottle evaluates each user's current throughput against the
// panel-pushed auto-mitigation policy and throttles / kicks / releases as the
// engine decides. It always runs the engine (even when the policy is disabled)
// so lingering penalties get released; it early-returns only when the policy is
// off AND no user is currently tracked.
func (s *Service) applyAutoThrottle(ctx context.Context) {
	s.metricsMu.RLock()
	var at *model.AutoThrottleConfig
	if s.lastConfig != nil {
		at = s.lastConfig.AutoThrottle
	}
	s.metricsMu.RUnlock()

	if at == nil && !s.autoThrottle.Active() {
		return
	}

	interval := int64(s.cfg.Node.TrackInterval)
	if interval <= 0 {
		interval = 1
	}

	var p limiter.AutoThrottleParams
	if at != nil {
		p = limiter.AutoThrottleParams{
			ThresholdBps:    int64(at.ThresholdMbps) * 1_000_000 / 8,
			TriggerCycles:   at.TriggerCycles,
			PenaltyBps:      at.PenaltyMbps * 1_000_000 / 8,
			KickAfterCycles: at.KickAfterCycles,
			Release:         time.Duration(at.ReleaseSeconds) * time.Second,
		}
	}

	// Per-user throughput this cycle, in bytes/sec.
	delta := s.tracker.PerUserSpeed()
	speeds := make(map[int]int64, len(delta))
	for uid, d := range delta {
		speeds[uid] = (d[0] + d[1]) / interval
	}

	dec := s.autoThrottle.Evaluate(time.Now(), p, speeds)

	for uid, bps := range dec.Throttle {
		s.speedTracker.SetPenalty(uid, bps)
	}
	for _, uid := range dec.Clear {
		s.speedTracker.ClearPenalty(uid)
	}
	if len(dec.Throttle) > 0 || len(dec.Clear) > 0 {
		uuidByID := s.userUUIDByID()
		if len(dec.Throttle) > 0 {
			names := make([]string, 0, len(dec.Throttle))
			for uid := range dec.Throttle {
				names = append(names, uuidOrFallback(uuidByID, uid))
			}
			nlog.Core().Info("auto-throttle applied", "users", strings.Join(names, ","))
		}
		if len(dec.Clear) > 0 {
			names := make([]string, 0, len(dec.Clear))
			for _, uid := range dec.Clear {
				names = append(names, uuidOrFallback(uuidByID, uid))
			}
			nlog.Core().Info("auto-throttle released", "users", strings.Join(names, ","))
		}
	}
	if len(dec.Kick) > 0 {
		uuidByID := s.userUUIDByID()
		for _, uid := range dec.Kick {
			uuid := uuidByID[uid]
			if uuid == "" {
				continue
			}
			if err := s.kernel.CloseUserConnections(ctx, uuid); err != nil {
				nlog.Core().Warn("auto-throttle kick failed", "user", uuid, "error", err)
			} else {
				nlog.Core().Warn("auto-throttle kicked hot user", "user", uuid)
			}
		}
	}
}

// uuidOrFallback returns uuidByID[uid], falling back to a bare "user#<id>" tag
// when the ID isn't in the last applied user set (e.g. removed mid-penalty).
func uuidOrFallback(uuidByID map[int]string, uid int) string {
	if uuid, ok := uuidByID[uid]; ok && uuid != "" {
		return uuid
	}
	return fmt.Sprintf("user#%d", uid)
}

// userUUIDByID returns a userID→UUID map from the last applied user set.
func (s *Service) userUUIDByID() map[int]string {
	s.metricsMu.RLock()
	users := s.lastUsers
	s.metricsMu.RUnlock()
	m := make(map[int]string, len(users))
	for _, u := range users {
		m[u.ID] = u.UUID
	}
	return m
}

// pushReportAsync sends the report in a background goroutine so the select
// loop is never blocked by slow HTTP. Only one push runs at a time.
func (s *Service) pushReportAsync() {
	if !s.sink.SupportsReporting() {
		return
	}
	if !s.pushActive.CompareAndSwap(false, true) {
		nlog.Core().Debug("push already in progress, skipping")
		return
	}
	if s.pushBackoff.shouldSkip() {
		nlog.Core().Debug("skipping report due to backoff")
		s.pushActive.Store(false)
		return
	}

	traffic := s.tracker.FlushTraffic()
	aliveIPs := s.tracker.FlushAliveIPs()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()
	s.addDeviceProofReport(metrics)
	s.addCredentialSources(metrics)

	go func() {
		defer s.pushActive.Store(false)
		if err := s.sink.Report(controlplane.ReportPayload{Traffic: traffic, Alive: aliveIPs, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics}); err != nil {
			s.pushLog.Fail(err)
			s.statPush.Fail(err)
			if len(traffic) > 0 {
				s.tracker.RestoreTraffic(traffic)
			}
			if len(aliveIPs) > 0 {
				s.tracker.RestoreAliveIPs(aliveIPs)
			}
			s.pushBackoff.onFailure()
			return
		}
		s.pushBackoff.onSuccess()
		s.statPush.OK()
		s.pushLog.OK()
		nlog.ReportPushed(len(traffic), len(online))
	}()
}

// pushReportSync is used only during shutdown to ensure final data is sent.
func (s *Service) pushReportSync() {
	if !s.sink.SupportsReporting() {
		return
	}
	traffic := s.tracker.FlushTraffic()
	aliveIPs := s.tracker.FlushAliveIPs()
	online := s.tracker.CurrentOnline()
	status := monitor.Collect()
	metrics := s.buildMetrics(status)
	metrics["kernel_status"] = s.kernel.IsRunning()
	s.addDeviceProofReport(metrics)
	s.addCredentialSources(metrics)

	if err := s.sink.Report(controlplane.ReportPayload{Traffic: traffic, Alive: aliveIPs, Online: online, CPU: status.CPU, Mem: [2]uint64{status.MemTotal, status.MemUsed}, Swap: [2]uint64{status.SwapTotal, status.SwapUsed}, Disk: [2]uint64{status.DiskTotal, status.DiskUsed}, Metrics: metrics}); err != nil {
		nlog.Core().Warn("failed to push final report", "error", err)
	}
}

// agentVersion 是当前运行的二进制版本，由 main 通过 SetVersion 注入，用于上报面板做版本检测。
var agentVersion = "dev"

// SetVersion 在启动时由 main 设置一次。
func SetVersion(v string) {
	if v != "" {
		agentVersion = v
	}
}

// Version 返回当前二进制版本。给机器编排器用 —— 它也要上报版本、也要比对升级目标，
// 但它不持有任何 Service（一台机器可以一个节点都没有）。
func Version() string { return agentVersion }

// accessLogPusher is the optional capability a control plane exposes to forward
// per-connection access records, report agent state, and receive control
// directives (enabled toggle + desired upgrade target). Only the panel
// control plane implements it.
type accessLogPusher interface {
	PushAccessLog(records []map[string]any, agent map[string]any) (enabled *bool, updateTo string, kick []string, err error)
}

// pushAccessLogAsync drains buffered access records and ships them to the panel
// together with agent state (version + load). It applies the panel-desired
// per-node toggle and triggers a self-update when the panel requests a different
// version. Runs every report cycle even when idle, so the panel can remotely
// enable/disable and upgrade the node.
func (s *Service) pushAccessLogAsync() {
	pusher, ok := s.sink.(accessLogPusher)
	if !ok {
		return
	}
	records := s.kernel.DrainAccessLog() // 可能为空：此时仅作为开关/版本轮询
	// 本机统计接口开启时，另外折算一份聚合（只读 records，不改变下面推面板的内容）
	localstats.AddAccess(records)
	logs := make([]map[string]any, 0, len(records))
	aclRecords := 0
	for _, r := range records {
		entry := map[string]any{
			"time":           r.Time,
			"user_id":        r.UserID,
			"source_ip":      r.SourceIP,
			"dest_host":      r.DestHost,
			"dest_port":      r.DestPort,
			"network":        r.Network,
			"upload_bytes":   r.Upload,
			"download_bytes": r.Download,
			"duration_ms":    r.DurationMs,
			"reason":         r.Reason,
		}
		// ACL 字段只在判定记录上出现，普通访问日志不带 —— 面板据此区分两类记录。
		if r.IsACL() {
			entry["acl_mode"] = r.ACLMode
			entry["acl_action"] = r.ACLAction
			entry["acl_rule"] = r.ACLRule
			aclRecords++
		}
		logs = append(logs, entry)
	}
	agent := map[string]any{
		"version":            agentVersion,
		"active_connections": s.tracker.ActiveConnections(),
		"online_users":       len(s.tracker.CurrentOnline()),
		// acl_denials 是精确累计值，acl_records 是本轮带上来的样本数。
		// 缓冲满时后者会小于前者的增量，面板应当用 acl_denials 算影响面，
		// 用样本记录看细节 —— 否则灰度期的判断会建立在被截断的数据上。
		"acl_mode":    s.acl.Mode().String(),
		"acl_denials": s.kernel.ACLDenials(),
		"acl_records": aclRecords,
	}
	go func() {
		enabled, updateTo, kick, err := pusher.PushAccessLog(logs, agent)
		if err != nil {
			s.accessLog.Fail(err, "records", len(logs))
			return
		}
		s.accessLog.OK()
		// 面板是开关权威来源：每轮按面板返回值同步本地状态
		if enabled != nil {
			s.kernel.SetAccessLogEnabled(*enabled)
			s.accessLogOn.Store(*enabled)
		}
		// 面板请求升级到不同版本时，触发一次自更新
		if updateTo != "" && updateTo != agentVersion {
			s.triggerSelfUpdate(updateTo)
		}
		// 面板下发的强制下线指令（HTTP/REST 模式下的踢人通道，WS 用 kick.user 事件）。
		// 面板每次轮询返回待踢 UUID；若持续返回同一 UUID 相当于持续封禁（新连接会被反复关闭）。
		for _, uuid := range kick {
			if uuid == "" {
				continue
			}
			if err := s.kernel.CloseUserConnections(context.Background(), uuid); err != nil {
				nlog.Core().Warn("kick user (accesslog channel) failed", "user", uuid, "error", err)
			}
		}
	}()
}

// globalSelfUpdate 是进程级（而非单个 Service）的自更新互斥。机器模式下一个进程跑多个
// 节点实例，它们共用同一个二进制；任一实例触发升级即重启整进程，所以必须全进程只跑一次。
var globalSelfUpdate atomic.Bool

// triggerSelfUpdate launches the CLI's `upgrade` detached from this service's systemd
// cgroup (via systemd-run --scope), so the upgrade's `systemctl restart` doesn't
// kill the upgrade process itself. Process-wide guarded: in machine mode multiple
// node instances share one binary, only one upgrade may run.
func (s *Service) triggerSelfUpdate(targetVersion string) { TriggerSelfUpdate(targetVersion) }

// TriggerSelfUpdate 是上面那段的包级入口，机器编排器（它没有 Service）也要用。
func TriggerSelfUpdate(targetVersion string) {
	// 自更新依赖 systemd（systemd-run 脱离 cgroup、xbctl upgrade 里 systemctl restart）。
	// 版本由外部管理（LB_NODE_SELF_UPDATE=0，如 Tunnova 插件自己下载 / 校验内核）或者机器上
	// 根本没有 systemd（procd 等）时不升级：每个目标版本只提示一次，不再每个上报周期报 ERROR。
	if selfUpdateDisabled() {
		noteUpdateTarget(targetVersion, "self-update disabled, version is managed externally")
		return
	}
	if _, err := exec.LookPath("systemd-run"); err != nil {
		noteUpdateTarget(targetVersion, "self-update unavailable: systemd-run not found")
		return
	}
	if !globalSelfUpdate.CompareAndSwap(false, true) {
		return
	}
	nlog.Core().Warn("self-update requested by panel", "from", agentVersion, "to", targetVersion)
	// **CLI 名字不能写死**：一台机器上并存两套 agent 时（迁移期新旧共存），
	// 写死 "xbctl" 会让新 agent 的自升级去升老 agent —— 而且这是面板下发触发的，
	// 没人在场。安装脚本会把 LB_NODE_CLI 写进 systemd 单元。
	cli := strings.TrimSpace(os.Getenv("LB_NODE_CLI"))
	if cli == "" {
		cli = "xbctl"
	}
	cmd := exec.Command("systemd-run", "--scope", "--collect",
		cli, "upgrade", "--version", targetVersion)
	if err := cmd.Start(); err != nil {
		nlog.Core().Error("self-update launch failed", "error", err)
		globalSelfUpdate.Store(false)
		return
	}
	// 不 Wait：升级进程在独立 scope 里跑，会重启本服务（本进程随之退出）
	_ = cmd.Process.Release()
}

// selfUpdateDisabled reports whether LB_NODE_SELF_UPDATE turns panel-driven
// self-update off ("0", "off", "false", "no", "disabled").
func selfUpdateDisabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("LB_NODE_SELF_UPDATE"))) {
	case "0", "off", "false", "no", "disabled":
		return true
	}
	return false
}

var (
	updateNoticeMu   sync.Mutex
	updateNoticeLast string
)

// noteUpdateTarget logs (once per target version) that the panel asked for an
// upgrade we won't perform, and writes the target to LB_NODE_UPDATE_HINT_FILE
// (if set) so whatever manages the binary can offer the update.
func noteUpdateTarget(target, msg string) {
	updateNoticeMu.Lock()
	defer updateNoticeMu.Unlock()
	if target == updateNoticeLast {
		return
	}
	updateNoticeLast = target
	nlog.Core().Info(msg, "current", agentVersion, "panel_target", target)
	if f := strings.TrimSpace(os.Getenv("LB_NODE_UPDATE_HINT_FILE")); f != "" {
		tmp := f + ".tmp"
		if err := os.WriteFile(tmp, []byte(target+"\n"), 0o644); err == nil {
			_ = os.Rename(tmp, f)
		}
	}
}

// buildMetrics aggregates node-level metrics to be reported to the panel.
// This includes active connections, per-core CPU, GC stats, API call stats,
// WebSocket status, and limiter hit counts.
func (s *Service) buildMetrics(status monitor.Status) map[string]interface{} {
	s.metricsMu.RLock()
	lastUsers := s.lastUsers
	wsClient := s.wsClient
	s.metricsMu.RUnlock()

	m := make(map[string]interface{})
	online := s.tracker.CurrentOnline()

	m["uptime"] = status.Uptime
	m["goroutines"] = status.Goroutines

	// The certificate this node is serving, so the panel can warn before it
	// expires (and say which node) instead of users finding out.
	if s.cert != nil {
		if info := s.cert.Info(); info != nil {
			m["tls_cert"] = info
		}
	}

	// Active connections (last measured during tracker.Process()).
	m["active_connections"] = s.tracker.ActiveConnections()
	m["total_connections"] = s.tracker.TotalConnections()
	m["active_users"] = len(online)
	m["total_users"] = len(lastUsers)

	// Speed
	m["inbound_speed"] = s.tracker.InboundSpeed()
	m["outbound_speed"] = s.tracker.OutboundSpeed()

	// Per-user speed: surface the top talkers so the panel can spot who is
	// currently driving traffic (for throttling / kicking). Bytes/second.
	if top := s.topUserSpeed(topUserSpeedN); len(top) > 0 {
		m["top_user_speed"] = top
	}

	// Per-user connection count: surfaces connection-flood abuse (many conns,
	// low bytes) that the speed view alone would miss.
	if conns := s.topUserConns(topUserSpeedN); len(conns) > 0 {
		m["top_user_conns"] = conns
	}

	// Per-core CPU usage (if available).
	if len(status.CPUPerCore) > 0 {
		m["cpu_per_core"] = status.CPUPerCore
	}

	m["load"] = map[string]interface{}{
		"load1":  status.Load1,
		"load5":  status.Load5,
		"load15": status.Load15,
	}

	// Speed Limiter metrics
	m["speed_limiter"] = map[string]interface{}{
		"has_limits":      s.speedTracker.HasLimits(),
		"limited_users":   s.speedTracker.LimitedUserCount(),
		"penalized_users": s.speedTracker.PenalizedCount(),
		"penalized_uids":  s.speedTracker.PenalizedUserIDs(), // who, not just how many
	}

	// GC metrics.
	m["gc"] = map[string]interface{}{
		"num_gc":        status.NumGC,
		"last_pause_ms": status.LastPauseMS,
	}

	// API metrics.
	api := s.source.Metrics()
	m["api"] = map[string]interface{}{
		"success": api.Success,
		"failure": api.Failure,
	}

	// WebSocket status.
	wsEnabled := wsClient != nil
	wsConnected := wsEnabled && wsClient.IsConnected()
	m["ws"] = map[string]interface{}{
		"enabled":   wsEnabled,
		"connected": wsConnected,
	}

	// Limiter metrics.
	lm := s.limiter.SnapshotMetrics()
	m["limits"] = map[string]interface{}{
		"device_limit_events": lm.DeviceLimitEvents,
		"speed_limited_users": s.speedTracker.LimitedUserCount(),
	}

	return m
}

// topUserSpeedN caps how many top talkers are reported in metrics, bounding
// payload size on nodes with many concurrent users.
const topUserSpeedN = 20

// topUserSpeed returns the top-N users by current traffic rate, as
// [uid, upload_bps, download_bps] triples sorted by total rate descending.
// Rate is derived from the last track cycle's delta divided by the track
// interval. Returns nil when no user has traffic this cycle.
func (s *Service) topUserSpeed(n int) [][3]int64 {
	delta := s.tracker.PerUserSpeed()
	if len(delta) == 0 {
		return nil
	}

	interval := int64(s.cfg.Node.TrackInterval)
	if interval <= 0 {
		interval = 1
	}

	rates := make([][3]int64, 0, len(delta))
	for uid, d := range delta {
		up := d[0] / interval
		down := d[1] / interval
		if up == 0 && down == 0 {
			continue
		}
		rates = append(rates, [3]int64{int64(uid), up, down})
	}
	if len(rates) == 0 {
		return nil
	}

	sort.Slice(rates, func(i, j int) bool {
		return rates[i][1]+rates[i][2] > rates[j][1]+rates[j][2]
	})
	if len(rates) > n {
		rates = rates[:n]
	}
	return rates
}

// userConnCounter is the optional capability a kernel exposes to report
// per-user active connection counts. Only sing-box implements it; kernels
// without support are simply skipped.
type userConnCounter interface {
	GetUserConnCounts() map[int]int
}

// topUserConns returns the top-N users by active connection count, as
// [uid, conns] pairs sorted descending. Returns nil when the kernel doesn't
// support per-user connection counts or no user has connections.
func (s *Service) topUserConns(n int) [][2]int64 {
	counter, ok := s.kernel.(userConnCounter)
	if !ok {
		return nil
	}
	counts := counter.GetUserConnCounts()
	if len(counts) == 0 {
		return nil
	}

	pairs := make([][2]int64, 0, len(counts))
	for uid, c := range counts {
		pairs = append(pairs, [2]int64{int64(uid), int64(c)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i][1] > pairs[j][1]
	})
	if len(pairs) > n {
		pairs = pairs[:n]
	}
	return pairs
}

// computeConfigHash returns a deterministic hash of the node config.
// It uses JSON marshaling to ensure all fields are captured, ensuring that
// any configuration change correctly triggers a kernel reload.
func computeConfigHash(cfg *model.NodeSpec) string {
	if cfg == nil {
		return ""
	}
	h := sha256.New()
	// We marshal the entire config to be safe. Node config updates are low-frequency,
	// so the robustness of capturing all fields outweighs the micro-performance of manual hashing.
	data, _ := json.Marshal(cfg)
	h.Write(data)
	// ACL is tagged json:"-" so that kernel.ComputeHash cannot see it — a
	// policy edit must never restart xray. It still has to reach this hash,
	// or the service would not notice a panel push that only changed ACL.
	if cfg.ACL != nil {
		aclData, _ := json.Marshal(cfg.ACL)
		h.Write(aclData)
	}
	// Same story for the device proof setting: out of the kernel hash, but a
	// mode change still has to be noticed here.
	if cfg.DeviceProof != nil {
		dpData, _ := json.Marshal(cfg.DeviceProof)
		h.Write(dpData)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// computeUserHash returns a deterministic hash of the user list for change detection.
// Uses direct byte encoding instead of binary.Write to avoid reflection overhead.
func computeUserHash(users []model.UserSpec) string {
	sorted := make([]model.UserSpec, len(users))
	copy(sorted, users)
	// By (ID, UUID): several entries can share an ID (one per credential).
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].ID != sorted[j].ID {
			return sorted[i].ID < sorted[j].ID
		}
		return sorted[i].UUID < sorted[j].UUID
	})

	h := sha256.New()
	var buf [8]byte
	for _, u := range sorted {
		binary.LittleEndian.PutUint64(buf[:], uint64(u.ID))
		h.Write(buf[:])
		io.WriteString(h, u.UUID)
		binary.LittleEndian.PutUint64(buf[:], uint64(u.SpeedLimit))
		h.Write(buf[:])
		binary.LittleEndian.PutUint64(buf[:], uint64(u.DeviceLimit))
		h.Write(buf[:])
		// ACL group membership rides along with the user record, so a
		// re-grouped user has to register as a user change or the new policy
		// would never be compiled.
		for _, g := range u.ACLGroups {
			io.WriteString(h, "\x00")
			io.WriteString(h, g)
		}
		// A session that logs in, logs out or re-enrols changes which device
		// keys the node must accept, without changing anything else about
		// the user.
		// A newly revoked credential has to reach the kernel even when the
		// set of valid credentials did not change in this round.
		for _, c := range u.RevokedCredentials {
			io.WriteString(h, "\x03")
			io.WriteString(h, c)
		}
		for _, k := range u.DeviceProofs {
			io.WriteString(h, "\x01")
			io.WriteString(h, k.SID)
			io.WriteString(h, "\x00")
			io.WriteString(h, k.PubKey)
		}
		// Being put on or taken off the no-proof allowlist changes who the
		// node lets through, and nothing else about the user.
		if u.DeviceProofExempt {
			io.WriteString(h, "\x02")
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ─── Device management ──────────────────────────────────────────────────

// sendDeviceBatch reports local device snapshot to panel via WS.
func (s *Service) sendDeviceBatch() {
	if s.wsClient == nil || !s.wsClient.IsConnected() {
		return
	}

	devices := s.tracker.FlushAliveIPs()
	// FlushAliveIPs returns nil if no changes since last flush
	if devices == nil {
		nlog.Core().Debug("device snapshot unchanged, skipping")
		return
	}
	s.sink.ReportDevices(s.wsClient, devices)
	nlog.Core().Debug("device snapshot sent", "users", len(devices))
}

// reportDevices periodically reports device snapshot to panel.
func (s *Service) reportDevices() {
	s.sendDeviceBatch()
}

// ─── Runtime validation ─────────────────────────────────────────────────

func validateNodeRuntime(cfg *config.Config, kcfgSupported []string, spec *model.NodeSpec, tls kernel.TLSCert) error {
	if spec == nil {
		return fmt.Errorf("node spec is nil")
	}
	if !containsString(kcfgSupported, spec.Protocol) {
		return fmt.Errorf("protocol %q is not supported by kernel %q", spec.Protocol, cfg.Kernel.Type)
	}
	if err := validateTLSRequirements(spec, tls, cfgKernelType(cfg)); err != nil {
		return err
	}
	if err := validateRuntimeCertConfig(spec); err != nil {
		return err
	}
	return nil
}

func validateTLSRequirements(spec *model.NodeSpec, tls kernel.TLSCert, kernelType string) error {
	needsCert := false
	switch spec.Protocol {
	case "hysteria", "hysteria2", "tuic", "anytls":
		needsCert = true
	case "trojan":
		if spec.TLS != 2 {
			needsCert = true
		}
	}
	if needsCert && !hasUsableTLSConfig(spec, tls) {
		return fmt.Errorf("protocol %q requires TLS certificate files", spec.Protocol)
	}
	if spec.TLS == 2 {
		if err := validateRealityRequirements(spec, kernelType); err != nil {
			return err
		}
	}
	return nil
}

func hasUsableTLSConfig(spec *model.NodeSpec, tls kernel.TLSCert) bool {
	if tls.HasCert() {
		return true
	}
	if spec == nil || spec.CertConfig == nil {
		return false
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	switch mode {
	case "self":
		return true
	case "content":
		return strings.TrimSpace(spec.CertConfig.CertContent) != "" && strings.TrimSpace(spec.CertConfig.KeyContent) != ""
	case "file":
		return strings.TrimSpace(spec.CertConfig.CertFile) != "" && strings.TrimSpace(spec.CertConfig.KeyFile) != ""
	case "http":
		return strings.TrimSpace(spec.CertConfig.Domain) != ""
	case "dns":
		return strings.TrimSpace(spec.CertConfig.Domain) != "" && strings.TrimSpace(spec.CertConfig.DNSProvider) != ""
	default:
		return false
	}
}

func validateRuntimeCertConfig(spec *model.NodeSpec) error {
	if spec == nil || spec.CertConfig == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(spec.CertConfig.CertMode))
	if mode != "dns" {
		return nil
	}
	provider := strings.TrimSpace(spec.CertConfig.DNSProvider)
	if provider == "" {
		return fmt.Errorf("dns cert mode requires cert_config.dns_provider")
	}
	if _, ok := dnsproviders.Get(provider); !ok {
		return fmt.Errorf("unsupported cert_config.dns_provider %q (supported: %s)", provider, strings.Join(dnsproviders.CanonicalNames(), ", "))
	}
	return nil
}

func validateRealityRequirements(spec *model.NodeSpec, _ string) error {
	if spec.TLSSettings == nil {
		return fmt.Errorf("reality tls requires tls_settings")
	}
	privateKey := strings.TrimSpace(stringValue(spec.TLSSettings["private_key"]))
	serverName := strings.TrimSpace(stringValue(spec.TLSSettings["server_name"]))
	dest := strings.TrimSpace(stringValue(spec.TLSSettings["dest"]))
	if privateKey == "" {
		return fmt.Errorf("reality tls requires tls_settings.private_key")
	}
	if serverName == "" && dest == "" {
		return fmt.Errorf("reality tls requires tls_settings.server_name or tls_settings.dest")
	}
	return nil
}

func cfgKernelType(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(cfg.Kernel.Type))
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func stringValue(v any) string {
	switch value := v.(type) {
	case string:
		return value
	default:
		return ""
	}
}

// dialStatser / deviceRejecter are optional kernel capabilities used by the
// local stats endpoint (sing-box only).
type dialStatser interface {
	DialStats() (total, fails uint64)
}

// unprovenDrainer is the kernel capability behind the device-proof report
// (sing-box only).
type unprovenDrainer interface {
	DrainDeviceProofUnproven() map[int]singbox.UnprovenStat
}

// addDeviceProofReport attaches who connected without a handshake device
// proof since the last report. Called only where a report is actually about
// to be sent: the tally is drained, so building metrics for anything else
// must not go through here.
func (s *Service) addDeviceProofReport(metrics map[string]interface{}) {
	d, ok := s.kernel.(unprovenDrainer)
	if !ok {
		return
	}
	stats := d.DrainDeviceProofUnproven()
	if len(stats) == 0 {
		return
	}
	users := make(map[string]singbox.UnprovenStat, len(stats))
	for uid, st := range stats {
		users[strconv.Itoa(uid)] = st
	}
	metrics["device_proof_unproven"] = users
}

// credentialSourcer is the kernel capability behind the credential-source
// report (sing-box only).
type credentialSourcer interface {
	CredentialSources() map[string][]string
}

// addCredentialSources attaches where each credential is currently in use
// from. A snapshot, not a tally: nothing is reset by reading it.
func (s *Service) addCredentialSources(metrics map[string]interface{}) {
	c, ok := s.kernel.(credentialSourcer)
	if !ok {
		return
	}
	if sources := c.CredentialSources(); len(sources) > 0 {
		metrics["cred_sources"] = sources
	}
}

type deviceRejecter interface {
	DeviceRejects() map[int]singbox.DeviceRejectStat
}

// StatsView implements localstats.NodeSource. Called by the stats sampler
// every 10 s (only when the endpoint is enabled): tracker data is a
// lock-free snapshot, the rest are short read locks / atomics.
func (s *Service) StatsView() localstats.NodeView {
	v := localstats.NodeView{
		ID:            s.cfg.Panel.NodeID,
		Kernel:        cfgKernelType(s.cfg),
		Running:       s.kernel.IsRunning(),
		TrackInterval: s.cfg.Node.TrackInterval,
		Tracker:       s.tracker.View(),
		AccessLog:     s.accessLogOn.Load(),
		Pull:          s.statPull.Snapshot(),
		Push:          s.statPush.Snapshot(),
		WS:            -1,
	}
	s.metricsMu.RLock()
	if s.lastConfig != nil {
		v.Protocol, v.Port = s.lastConfig.Protocol, s.lastConfig.ServerPort
	}
	users, ws := s.lastUsers, s.wsClient
	s.metricsMu.RUnlock()
	if ws != nil {
		v.WS = 0
		if ws.IsConnected() {
			v.WS = 1
		}
	}
	v.Users = make(map[int]localstats.UserMeta, len(users))
	for _, u := range users {
		v.Users[u.ID] = localstats.UserMeta{UUID: u.UUID, DeviceLimit: u.DeviceLimit}
	}
	if v.Running {
		if c, ok := s.kernel.(userConnCounter); ok {
			v.UserConns = c.GetUserConnCounts()
		}
	}
	if d, ok := s.kernel.(dialStatser); ok {
		v.DialSupported = true
		v.DialTotal, v.DialFails = d.DialStats()
	}
	if r, ok := s.kernel.(deviceRejecter); ok {
		if m := r.DeviceRejects(); len(m) > 0 {
			v.Rejects = make(map[int]localstats.RejectStat, len(m))
			for uid, x := range m {
				v.Rejects[uid] = localstats.RejectStat{Count: x.Count, IPs: x.IPs}
			}
		}
	}
	return v
}

package probe

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/coder/websocket"
)

type AgentConn struct {
	HostID string
	Conn   *websocket.Conn
	SendMu sync.Mutex
}

func (a *AgentConn) SendJSON(v any) error {
	a.SendMu.Lock()
	defer a.SendMu.Unlock()
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return a.Conn.Write(ctx, websocket.MessageText, b)
}

type UIClient struct {
	Conn   *websocket.Conn
	SendCh chan []byte
}

// Hub manages connected probe agents, interaction-driven frequency scaling
// (idle 45s <-> active 1s), live UI WebSocket subscribers, remote commands,
// and hard-rule anomaly detection.
type Hub struct {
	store *Store
	hooks AnomalyHooks

	mu           sync.RWMutex
	agents       map[string]*AgentConn
	latest       map[string]*MetricsFrame
	ring         map[string][]HistoryPoint
	lastPersist  map[string]int64
	alertCool    map[string]int64
	alertStreak  map[string]int64
	streamActive map[string]bool

	// Interaction-driven frequency scaling state.
	uiActiveUntil int64 // unix timestamp until which live 1s lease is active
	liveMode      bool  // current mode pushed to agents (false=idle 45s, true=live 1s)

	uiMu      sync.RWMutex
	uiClients map[*UIClient]struct{}

	cmdMu   sync.Mutex
	pending map[string]chan CommandResult

	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewHub(store *Store, hooks AnomalyHooks) *Hub {
	h := &Hub{
		store:        store,
		hooks:        hooks,
		agents:       make(map[string]*AgentConn),
		latest:       make(map[string]*MetricsFrame),
		ring:         make(map[string][]HistoryPoint),
		lastPersist:  make(map[string]int64),
		alertCool:    make(map[string]int64),
		alertStreak:  make(map[string]int64),
		streamActive: make(map[string]bool),
		uiClients:    make(map[*UIClient]struct{}),
		pending:      make(map[string]chan CommandResult),
		stopCh:       make(chan struct{}),
	}
	go h.broadcastLoop()
	go h.pruneLoop()
	return h
}

func (h *Hub) Close() {
	h.stopOnce.Do(func() { close(h.stopCh) })
}

// Mode returns ("live"|"idle", reportIntervalSec).
func (h *Hub) Mode() (string, int) {
	pc := h.store.GetProbeConfig()
	h.mu.RLock()
	live := h.liveMode
	h.mu.RUnlock()
	if live {
		return "live", pc.ActiveIntervalSec
	}
	return "idle", pc.IdleIntervalSec
}

// SetLiveLease acquires/renews (enabled=true) or releases (enabled=false) the
// interactive 1s live push lease. Only pushes updated config to online agents
// when transitioning between idle (45s) and live (1s).
func (h *Hub) SetLiveLease(enabled bool, ttlSec int64) {
	if ttlSec <= 0 {
		ttlSec = DefaultLeaseTTLSec
	}
	now := time.Now().Unix()
	h.mu.Lock()
	if enabled {
		h.uiActiveUntil = now + ttlSec
	} else {
		h.uiActiveUntil = 0
	}
	h.mu.Unlock()
	h.reconcileLiveMode(now)
}

func (h *Hub) reconcileLiveMode(now int64) {
	h.uiMu.RLock()
	uiCount := len(h.uiClients)
	h.uiMu.RUnlock()

	h.mu.Lock()
	wantLive := uiCount > 0 || h.uiActiveUntil > now
	changed := wantLive != h.liveMode
	h.liveMode = wantLive
	var targets []*AgentConn
	if changed {
		targets = make([]*AgentConn, 0, len(h.agents))
		for _, ac := range h.agents {
			targets = append(targets, ac)
		}
	}
	h.mu.Unlock()

	if changed {
		for _, ac := range targets {
			h.sendConfigTo(ac, wantLive)
		}
	}
}

func (h *Hub) RegisterAgent(hostID string, conn *websocket.Conn) *AgentConn {
	ac := &AgentConn{HostID: hostID, Conn: conn}
	h.mu.Lock()
	if old, ok := h.agents[hostID]; ok {
		_ = old.Conn.Close(websocket.StatusNormalClosure, "replaced")
	}
	h.agents[hostID] = ac
	live := h.liveMode
	h.mu.Unlock()

	h.sendConfigTo(ac, live)
	return ac
}

func (h *Hub) sendConfigTo(ac *AgentConn, live bool) {
	pc := h.store.GetProbeConfig()
	interval := pc.IdleIntervalSec
	if live {
		interval = pc.ActiveIntervalSec
	}
	cfg, _ := json.Marshal(map[string]any{
		"ping_targets":        h.store.GetPingTargets(),
		"watchlist":           h.store.GetWatchlist(),
		"proc_watch":          live,
		"report_interval_sec": interval,
		"watch_interval_sec":  pc.WatchIntervalSec,
		"ping_interval_sec":   pc.PingIntervalSec,
	})
	_ = ac.SendJSON(Envelope{Type: "config", Payload: cfg})
}

func (h *Hub) UnregisterAgent(hostID string, ac *AgentConn) {
	h.mu.Lock()
	cur, ok := h.agents[hostID]
	removed := false
	if ok && cur == ac {
		delete(h.agents, hostID)
		delete(h.streamActive, hostID)
		removed = true
	}
	h.mu.Unlock()

	if removed {
		if host, err := h.store.GetHostByID(hostID); err == nil && host != nil {
			h.emitAnomaly(AnomalyEvent{
				HostID:   host.ID,
				HostName: host.Name,
				Rule:     "host_offline",
				Level:    "crit",
				Title:    fmt.Sprintf("%s 已离线", host.Name),
				Summary:  "探针连接已断开，请检查设备电源、网络或 Agent 状态。",
				TS:       time.Now().Unix(),
			})
		}
	}
}

func (h *Hub) HandleHello(hostID string, p HelloPayload, remoteIP string) {
	if err := h.store.UpdateHostHello(hostID, p, remoteIP); err != nil {
		log.Printf("[probe] update hello failed: %v", err)
	}
	if host, err := h.store.GetHostByID(hostID); err == nil && host != nil {
		_, _ = h.store.InsertAlert(AlertRecord{
			HostID:   host.ID,
			HostName: host.Name,
			Level:    "ok",
			Rule:     "host_online",
			Title:    fmt.Sprintf("%s 已上线", host.Name),
			Detail:   fmt.Sprintf("%s (%s/%s) Agent %s 已连接。", p.OSVersion, p.OS, p.Arch, p.AgentVersion),
			Resolved: true,
		})
	}
}

func (h *Hub) HandleMetrics(hostID string, frame MetricsFrame) {
	if frame.TS == 0 {
		frame.TS = time.Now().Unix()
	}
	host, err := h.store.GetHostByID(hostID)
	if err != nil || host == nil {
		return
	}
	memPct := 0.0
	if host.MemTotal > 0 {
		memPct = float64(frame.MemUsed) / float64(host.MemTotal) * 100
	}
	pt := HistoryPoint{
		TS:            frame.TS,
		CPUUsage:      frame.CPUUsage,
		MemPercent:    memPct,
		NetRxRate:     frame.NetRxRate,
		NetTxRate:     frame.NetTxRate,
		DiskReadRate:  frame.DiskReadRate,
		DiskWriteRate: frame.DiskWriteRate,
	}

	h.mu.Lock()
	fcopy := frame
	if prev := h.latest[hostID]; prev != nil {
		if len(fcopy.Processes) == 0 && len(prev.Processes) > 0 {
			fcopy.Processes = prev.Processes
		}
		if len(fcopy.Disks) == 0 && len(prev.Disks) > 0 {
			fcopy.Disks = prev.Disks
		}
		if len(fcopy.Temps) == 0 && len(prev.Temps) > 0 {
			fcopy.Temps = prev.Temps
		}
		if len(fcopy.Services) == 0 && len(prev.Services) > 0 {
			fcopy.Services = prev.Services
		}
		if len(fcopy.Pings) == 0 && len(prev.Pings) > 0 {
			fcopy.Pings = prev.Pings
		}
	}
	h.latest[hostID] = &fcopy
	buf := append(h.ring[hostID], pt)
	if len(buf) > 120 {
		buf = buf[len(buf)-120:]
	}
	h.ring[hostID] = buf
	shouldPersist := frame.TS-h.lastPersist[hostID] >= 60
	if shouldPersist {
		h.lastPersist[hostID] = frame.TS
	}
	h.mu.Unlock()

	if shouldPersist {
		_ = h.store.InsertHistory(hostID, pt)
		_ = h.store.TouchHostLastSeen(hostID, frame.TS)
	}

	h.evaluateHardRules(host, &frame, memPct)
}

func (h *Hub) HandleCommandResult(res CommandResult) {
	h.cmdMu.Lock()
	ch, ok := h.pending[res.ID]
	if ok {
		delete(h.pending, res.ID)
	}
	h.cmdMu.Unlock()
	if ok {
		select {
		case ch <- res:
		default:
		}
	}
}

func (h *Hub) SendCommand(hostID, action, target string) (CommandResult, error) {
	host, err := h.store.GetHostByID(hostID)
	if err != nil || host == nil {
		return CommandResult{}, errors.New("host not found")
	}
	if !host.AllowRemote {
		return CommandResult{}, errors.New("remote control disabled on control plane for this host")
	}
	if !host.AgentAllowRemote {
		return CommandResult{}, errors.New("agent was not started with --allow-remote")
	}

	h.mu.RLock()
	ac, ok := h.agents[hostID]
	h.mu.RUnlock()
	if !ok {
		return CommandResult{}, errors.New("host is offline")
	}

	cmdID := randHex(8)
	ch := make(chan CommandResult, 1)
	h.cmdMu.Lock()
	h.pending[cmdID] = ch
	h.cmdMu.Unlock()

	defer func() {
		h.cmdMu.Lock()
		delete(h.pending, cmdID)
		h.cmdMu.Unlock()
	}()

	payload, _ := json.Marshal(CommandPayload{ID: cmdID, Action: action, Target: target})
	if err := ac.SendJSON(Envelope{Type: "command", Payload: payload}); err != nil {
		_ = h.store.InsertAuditLog(AuditLog{
			HostID: host.ID, HostName: host.Name, Action: action, Target: target,
			OK: false, Message: "send failed: " + err.Error(),
		})
		return CommandResult{}, err
	}

	select {
	case res := <-ch:
		if res.OK {
			h.mu.Lock()
			if action == "stream_start" {
				h.streamActive[hostID] = true
			} else if action == "stream_stop" {
				h.streamActive[hostID] = false
			}
			h.mu.Unlock()
		}
		_ = h.store.InsertAuditLog(AuditLog{
			HostID: host.ID, HostName: host.Name, Action: action, Target: target,
			OK: res.OK, Message: res.Message,
		})
		return res, nil
	case <-time.After(12 * time.Second):
		_ = h.store.InsertAuditLog(AuditLog{
			HostID: host.ID, HostName: host.Name, Action: action, Target: target,
			OK: false, Message: "command timed out (12s)",
		})
		return CommandResult{}, errors.New("command timed out")
	}
}

func (h *Hub) BuildSnapshot() (SnapshotPayload, error) {
	hosts, err := h.store.ListHosts()
	if err != nil {
		return SnapshotPayload{}, err
	}
	th := h.store.GetThresholds()
	mode, interval := h.Mode()

	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make([]HostWithMetrics, 0, len(hosts))
	for _, host := range hosts {
		_, online := h.agents[host.ID]
		host.Online = online
		host.StreamActive = h.streamActive[host.ID]
		host.Token = "" // never expose host tokens in UI snapshots
		f := h.latest[host.ID]
		out = append(out, HostWithMetrics{
			Host:    host,
			Metrics: f,
			Status:  computeStatus(host, f, th),
		})
	}
	return SnapshotPayload{
		Type:              "snapshot",
		Mode:              mode,
		ReportIntervalSec: interval,
		Hosts:             out,
		TS:                time.Now().Unix(),
	}, nil
}

func computeStatus(host Host, f *MetricsFrame, th Thresholds) string {
	if !host.Online {
		return "off"
	}
	if f == nil {
		return "ok"
	}
	level := "ok"
	bump := func(l string) {
		if l == "crit" || (l == "warn" && level == "ok") {
			level = l
		}
	}
	if f.CPUUsage >= th.CPUCrit {
		bump("crit")
	} else if f.CPUUsage >= th.CPUWarn {
		bump("warn")
	}
	if host.MemTotal > 0 {
		mp := float64(f.MemUsed) / float64(host.MemTotal) * 100
		if mp >= th.MemCrit {
			bump("crit")
		} else if mp >= th.MemWarn {
			bump("warn")
		}
	}
	for _, d := range f.Disks {
		if d.Total > 0 {
			dp := float64(d.Used) / float64(d.Total) * 100
			if dp >= th.DiskCrit {
				bump("crit")
			} else if dp >= th.DiskWarn {
				bump("warn")
			}
		}
	}
	for _, t := range f.Temps {
		if t.Celsius >= th.TempCrit {
			bump("crit")
		} else if t.Celsius >= th.TempWarn {
			bump("warn")
		}
	}
	return level
}

func (h *Hub) RegisterUI(conn *websocket.Conn) *UIClient {
	c := &UIClient{
		Conn:   conn,
		SendCh: make(chan []byte, 4),
	}
	h.uiMu.Lock()
	h.uiClients[c] = struct{}{}
	h.uiMu.Unlock()

	// Opening the UI panel immediately switches agents from 45s idle -> 1s live.
	h.reconcileLiveMode(time.Now().Unix())

	// Push an immediate initial snapshot so the panel renders without waiting 1s.
	if snap, err := h.BuildSnapshot(); err == nil {
		if b, err := json.Marshal(snap); err == nil {
			select {
			case c.SendCh <- b:
			default:
			}
		}
	}

	go func() {
		defer func() {
			h.UnregisterUI(c)
			_ = conn.Close(websocket.StatusNormalClosure, "")
		}()
		for msg := range c.SendCh {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err := conn.Write(ctx, websocket.MessageText, msg)
			cancel()
			if err != nil {
				return
			}
		}
	}()
	return c
}

func (h *Hub) UnregisterUI(c *UIClient) {
	h.uiMu.Lock()
	if _, ok := h.uiClients[c]; ok {
		delete(h.uiClients, c)
		close(c.SendCh)
	}
	h.uiMu.Unlock()

	// Closing the last UI panel falls back to 45s idle heartbeat if no explicit lease holds.
	h.reconcileLiveMode(time.Now().Unix())
}

func (h *Hub) broadcastLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.reconcileLiveMode(time.Now().Unix())

			h.uiMu.RLock()
			nClients := len(h.uiClients)
			h.uiMu.RUnlock()
			if nClients == 0 {
				// Idle: zero JSON serialization and zero CPU work.
				continue
			}

			snap, err := h.BuildSnapshot()
			if err != nil {
				continue
			}
			msg, err := json.Marshal(snap)
			if err != nil {
				continue
			}
			h.uiMu.RLock()
			for c := range h.uiClients {
				select {
				case c.SendCh <- msg:
				default:
				}
			}
			h.uiMu.RUnlock()
		}
	}
}

func (h *Hub) pruneLoop() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			_ = h.store.PruneHistory(time.Now().Add(-7 * 24 * time.Hour).Unix())
		}
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/yetone/alma/server-go/internal/family"
	"github.com/yetone/alma/server-go/internal/router"
)

func TestInteractionDrivenFrequencyScaling(t *testing.T) {
	dir := t.TempDir()
	cfg := family.PrivateConfig{
		ProbeHosts: []family.PreseededHost{
			{ID: "emi", Name: "Home PC", Token: "tok_emi_1", AllowRemote: true, MoonlightHost: "100.77.24.48"},
		},
	}
	svc, err := Open(dir, cfg, AnomalyHooks{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer svc.Close()

	reg := router.New("all")
	svc.Register(reg)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ws := reg.LookupWS(r); ws != nil {
			ws.Handler.ServeHTTP(w, r)
			return
		}
		if rt := reg.Lookup(r); rt != nil {
			_ = rt.Handler(w, r, nil, false)
			return
		}
		http.NotFound(w, r)
	}))
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent?token=tok_emi_1"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	agentConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial agent ws: %v", err)
	}
	defer agentConn.Close(websocket.StatusNormalClosure, "")

	readConfigInterval := func() (int, bool) {
		t.Helper()
		_, raw, err := agentConn.Read(ctx)
		if err != nil {
			t.Fatalf("read config: %v", err)
		}
		var env Envelope
		if err := json.Unmarshal(raw, &env); err != nil || env.Type != "config" {
			t.Fatalf("expected config envelope, got %s", string(raw))
		}
		var p struct {
			ReportIntervalSec int  `json:"report_interval_sec"`
			ProcWatch         bool `json:"proc_watch"`
		}
		_ = json.Unmarshal(env.Payload, &p)
		return p.ReportIntervalSec, p.ProcWatch
	}

	// 1. Initial connection with no UI open -> idle 45s heartbeat, proc_watch=false.
	interval, pw := readConfigInterval()
	if interval != IdleReportIntervalSec || pw {
		t.Fatalf("expected idle %ds proc_watch=false, got %ds proc_watch=%v", IdleReportIntervalSec, interval, pw)
	}

	// 2. Open UI WebSocket (/ws/probe/ui) -> immediately switches agent to 1s live push!
	uiURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/probe/ui"
	uiConn, _, err := websocket.Dial(ctx, uiURL, nil)
	if err != nil {
		t.Fatalf("dial ui ws: %v", err)
	}

	interval, pw = readConfigInterval()
	if interval != ActiveReportIntervalSec || !pw {
		t.Fatalf("expected live %ds proc_watch=true, got %ds proc_watch=%v", ActiveReportIntervalSec, interval, pw)
	}

	// 3. Close UI WebSocket -> automatically falls back to 45s idle heartbeat!
	_ = uiConn.Close(websocket.StatusNormalClosure, "panel closed")
	interval, pw = readConfigInterval()
	if interval != IdleReportIntervalSec || pw {
		t.Fatalf("expected fallback to idle %ds proc_watch=false, got %ds proc_watch=%v", IdleReportIntervalSec, interval, pw)
	}
}

func TestHardAnomalyRulesAndCallbackHooks(t *testing.T) {
	dir := t.TempDir()
	cfg := family.PrivateConfig{
		ProbeHosts: []family.PreseededHost{
			{ID: "emi", Name: "Home PC", Token: "tok_emi_2"},
		},
	}

	var mu sync.Mutex
	var aiEvents, barkEvents, wxEvents []AnomalyEvent
	done := make(chan struct{}, 10)
	record := func(dst *[]AnomalyEvent) AnomalyHook {
		return func(_ context.Context, ev AnomalyEvent) {
			mu.Lock()
			*dst = append(*dst, ev)
			mu.Unlock()
			done <- struct{}{}
		}
	}

	svc, err := Open(dir, cfg, AnomalyHooks{
		OnAISummary:    record(&aiEvents),
		OnBarkNotify:   record(&barkEvents),
		OnWeixinNotify: record(&wxEvents),
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer svc.Close()

	// Send Hello so host has MemTotal.
	svc.Hub.HandleHello("emi", HelloPayload{Hostname: "Home-PC", MemTotal: 32 * 1024 * 1024 * 1024}, "127.0.0.1")

	// Feed metrics with:
	// - Abnormal traffic spike (120 MB/s > 80 MB/s threshold)
	// - Unknown high-CPU process ("suspicious_miner" at 85% CPU)
	svc.Hub.HandleMetrics("emi", MetricsFrame{
		TS:        time.Now().Unix(),
		CPUUsage:  95.0,
		NetRxRate: 120 * 1024 * 1024,
		Processes: []ProcessInfo{
			{PID: 9999, Name: "suspicious_miner", User: "root", CPU: 85.0, MemBytes: 512 * 1024 * 1024},
		},
	})

	// Wait for 2 rules * 3 hooks = 6 hook invocations.
	for i := 0; i < 6; i++ {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for anomaly hooks (%d/6 received)", i)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(aiEvents) < 2 || len(barkEvents) < 2 || len(wxEvents) < 2 {
		t.Fatalf("expected >=2 events on all 3 hooks, got ai=%d bark=%d wx=%d", len(aiEvents), len(barkEvents), len(wxEvents))
	}

	alerts, err := svc.Store.ListAlerts(20)
	if err != nil || len(alerts) < 2 {
		t.Fatalf("expected alerts persisted in sqlite, got len=%d err=%v", len(alerts), err)
	}
}

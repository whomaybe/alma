package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/yetone/alma/desktop-native/internal/api"
)

func TestHLDevicesRouteLifecycleAndFamilySwitch(t *testing.T) {
	var wsOpen atomic.Bool
	var wsClosed atomic.Bool
	var gotToken atomic.Value

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws/probe/ui":
			conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
			if err != nil {
				return
			}
			wsOpen.Store(true)
			defer func() {
				wsClosed.Store(true)
				_ = conn.Close(websocket.StatusNormalClosure, "")
			}()
			snap, _ := json.Marshal(api.ProbeSnapshot{
				Type:              "snapshot",
				Mode:              "live",
				ReportIntervalSec: 1,
				Hosts: []api.ProbeHostWithMetrics{
					{
						Host:   api.ProbeHost{ID: "emi", Name: "Home PC", Online: true, AllowRemote: true},
						Status: "ok",
					},
				},
			})
			_ = conn.Write(r.Context(), websocket.MessageText, snap)
			for {
				if _, _, err := conn.Read(r.Context()); err != nil {
					return
				}
			}
		case "/api/probe/alerts":
			_ = json.NewEncoder(w).Encode(map[string]any{"alerts": []api.ProbeAlert{}})
		case "/api/family/me":
			tok := r.Header.Get("X-Alma-Family-Token")
			gotToken.Store(tok)
			role := "admin"
			canRemote := true
			if tok == "afm_member_key" {
				role = "member"
				canRemote = false
			}
			_ = json.NewEncoder(w).Encode(api.FamilyIdentity{
				AccountID:        "acc1",
				Name:             "Tester",
				Role:             role,
				CanRemoteControl: canRemote,
			})
		case "/api/family/accounts":
			_ = json.NewEncoder(w).Encode(map[string]any{"accounts": []api.FamilyAccount{}})
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer ts.Close()

	a := New()
	a.post = func(fn func()) { fn() }
	a.client = api.NewClient(ts.URL)

	// 1. Entering /devices opens /ws/probe/ui and populates hosts in 1s live mode.
	a.cvEnter(hlDevicesRoute)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if wsOpen.Load() && len(a.hl.hosts) == 1 && a.hl.mode == "live" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !wsOpen.Load() || len(a.hl.hosts) != 1 || a.hl.mode != "live" {
		t.Fatalf("expected live snapshot on /devices, open=%v hosts=%d mode=%q", wsOpen.Load(), len(a.hl.hosts), a.hl.mode)
	}

	// 2. Leaving /devices immediately closes /ws/probe/ui so backend falls back to 45s idle.
	a.cvEnter("")
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !wsClosed.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	if !wsClosed.Load() {
		t.Fatalf("expected /ws/probe/ui to close when leaving /devices")
	}

	// 3. Family token switching propagates X-Alma-Family-Token and updates permissions.
	a.hlSwitchFamilyToken("afm_member_key")
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if a.hl.me.Role == "member" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if gotToken.Load() != "afm_member_key" || a.hl.me.Role != "member" || a.hl.me.CanRemoteControl {
		t.Fatalf("expected member identity with no remote control, tok=%v me=%+v", gotToken.Load(), a.hl.me)
	}
}

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/yetone/alma/server-go/internal/family"
	"github.com/yetone/alma/server-go/internal/httpx"
	"github.com/yetone/alma/server-go/internal/probe"
	"github.com/yetone/alma/server-go/internal/router"
)

// TestHLIsolatedPortE2E runs an isolated end-to-end verification on an ephemeral
// 127.0.0.1:0 port with a temporary dataDir (never touching ports 23001/23005).
func TestHLIsolatedPortE2E(t *testing.T) {
	dir := t.TempDir()
	cfgRaw := `{
		"device_name": "e2e-mac",
		"relay_url": "https://relay.example.invalid",
		"relay_token": "e2e_relay_tok",
		"accounts": [
			{"id": "owner", "name": "Owner", "role": "admin", "device_keys": [{"id": "dk_owner", "device_name": "Owner-Mac", "token": "tok_owner_e2e"}]},
			{"id": "alice", "name": "Alice", "role": "member", "device_keys": [{"id": "dk_alice", "device_name": "Alice-Phone", "token": "tok_alice_e2e"}]},
			{"id": "guest1", "name": "Guest", "role": "guest", "device_keys": [{"id": "dk_guest", "device_name": "Guest-iPad", "token": "tok_guest_e2e"}]}
		],
		"weixin_bindings": {"wx_alice_e2e": "alice"},
		"probe_hosts": [
			{"id": "emi", "name": "Home PC", "token": "tok_emi_e2e", "allow_remote": true, "moonlight_host": "100.77.24.48", "moonlight_app": "Desktop"}
		]
	}`
	if err := os.WriteFile(filepath.Join(dir, "private-config.json"), []byte(cfgRaw), 0o600); err != nil {
		t.Fatalf("write private-config: %v", err)
	}

	cfg := family.LoadPrivateConfig(dir)
	famSvc, err := family.Open(dir, cfg)
	if err != nil {
		t.Fatalf("family.Open: %v", err)
	}
	defer famSvc.Close()

	probeSvc, err := probe.Open(dir, cfg, probe.AnomalyHooks{})
	if err != nil {
		t.Fatalf("probe.Open: %v", err)
	}
	defer probeSvc.Close()

	reg := router.New("all")
	famSvc.Register(reg)
	probeSvc.Register(reg)
	// Lightweight dummy endpoints for shared/restricted route checks.
	reg.Handle(http.MethodGet, "/api/models", "e2e", false, func(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
		httpx.JSON(w, r, http.StatusOK, []string{"claude-sonnet"})
		return nil
	})
	reg.Handle(http.MethodGet, "/api/memories", "e2e", false, func(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
		httpx.JSON(w, r, http.StatusOK, []map[string]any{{"id": "m_owner"}, {"id": "m_alice"}})
		return nil
	})

	baseHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ws := reg.LookupWS(r); ws != nil {
			ws.Handler.ServeHTTP(w, r)
			return
		}
		rt := reg.Lookup(r)
		if rt == nil {
			httpx.Error(w, r, http.StatusNotFound, "not found")
			return
		}
		var body []byte
		if rt.WantBody && r.Body != nil {
			body, _ = io.ReadAll(r.Body)
		}
		_ = rt.Handler(w, r, body, false)
	})
	ts := httptest.NewServer(famSvc.Wrap(baseHandler))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Agent connects outbound -> receives idle 45s config, sends hello(allow_remote=true).
	agentWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent?token=tok_emi_e2e"
	agentConn, _, err := websocket.Dial(ctx, agentWSURL, nil)
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	defer agentConn.Close(websocket.StatusNormalClosure, "")

	readAgentEnv := func() probe.Envelope {
		t.Helper()
		_, raw, err := agentConn.Read(ctx)
		if err != nil {
			t.Fatalf("agent read: %v", err)
		}
		var env probe.Envelope
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatalf("unmarshal env: %v", err)
		}
		return env
	}

	env := readAgentEnv()
	if env.Type != "config" || !strings.Contains(string(env.Payload), `"report_interval_sec":45`) {
		t.Fatalf("expected initial 45s idle config, got %s %s", env.Type, string(env.Payload))
	}

	helloPayload, _ := json.Marshal(probe.HelloPayload{
		Hostname: "Home-PC", OS: "windows", Arch: "amd64", AllowRemote: true, MemTotal: 32 << 30,
	})
	helloEnv, _ := json.Marshal(probe.Envelope{Type: "hello", Payload: helloPayload})
	if err := agentConn.Write(ctx, websocket.MessageText, helloEnv); err != nil {
		t.Fatalf("write hello: %v", err)
	}

	// 2. Open /ws/probe/ui -> immediately scales to 1s live push; close -> falls back to 45s.
	uiWSURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/probe/ui?family_token=tok_owner_e2e"
	uiConn, _, err := websocket.Dial(ctx, uiWSURL, nil)
	if err != nil {
		t.Fatalf("dial ui ws: %v", err)
	}
	env = readAgentEnv()
	if env.Type != "config" || !strings.Contains(string(env.Payload), `"report_interval_sec":1`) {
		t.Fatalf("expected 1s live config when UI opens, got %s %s", env.Type, string(env.Payload))
	}
	_ = uiConn.Close(websocket.StatusNormalClosure, "done")
	env = readAgentEnv()
	if env.Type != "config" || !strings.Contains(string(env.Payload), `"report_interval_sec":45`) {
		t.Fatalf("expected 45s fallback config when UI closes, got %s %s", env.Type, string(env.Payload))
	}

	// 3. On-demand Sunshine stream_start / stream_stop round-trip via agent command channel.
	doJSON := func(method, path, token, body string) *http.Response {
		t.Helper()
		var rd io.Reader
		if body != "" {
			rd = bytes.NewBufferString(body)
		}
		req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, rd)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("X-Alma-Family-Token", token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	// Background mock agent responder for stream_start & stream_stop.
	agentDone := make(chan error, 1)
	go func() {
		for i := 0; i < 2; i++ {
			_, raw, err := agentConn.Read(ctx)
			if err != nil {
				agentDone <- err
				return
			}
			var e probe.Envelope
			_ = json.Unmarshal(raw, &e)
			if e.Type != "command" {
				i--
				continue
			}
			var cmd probe.CommandPayload
			_ = json.Unmarshal(e.Payload, &cmd)
			resPayload, _ := json.Marshal(probe.CommandResult{
				ID: cmd.ID, OK: true, Message: "ok:" + cmd.Action,
			})
			reply, _ := json.Marshal(probe.Envelope{Type: "command_result", Payload: resPayload})
			if err := agentConn.Write(ctx, websocket.MessageText, reply); err != nil {
				agentDone <- err
				return
			}
		}
		agentDone <- nil
	}()

	// Wait briefly for hello to persist AllowRemote.
	time.Sleep(50 * time.Millisecond)

	// Member (alice) CANNOT trigger stream_start -> 403.
	if resp := doJSON(http.MethodPost, "/api/probe/hosts/emi/stream", "tok_alice_e2e", `{"action":"start"}`); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for member stream_start, got %d", resp.StatusCode)
	}
	// Owner CAN trigger stream_start and stream_stop -> 200.
	respStart := doJSON(http.MethodPost, "/api/probe/hosts/emi/stream", "tok_owner_e2e", `{"action":"start"}`)
	if respStart.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(respStart.Body)
		t.Fatalf("owner stream_start status=%d body=%s", respStart.StatusCode, string(b))
	}
	respStop := doJSON(http.MethodPost, "/api/probe/hosts/emi/stream", "tok_owner_e2e", `{"action":"stop"}`)
	if respStop.StatusCode != http.StatusOK {
		t.Fatalf("owner stream_stop status=%d", respStop.StatusCode)
	}
	if err := <-agentDone; err != nil {
		t.Fatalf("mock agent stream responder: %v", err)
	}

	// 4. Three-tier boundaries: member vs guest + key revocation + memory dir isolation.
	_, _ = famSvc.CreateSharedNote("owner", "Family Only", "secret", false)
	_, _ = famSvc.CreateSharedNote("owner", "Guest Welcome", "wifi", true)

	// Member reads probe hosts (200); guest is blocked (403).
	if resp := doJSON(http.MethodGet, "/api/probe/hosts", "tok_alice_e2e", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("member GET /api/probe/hosts status=%d", resp.StatusCode)
	}
	if resp := doJSON(http.MethodGet, "/api/probe/hosts", "tok_guest_e2e", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("guest GET /api/probe/hosts expected 403, got %d", resp.StatusCode)
	}
	if resp := doJSON(http.MethodGet, "/api/memories", "tok_guest_e2e", ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("guest GET /api/memories expected 403, got %d", resp.StatusCode)
	}
	if resp := doJSON(http.MethodGet, "/api/models", "tok_guest_e2e", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("guest GET /api/models expected 200, got %d", resp.StatusCode)
	}

	// Revoke guest key -> 401 immediately.
	if resp := doJSON(http.MethodPost, "/api/family/keys/dk_guest/revoke", "tok_owner_e2e", ""); resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke guest key status=%d", resp.StatusCode)
	}
	if resp := doJSON(http.MethodGet, "/api/models", "tok_guest_e2e", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked guest key expected 401, got %d", resp.StatusCode)
	}

	// Memory dir & WeChat mapping check.
	if ownerID, ok := famSvc.ResolveWeixinOwner("wx_alice_e2e"); !ok || ownerID != "alice" {
		t.Fatalf("expected wx_alice_e2e -> alice, got %q ok=%v", ownerID, ok)
	}
	if _, err := famSvc.MemoryDir(""); err != family.ErrOwnerRequired {
		t.Fatalf("expected ErrOwnerRequired for empty owner_id, got %v", err)
	}
}

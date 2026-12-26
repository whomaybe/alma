package family

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/yetone/alma/server-go/internal/store"
)

func TestFamilyPerDeviceKeysAndRevocation(t *testing.T) {
	dir := t.TempDir()
	svc, err := Open(dir, PrivateConfig{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer svc.Close()

	acc, err := svc.CreateAccount("alice", "Alice", RoleMember, false, false)
	if err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if acc.CanRemoteControl || acc.CanTerminal {
		t.Fatalf("expected least-privilege member permissions, got remote=%v term=%v", acc.CanRemoteControl, acc.CanTerminal)
	}

	k1, tok1, err := svc.IssueDeviceKey("alice", "Alice-iPhone")
	if err != nil {
		t.Fatalf("IssueDeviceKey 1: %v", err)
	}
	_, tok2, err := svc.IssueDeviceKey("alice", "Alice-Mac")
	if err != nil {
		t.Fatalf("IssueDeviceKey 2: %v", err)
	}

	// Both keys resolve to Alice with least-privilege permissions.
	req1 := httptest.NewRequest(http.MethodGet, "/api/threads", nil)
	req1.Header.Set("Authorization", "Bearer "+tok1)
	id1, err := svc.Resolve(req1)
	if err != nil || id1.AccountID != "alice" || id1.DeviceID != k1.ID || id1.CanRemoteControl || id1.CanTerminal {
		t.Fatalf("unexpected id1=%+v err=%v", id1, err)
	}

	// Revoke key 1 only -> key 1 rejected, key 2 still works!
	if err := svc.RevokeDeviceKey(k1.ID); err != nil {
		t.Fatalf("RevokeDeviceKey: %v", err)
	}
	if _, err := svc.Resolve(req1); err == nil {
		t.Fatalf("expected revoked key 1 to fail")
	}
	req2 := httptest.NewRequest(http.MethodGet, "/api/threads", nil)
	req2.Header.Set("Authorization", "Bearer "+tok2)
	if id2, err := svc.Resolve(req2); err != nil || id2.AccountID != "alice" {
		t.Fatalf("expected key 2 to remain valid, got id2=%+v err=%v", id2, err)
	}
}

func TestFamilyLeastPrivilegeAndOwnerIsolation(t *testing.T) {
	dir := t.TempDir()
	svc, err := Open(dir, PrivateConfig{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer svc.Close()

	_, _ = svc.CreateAccount("alice", "Alice", RoleMember, false, false)
	_, _ = svc.CreateAccount("bob", "Bob", RoleMember, false, false)
	_, aliceTok, _ := svc.IssueDeviceKey("alice", "Alice-Mac")
	_, bobTok, _ := svc.IssueDeviceKey("bob", "Bob-iPad")

	// Dummy upstream handler returning all threads & memories.
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/threads":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"thr_alice_1","title":"Alice chat"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/threads":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"id":"thr_owner"},{"id":"thr_alice_1"},{"id":"thr_bob_1"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/memories":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"id":"mem_owner"},{"id":"mem_alice_1"}]`))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	})
	h := svc.Wrap(upstream)

	// 1. Member is blocked from terminal, remote control, probe commands, and
	// owner/admin-only personal routes (including subpaths).
	for _, blocked := range []struct {
		method, path string
	}{
		{http.MethodPost, "/api/terminal/create"},
		{http.MethodPost, "/api/computer-use/click"},
		{http.MethodPost, "/api/probe/hosts/emi/command"},
		{http.MethodPost, "/api/probe/hosts/emi/stream"},
		{http.MethodGet, "/api/tasks"},
		{http.MethodPost, "/api/tasks/123/run"},
		{http.MethodGet, "/api/board"},
		{http.MethodGet, "/api/board/items"},
		{http.MethodGet, "/api/cron"},
		{http.MethodPost, "/api/cron/jobs"},
		{http.MethodGet, "/api/workspaces"},
		{http.MethodGet, "/api/workspaces/main/files"},
		{http.MethodGet, "/api/cloud-sync"},
		{http.MethodPost, "/api/cloud-sync/push"},
	} {
		req := httptest.NewRequest(blocked.method, blocked.path, nil)
		req.Header.Set("Authorization", "Bearer "+aliceTok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s expected 403 for member, got %d", blocked.method, blocked.path, rec.Code)
		}
	}

	// 2. Member CAN read shared probe hosts & models.
	req := httptest.NewRequest(http.MethodGet, "/api/probe/hosts", nil)
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for shared probe read, got %d", rec.Code)
	}

	// 3. Alice creates a thread -> owned by alice; Bob cannot see or access it.
	reqCreate := httptest.NewRequest(http.MethodPost, "/api/threads", nil)
	reqCreate.Header.Set("Authorization", "Bearer "+aliceTok)
	recCreate := httptest.NewRecorder()
	h.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("create thread status=%d", recCreate.Code)
	}

	svc.SetMemoryOwner("mem_alice_1", "alice")
	svc.SetThreadOwner("thr_bob_1", "bob")

	// Alice lists threads -> only sees thr_alice_1
	reqListA := httptest.NewRequest(http.MethodGet, "/api/threads", nil)
	reqListA.Header.Set("Authorization", "Bearer "+aliceTok)
	recListA := httptest.NewRecorder()
	h.ServeHTTP(recListA, reqListA)
	var listA []map[string]any
	_ = json.Unmarshal(recListA.Body.Bytes(), &listA)
	if len(listA) != 1 || listA[0]["id"] != "thr_alice_1" {
		t.Fatalf("expected only alice thread, got %v", listA)
	}

	// Bob tries to access Alice's thread -> 403
	reqBobAccess := httptest.NewRequest(http.MethodGet, "/api/threads/thr_alice_1/messages", nil)
	reqBobAccess.Header.Set("Authorization", "Bearer "+bobTok)
	recBobAccess := httptest.NewRecorder()
	h.ServeHTTP(recBobAccess, reqBobAccess)
	if recBobAccess.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when bob accesses alice's thread, got %d", recBobAccess.Code)
	}

	// Alice lists memories -> only sees mem_alice_1
	reqMemA := httptest.NewRequest(http.MethodGet, "/api/memories", nil)
	reqMemA.Header.Set("Authorization", "Bearer "+aliceTok)
	recMemA := httptest.NewRecorder()
	h.ServeHTTP(recMemA, reqMemA)
	var memA []map[string]any
	_ = json.Unmarshal(recMemA.Body.Bytes(), &memA)
	if len(memA) != 1 || memA[0]["id"] != "mem_alice_1" {
		t.Fatalf("expected only alice memory, got %v", memA)
	}
}

func TestPrivateConfigAutoloadAndSeedRelay(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "private-config.json")
	raw := `{
		"device_name": "test-mac",
		"relay_url": "https://relay.example.invalid",
		"relay_token": "tok_test_123",
		"probe_hosts": [{"id":"emi","name":"EMI","token":"host_tok_1","moonlight_host":"100.77.24.48"}]
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg := LoadPrivateConfig(dir)
	if cfg.RelayURL != "https://relay.example.invalid" || cfg.DeviceName != "test-mac" || len(cfg.ProbeHosts) != 1 {
		t.Fatalf("unexpected loaded config: %+v", cfg)
	}

	db, err := store.Open(filepath.Join(dir, "app.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer db.Close()
	_, _ = db.Exec(`CREATE TABLE app_settings (id TEXT PRIMARY KEY, settings_data TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)`)
	if err := SeedRelaySettings(db, cfg); err != nil {
		t.Fatalf("SeedRelaySettings: %v", err)
	}
	var stored string
	if err := db.QueryRow(`SELECT settings_data FROM app_settings WHERE id = 'default'`).Scan(&stored); err != nil {
		t.Fatalf("query app_settings: %v", err)
	}
	var obj map[string]any
	_ = json.Unmarshal([]byte(stored), &obj)
	mr, _ := obj["mobileRelay"].(map[string]any)
	if mr == nil || mr["serverUrl"] != "https://relay.example.invalid" || mr["enabled"] != true {
		t.Fatalf("unexpected seeded mobileRelay: %v", obj)
	}
}

func TestMemoryDirIsolationAndWeixinBindings(t *testing.T) {
	dir := t.TempDir()
	svc, err := Open(dir, PrivateConfig{
		Accounts: []PreseededAccount{
			{ID: "alice", Name: "Alice", Role: RoleMember},
			{ID: "guest1", Name: "Guest", Role: RoleGuest},
		},
		WeixinBindings: map[string]string{
			"wx_alice": "alice",
		},
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer svc.Close()

	// 1. Missing or invalid owner_id MUST be rejected — NEVER fall back to owner!
	if _, err := svc.MemoryDir(""); err != ErrOwnerRequired {
		t.Fatalf("expected ErrOwnerRequired for empty owner_id, got %v", err)
	}
	if _, err := svc.MemoryDir("../owner"); err != ErrInvalidOwnerID {
		t.Fatalf("expected ErrInvalidOwnerID for traversal owner_id, got %v", err)
	}
	if _, err := svc.ReadMemoryFile("", "notes.md"); err != ErrOwnerRequired {
		t.Fatalf("expected ErrOwnerRequired on ReadMemoryFile with empty owner_id, got %v", err)
	}

	// 2. Guest role is unconditionally forbidden from private memory directory.
	if _, err := svc.MemoryDir("guest1"); err != ErrGuestNoPrivateMemory {
		t.Fatalf("expected ErrGuestNoPrivateMemory for guest, got %v", err)
	}
	if err := svc.WriteMemoryFile("guest1", "a.md", "secret"); err != ErrGuestNoPrivateMemory {
		t.Fatalf("expected ErrGuestNoPrivateMemory on write, got %v", err)
	}

	// 3. Per-person memory directory only splits <dataDir>/memories/<owner_id>/.
	if err := svc.WriteMemoryFile("owner", "prefs.md", "owner secret"); err != nil {
		t.Fatalf("write owner memory: %v", err)
	}
	if err := svc.WriteMemoryFile("alice", "prefs.md", "alice note"); err != nil {
		t.Fatalf("write alice memory: %v", err)
	}
	gotOwner, err := svc.ReadMemoryFile("owner", "prefs.md")
	if err != nil || gotOwner != "owner secret" {
		t.Fatalf("read owner memory: got %q err=%v", gotOwner, err)
	}
	gotAlice, err := svc.ReadMemoryFile("alice", "prefs.md")
	if err != nil || gotAlice != "alice note" {
		t.Fatalf("read alice memory: got %q err=%v", gotAlice, err)
	}
	// Path traversal inside filename is blocked.
	if _, err := svc.ReadMemoryFile("alice", "../owner/prefs.md"); err != ErrInvalidMemoryPath {
		t.Fatalf("expected ErrInvalidMemoryPath on file traversal, got %v", err)
	}

	// 4. WeChat sender mapping switches owner_id without falling back to owner.
	if resolved, ok := svc.ResolveWeixinOwner("wx_alice"); !ok || resolved != "alice" {
		t.Fatalf("expected wx_alice -> alice, got %q ok=%v", resolved, ok)
	}
	if resolved, ok := svc.ResolveWeixinOwner("wx_stranger"); ok || resolved != "" {
		t.Fatalf("expected unmapped weixin user to return empty/false, got %q ok=%v", resolved, ok)
	}
}

func TestGuestTierThreeLayerBoundaries(t *testing.T) {
	dir := t.TempDir()
	svc, err := Open(dir, PrivateConfig{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer svc.Close()

	// Even if caller tries to grant remote/terminal to guest, CreateAccount strips them.
	guestAcc, err := svc.CreateAccount("guest1", "Guest", RoleGuest, true, true)
	if err != nil {
		t.Fatalf("CreateAccount guest: %v", err)
	}
	if guestAcc.CanRemoteControl || guestAcc.CanTerminal {
		t.Fatalf("guest must never have remote control or terminal permissions")
	}
	guestKey, guestTok, err := svc.IssueDeviceKey("guest1", "Guest-iPad")
	if err != nil {
		t.Fatalf("IssueDeviceKey guest: %v", err)
	}

	// Seed 2 shared notes: one family-only, one guest-allowed.
	_, _ = svc.CreateSharedNote("owner", "Family Wifi", "family-only", false)
	_, _ = svc.CreateSharedNote("owner", "House Guide", "welcome guest", true)

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/family/shared-notes":
			_ = svc.handleListSharedNotes(w, r, nil, false)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	})
	h := svc.Wrap(upstream)

	// Guest is blocked from private memories, probe, terminal, remote control, streaming, and writing shared notes.
	for _, blocked := range []struct{ method, path string }{
		{http.MethodGet, "/api/memories"},
		{http.MethodPost, "/api/memories"},
		{http.MethodGet, "/api/probe/hosts"},
		{http.MethodPost, "/api/probe/hosts/emi/stream"},
		{http.MethodPost, "/api/terminal/create"},
		{http.MethodPost, "/api/computer-use/click"},
		{http.MethodPost, "/api/family/shared-notes"},
		{http.MethodGet, "/api/family/weixin-bindings"},
	} {
		req := httptest.NewRequest(blocked.method, blocked.path, nil)
		req.Header.Set("Authorization", "Bearer "+guestTok)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("guest %s %s expected 403, got %d", blocked.method, blocked.path, rec.Code)
		}
	}

	// Guest CAN read shared models and guest-allowed shared notes ONLY.
	reqNotes := httptest.NewRequest(http.MethodGet, "/api/family/shared-notes", nil)
	reqNotes.Header.Set("Authorization", "Bearer "+guestTok)
	recNotes := httptest.NewRecorder()
	h.ServeHTTP(recNotes, reqNotes)
	if recNotes.Code != http.StatusOK {
		t.Fatalf("guest GET shared-notes status=%d", recNotes.Code)
	}
	var notesResp struct {
		Notes []SharedNote `json:"notes"`
	}
	_ = json.Unmarshal(recNotes.Body.Bytes(), &notesResp)
	if len(notesResp.Notes) != 1 || notesResp.Notes[0].Title != "House Guide" {
		t.Fatalf("expected only guest_allowed note, got %+v", notesResp.Notes)
	}

	// Revoking guest device key immediately blocks access.
	if err := svc.RevokeDeviceKey(guestKey.ID); err != nil {
		t.Fatalf("RevokeDeviceKey: %v", err)
	}
	reqRevoked := httptest.NewRequest(http.MethodGet, "/api/models", nil)
	reqRevoked.Header.Set("Authorization", "Bearer "+guestTok)
	recRevoked := httptest.NewRecorder()
	h.ServeHTTP(recRevoked, reqRevoked)
	if recRevoked.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after guest key revocation, got %d", recRevoked.Code)
	}
}

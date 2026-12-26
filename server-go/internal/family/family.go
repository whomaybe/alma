package family

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/yetone/alma/server-go/internal/httpx"
	"github.com/yetone/alma/server-go/internal/router"
	"github.com/yetone/alma/server-go/internal/store"
)

const Group = "family"

const (
	RoleAdmin  = "admin"
	RoleMember = "member"
	RoleGuest  = "guest"

	DefaultOwnerID = "owner"
)

type ctxKey struct{}

// Identity represents the resolved caller for a request.
type Identity struct {
	AccountID        string `json:"account_id"`
	Name             string `json:"name"`
	Role             string `json:"role"` // "admin" | "member"
	DeviceID         string `json:"device_id,omitempty"`
	DeviceName       string `json:"device_name,omitempty"`
	CanRemoteControl bool   `json:"can_remote_control"`
	CanTerminal      bool   `json:"can_terminal"`
	Authenticated    bool   `json:"authenticated"`
}

func (id *Identity) IsAdmin() bool {
	return id != nil && id.Role == RoleAdmin
}

func (id *Identity) IsGuest() bool {
	return id != nil && id.Role == RoleGuest
}

// FromContext returns the resolved family Identity from ctx, or nil.
func FromContext(ctx context.Context) *Identity {
	if ctx == nil {
		return nil
	}
	id, _ := ctx.Value(ctxKey{}).(*Identity)
	return id
}

// WithIdentity attaches id to ctx.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

type Account struct {
	ID               string      `json:"id"`
	Name             string      `json:"name"`
	Role             string      `json:"role"`
	CanRemoteControl bool        `json:"can_remote_control"`
	CanTerminal      bool        `json:"can_terminal"`
	Disabled         bool        `json:"disabled"`
	CreatedAt        int64       `json:"created_at"`
	Keys             []DeviceKey `json:"keys,omitempty"`
}

type DeviceKey struct {
	ID          string `json:"id"`
	AccountID   string `json:"account_id"`
	DeviceName  string `json:"device_name"`
	TokenPrefix string `json:"token_prefix"`
	CreatedAt   int64  `json:"created_at"`
	LastUsedAt  int64  `json:"last_used_at"`
	RevokedAt   int64  `json:"revoked_at,omitempty"`
}

// Service manages family accounts, revocable per-device keys, least-privilege
// route guards, and per-person owner_id isolation for threads & memories.
type Service struct {
	db         *sql.DB
	dataDir    string
	strictAuth bool
}

// Open opens (or creates) family.db inside dataDir and migrates its tables.
func Open(dataDir string, cfg PrivateConfig) (*Service, error) {
	dbPath := filepath.Join(dataDir, "family.db")
	db, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	s := &Service{db: db, dataDir: dataDir, strictAuth: cfg.StrictAuth}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.ensureDefaultOwner(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.SyncPreseeded(cfg.Accounts); err != nil {
		_ = db.Close()
		return nil, err
	}
	for wxID, ownerID := range cfg.WeixinBindings {
		if err := s.BindWeixinUser(wxID, ownerID); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return s, nil
}

func (s *Service) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Service) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS family_accounts (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'member',
			can_remote_control INTEGER NOT NULL DEFAULT 0,
			can_terminal INTEGER NOT NULL DEFAULT 0,
			disabled INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS family_device_keys (
			id TEXT PRIMARY KEY,
			account_id TEXT NOT NULL,
			device_name TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			token_prefix TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			last_used_at INTEGER NOT NULL DEFAULT 0,
			revoked_at INTEGER NOT NULL DEFAULT 0,
			FOREIGN KEY(account_id) REFERENCES family_accounts(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_fdk_account ON family_device_keys(account_id)`,
		`CREATE TABLE IF NOT EXISTS family_thread_owners (
			thread_id TEXT PRIMARY KEY,
			owner_id TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_fto_owner ON family_thread_owners(owner_id)`,
		`CREATE TABLE IF NOT EXISTS family_memory_owners (
			memory_id TEXT PRIMARY KEY,
			owner_id TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_fmo_owner ON family_memory_owners(owner_id)`,
		`CREATE TABLE IF NOT EXISTS family_weixin_bindings (
			weixin_user_id TEXT PRIMARY KEY,
			owner_id TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS family_shared_notes (
			id TEXT PRIMARY KEY,
			title TEXT NOT NULL,
			content TEXT NOT NULL,
			author_id TEXT NOT NULL,
			guest_allowed INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) ensureDefaultOwner() error {
	now := time.Now().Unix()
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO family_accounts (id, name, role, can_remote_control, can_terminal, disabled, created_at)
		VALUES (?, 'Owner', 'admin', 1, 1, 0, ?)`,
		DefaultOwnerID, now)
	return err
}

// SyncPreseeded idempotently upserts accounts and per-device keys from local
// private-config.json (storing only SHA-256 hashes of tokens).
func (s *Service) SyncPreseeded(accounts []PreseededAccount) error {
	now := time.Now().Unix()
	for _, a := range accounts {
		id := strings.TrimSpace(a.ID)
		if id == "" {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(a.Role))
		switch role {
		case RoleAdmin, RoleMember, RoleGuest:
		default:
			role = RoleMember
		}
		canRemote := a.CanRemoteControl
		canTerm := a.CanTerminal
		if role == RoleAdmin {
			canRemote = true
			canTerm = true
		} else if role == RoleGuest {
			// Guest tier NEVER receives remote control or terminal permissions.
			canRemote = false
			canTerm = false
		}
		name := strings.TrimSpace(a.Name)
		if name == "" {
			name = id
		}
		if _, err := s.db.Exec(`
			INSERT INTO family_accounts (id, name, role, can_remote_control, can_terminal, disabled, created_at)
			VALUES (?, ?, ?, ?, ?, 0, ?)
			ON CONFLICT(id) DO UPDATE SET name=excluded.name, role=excluded.role,
				can_remote_control=excluded.can_remote_control, can_terminal=excluded.can_terminal`,
			id, name, role, boolInt(canRemote), boolInt(canTerm), now); err != nil {
			return err
		}
		for _, k := range a.DeviceKeys {
			tok := strings.TrimSpace(k.Token)
			if tok == "" {
				continue
			}
			keyID := strings.TrimSpace(k.ID)
			if keyID == "" {
				keyID = "dk_" + hashToken(tok)[:12]
			}
			devName := strings.TrimSpace(k.DeviceName)
			if devName == "" {
				devName = "device"
			}
			if _, err := s.db.Exec(`
				INSERT OR IGNORE INTO family_device_keys (id, account_id, device_name, token_hash, token_prefix, created_at)
				VALUES (?, ?, ?, ?, ?, ?)`,
				keyID, id, devName, hashToken(tok), tokenPrefix(tok), now); err != nil {
				return err
			}
		}
	}
	return nil
}

// Resolve inspects the request for a family device token.
// Returns (identity, nil) on success, or (nil, err) if a token was presented
// and is invalid/revoked or strictAuth requires one.
func (s *Service) Resolve(r *http.Request) (*Identity, error) {
	tok := extractToken(r)
	if tok == "" {
		if s.strictAuth && !isLoopback(r.RemoteAddr) {
			return nil, errors.New("family device token required")
		}
		// Default loopback single-owner compatibility: existing Desktop/CLI/tests work unchanged.
		return &Identity{
			AccountID:        DefaultOwnerID,
			Name:             "Owner",
			Role:             RoleAdmin,
			CanRemoteControl: true,
			CanTerminal:      true,
			Authenticated:    false,
		}, nil
	}

	h := hashToken(tok)
	var (
		id                                  Identity
		canRemote, canTerm, disabled        int
		revokedAt                           int64
	)
	err := s.db.QueryRow(`
		SELECT a.id, a.name, a.role, a.can_remote_control, a.can_terminal, a.disabled,
		       k.id, k.device_name, k.revoked_at
		FROM family_device_keys k
		JOIN family_accounts a ON a.id = k.account_id
		WHERE k.token_hash = ?`, h).Scan(
		&id.AccountID, &id.Name, &id.Role, &canRemote, &canTerm, &disabled,
		&id.DeviceID, &id.DeviceName, &revokedAt,
	)
	if err == sql.ErrNoRows {
		return nil, errors.New("invalid family device key")
	}
	if err != nil {
		return nil, err
	}
	if disabled != 0 {
		return nil, errors.New("family account disabled")
	}
	if revokedAt != 0 {
		return nil, errors.New("family device key revoked")
	}
	if id.Role == RoleGuest {
		id.CanRemoteControl = false
		id.CanTerminal = false
	} else {
		id.CanRemoteControl = canRemote != 0 || id.Role == RoleAdmin
		id.CanTerminal = canTerm != 0 || id.Role == RoleAdmin
	}
	id.Authenticated = true

	_, _ = s.db.Exec(`UPDATE family_device_keys SET last_used_at = ? WHERE id = ?`, time.Now().Unix(), id.DeviceID)
	return &id, nil
}

// Wrap wraps an upstream HTTP handler with:
//  1. Family device-key authentication & context injection
//  2. Default least-privilege guard (blocks remote control / terminal for family members)
//  3. Per-person owner_id isolation for /api/threads and /api/memories
func (s *Service) Wrap(next http.Handler) http.Handler {
	if s == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Agent probe WS authenticates with its own host_token, not family key.
		if r.URL.Path == "/ws/agent" || r.URL.Path == "/api/health" {
			next.ServeHTTP(w, r)
			return
		}
		id, err := s.Resolve(r)
		if err != nil {
			httpx.Error(w, r, http.StatusUnauthorized, err.Error())
			return
		}
		r = r.WithContext(WithIdentity(r.Context(), id))

		if !s.allowRoute(id, r.Method, r.URL.Path) {
			httpx.Error(w, r, http.StatusForbidden, "forbidden: insufficient family account permissions")
			return
		}

		if s.handleScopedRoute(w, r, id, next) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// defaultAdminOnlyPrefixes are locked to owner/admin by default for both
// member and guest tiers (including all subpaths). To explicitly share a
// specific route with member/guest in the future, add it to
// sharedRouteWhitelist below instead of loosening these prefixes.
var defaultAdminOnlyPrefixes = []string{
	"/api/tasks",
	"/api/board",
	"/api/cron",
	"/api/workspaces",
	"/api/cloud-sync",
}

// sharedRouteWhitelist is the explicit extension point for routes under
// defaultAdminOnlyPrefixes that should be opened to non-admin roles.
// Keep empty by default (least privilege).
var sharedRouteWhitelist = map[string]bool{}

func hasPathPrefix(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

func isAdminOnlyByDefault(path string) bool {
	if sharedRouteWhitelist[path] {
		return false
	}
	for _, prefix := range defaultAdminOnlyPrefixes {
		if hasPathPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func (s *Service) allowRoute(id *Identity, method, path string) bool {
	if id.IsAdmin() {
		return true
	}
	if isAdminOnlyByDefault(path) {
		return false
	}
	// Guest tier (Tier 3): strictly forbid ALL private memory, probe telemetry/control,
	// terminal, remote control, streaming, and admin management routes.
	if id.IsGuest() {
		if strings.HasPrefix(path, "/api/memories") || strings.HasPrefix(path, "/ws/memory") ||
			strings.HasPrefix(path, "/api/probe") || strings.HasPrefix(path, "/ws/probe") ||
			strings.HasPrefix(path, "/api/terminal") || strings.HasPrefix(path, "/ws/terminal") ||
			strings.HasPrefix(path, "/api/herdr") || strings.HasPrefix(path, "/ws/herdr") ||
			strings.HasPrefix(path, "/api/computer-use") ||
			strings.HasPrefix(path, "/api/remote-hosts") ||
			strings.HasPrefix(path, "/api/native-power") ||
			strings.HasPrefix(path, "/ws/screen") ||
			strings.HasPrefix(path, "/api/family/weixin-bindings") ||
			strings.HasPrefix(path, "/api/family/keys/") {
			return false
		}
		if strings.HasPrefix(path, "/api/family/accounts") && method != http.MethodGet {
			return false
		}
		if strings.HasPrefix(path, "/api/family/shared-notes") && method != http.MethodGet {
			return false
		}
		return true
	}
	// Member tier (Tier 2): terminal & Herdr require explicit CanTerminal permission.
	if strings.HasPrefix(path, "/api/terminal") || strings.HasPrefix(path, "/ws/terminal") ||
		strings.HasPrefix(path, "/api/herdr") || strings.HasPrefix(path, "/ws/herdr") {
		return id.CanTerminal
	}
	// Remote control, computer-use, native power, probe commands & streaming require CanRemoteControl.
	if strings.HasPrefix(path, "/api/computer-use") ||
		strings.HasPrefix(path, "/api/remote-hosts") ||
		strings.HasPrefix(path, "/api/native-power") ||
		strings.HasPrefix(path, "/ws/screen") {
		return id.CanRemoteControl
	}
	if strings.HasPrefix(path, "/api/probe/hosts/") &&
		(strings.HasSuffix(path, "/command") || strings.HasSuffix(path, "/stream")) {
		return id.CanRemoteControl
	}
	// Admin-only management routes.
	if strings.HasPrefix(path, "/api/family/accounts") && method != http.MethodGet {
		return false
	}
	if strings.HasPrefix(path, "/api/family/keys/") || strings.HasPrefix(path, "/api/family/weixin-bindings") {
		return false
	}
	if path == "/api/probe/hosts" && method != http.MethodGet {
		return false
	}
	return true
}

// handleScopedRoute enforces per-person owner_id isolation on /api/threads and
// /api/memories without modifying upstream threadshttp or memories packages.
func (s *Service) handleScopedRoute(w http.ResponseWriter, r *http.Request, id *Identity, next http.Handler) bool {
	p := r.URL.Path

	// --- Threads isolation ---
	if p == "/api/threads" {
		if r.Method == http.MethodGet {
			rec := newCaptureWriter()
			next.ServeHTTP(rec, r)
			if rec.code == http.StatusOK && !id.IsAdmin() {
				if filtered, ok := s.filterJSONListByOwner(rec.buf.Bytes(), "family_thread_owners", "thread_id", id.AccountID); ok {
					rec.writeFiltered(w, filtered)
					return true
				}
			}
			rec.flushTo(w)
			return true
		}
		if r.Method == http.MethodPost {
			rec := newCaptureWriter()
			next.ServeHTTP(rec, r)
			if rec.code >= 200 && rec.code < 300 {
				if tid := extractJSONID(rec.buf.Bytes()); tid != "" {
					s.SetThreadOwner(tid, id.AccountID)
				}
			}
			rec.flushTo(w)
			return true
		}
	}
	if strings.HasPrefix(p, "/api/threads/") && !id.IsAdmin() {
		rest := strings.TrimPrefix(p, "/api/threads/")
		tid := strings.SplitN(rest, "/", 2)[0]
		if tid != "" && !s.CanAccessThread(tid, id.AccountID) {
			httpx.Error(w, r, http.StatusForbidden, "thread belongs to another family account")
			return true
		}
	}

	// --- Memories isolation ---
	if p == "/api/memories" {
		if r.Method == http.MethodGet {
			rec := newCaptureWriter()
			next.ServeHTTP(rec, r)
			if rec.code == http.StatusOK && !id.IsAdmin() {
				if filtered, ok := s.filterJSONListByOwner(rec.buf.Bytes(), "family_memory_owners", "memory_id", id.AccountID); ok {
					rec.writeFiltered(w, filtered)
					return true
				}
			}
			rec.flushTo(w)
			return true
		}
		if r.Method == http.MethodPost {
			rec := newCaptureWriter()
			next.ServeHTTP(rec, r)
			if rec.code >= 200 && rec.code < 300 {
				if mid := extractJSONID(rec.buf.Bytes()); mid != "" {
					s.SetMemoryOwner(mid, id.AccountID)
				}
			}
			rec.flushTo(w)
			return true
		}
	}
	if strings.HasPrefix(p, "/api/memories/") && !id.IsAdmin() {
		rest := strings.TrimPrefix(p, "/api/memories/")
		mid := strings.SplitN(rest, "/", 2)[0]
		if mid != "" && mid != "stats" && mid != "embedding-model" && mid != "archive" && mid != "sleep" {
			if !s.CanAccessMemory(mid, id.AccountID) {
				httpx.Error(w, r, http.StatusForbidden, "memory belongs to another family account")
				return true
			}
		}
	}
	return false
}

func (s *Service) SetThreadOwner(threadID, ownerID string) {
	if s == nil || threadID == "" || ownerID == "" {
		return
	}
	_, _ = s.db.Exec(
		`INSERT INTO family_thread_owners(thread_id, owner_id, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(thread_id) DO UPDATE SET owner_id=excluded.owner_id, updated_at=excluded.updated_at`,
		threadID, ownerID, time.Now().Unix(),
	)
}

func (s *Service) CanAccessThread(threadID, ownerID string) bool {
	var cur string
	err := s.db.QueryRow(`SELECT owner_id FROM family_thread_owners WHERE thread_id = ?`, threadID).Scan(&cur)
	if err == sql.ErrNoRows {
		// Unowned legacy threads belong to DefaultOwnerID.
		return ownerID == DefaultOwnerID
	}
	return err == nil && cur == ownerID
}

func (s *Service) SetMemoryOwner(memoryID, ownerID string) {
	if s == nil || memoryID == "" || ownerID == "" {
		return
	}
	_, _ = s.db.Exec(
		`INSERT INTO family_memory_owners(memory_id, owner_id, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(memory_id) DO UPDATE SET owner_id=excluded.owner_id, updated_at=excluded.updated_at`,
		memoryID, ownerID, time.Now().Unix(),
	)
}

func (s *Service) CanAccessMemory(memoryID, ownerID string) bool {
	var cur string
	err := s.db.QueryRow(`SELECT owner_id FROM family_memory_owners WHERE memory_id = ?`, memoryID).Scan(&cur)
	if err == sql.ErrNoRows {
		return ownerID == DefaultOwnerID
	}
	return err == nil && cur == ownerID
}

func (s *Service) filterJSONListByOwner(raw []byte, table, col, ownerID string) ([]byte, bool) {
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, false
	}
	owned := map[string]bool{}
	rows, err := s.db.Query(`SELECT `+col+` FROM `+table+` WHERE owner_id = ?`, ownerID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var k string
			if rows.Scan(&k) == nil {
				owned[k] = true
			}
		}
	}
	out := make([]map[string]any, 0, len(items))
	for _, it := range items {
		idStr, _ := it["id"].(string)
		if idStr != "" && owned[idStr] {
			out = append(out, it)
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, false
	}
	return b, true
}

// Register attaches the family management HTTP routes on reg.
func (s *Service) Register(reg *router.Registry) {
	if s == nil || reg == nil {
		return
	}
	reg.Handle(http.MethodGet, "/api/family/me", Group, false, s.handleMe)
	reg.Handle(http.MethodGet, "/api/family/accounts", Group, false, s.handleListAccounts)
	reg.Handle(http.MethodPost, "/api/family/accounts", Group, true, s.handleCreateAccount)
	reg.Handle(http.MethodPost, "/api/family/accounts/:id/keys", Group, true, s.handleIssueKey)
	reg.Handle(http.MethodPost, "/api/family/keys/:keyId/revoke", Group, false, s.handleRevokeKey)
	reg.Handle(http.MethodGet, "/api/family/weixin-bindings", Group, false, s.handleListWeixinBindings)
	reg.Handle(http.MethodPut, "/api/family/weixin-bindings", Group, true, s.handlePutWeixinBinding)
	reg.Handle(http.MethodGet, "/api/family/shared-notes", Group, false, s.handleListSharedNotes)
	reg.Handle(http.MethodPost, "/api/family/shared-notes", Group, true, s.handleCreateSharedNote)
	reg.Handle(http.MethodDelete, "/api/family/shared-notes/:id", Group, false, s.handleDeleteSharedNote)
}

func (s *Service) handleMe(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id := FromContext(r.Context())
	if id == nil {
		id = &Identity{AccountID: DefaultOwnerID, Name: "Owner", Role: RoleAdmin, CanRemoteControl: true, CanTerminal: true}
	}
	httpx.JSON(w, r, http.StatusOK, id)
	return nil
}

func (s *Service) handleListAccounts(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id := FromContext(r.Context())
	isAdmin := id == nil || id.IsAdmin()
	accs, err := s.ListAccounts(isAdmin)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"accounts": accs})
	return nil
}

func (s *Service) ListAccounts(includeKeys bool) ([]Account, error) {
	rows, err := s.db.Query(`SELECT id, name, role, can_remote_control, can_terminal, disabled, created_at FROM family_accounts ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		var a Account
		var cr, ct, dis int
		if err := rows.Scan(&a.ID, &a.Name, &a.Role, &cr, &ct, &dis, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.CanRemoteControl = cr != 0
		a.CanTerminal = ct != 0
		a.Disabled = dis != 0
		if includeKeys {
			a.Keys, _ = s.listKeysFor(a.ID)
		}
		out = append(out, a)
	}
	return out, nil
}

func (s *Service) listKeysFor(accountID string) ([]DeviceKey, error) {
	rows, err := s.db.Query(`SELECT id, account_id, device_name, token_prefix, created_at, last_used_at, revoked_at FROM family_device_keys WHERE account_id = ? ORDER BY created_at DESC`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceKey
	for rows.Next() {
		var k DeviceKey
		if err := rows.Scan(&k.ID, &k.AccountID, &k.DeviceName, &k.TokenPrefix, &k.CreatedAt, &k.LastUsedAt, &k.RevokedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, nil
}

func (s *Service) handleCreateAccount(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	var in struct {
		ID               string `json:"id"`
		Name             string `json:"name"`
		Role             string `json:"role"`
		CanRemoteControl bool   `json:"can_remote_control"`
		CanTerminal      bool   `json:"can_terminal"`
	}
	if err := json.Unmarshal(body, &in); err != nil || strings.TrimSpace(in.Name) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "name is required")
		return nil
	}
	acc, err := s.CreateAccount(in.ID, in.Name, in.Role, in.CanRemoteControl, in.CanTerminal)
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusCreated, acc)
	return nil
}

// CreateAccount creates a family account with default least-privilege (member:
// can_remote_control=false, can_terminal=false unless explicitly granted).
func (s *Service) CreateAccount(id, name, role string, canRemote, canTerminal bool) (Account, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		id = "usr_" + randHex(6)
	}
	role = strings.ToLower(strings.TrimSpace(role))
	switch role {
	case RoleAdmin, RoleMember, RoleGuest:
	default:
		role = RoleMember
	}
	if role == RoleAdmin {
		canRemote, canTerminal = true, true
	} else if role == RoleGuest {
		canRemote, canTerminal = false, false
	}
	now := time.Now().Unix()
	_, err := s.db.Exec(`
		INSERT INTO family_accounts (id, name, role, can_remote_control, can_terminal, disabled, created_at)
		VALUES (?, ?, ?, ?, ?, 0, ?)`,
		id, strings.TrimSpace(name), role, boolInt(canRemote), boolInt(canTerminal), now)
	if err != nil {
		return Account{}, err
	}
	return Account{
		ID: id, Name: strings.TrimSpace(name), Role: role,
		CanRemoteControl: canRemote, CanTerminal: canTerminal, CreatedAt: now,
	}, nil
}

func (s *Service) handleIssueKey(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	accountID := router.Param(r, "id")
	var in struct {
		DeviceName string `json:"device_name"`
	}
	_ = json.Unmarshal(body, &in)
	if strings.TrimSpace(in.DeviceName) == "" {
		in.DeviceName = "device"
	}
	dk, rawTok, err := s.IssueDeviceKey(accountID, in.DeviceName)
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusCreated, map[string]any{
		"key":   dk,
		"token": rawTok, // returned once on creation
	})
	return nil
}

// IssueDeviceKey issues a new revocable per-device key for accountID.
func (s *Service) IssueDeviceKey(accountID, deviceName string) (DeviceKey, string, error) {
	var exists int
	if err := s.db.QueryRow(`SELECT count(*) FROM family_accounts WHERE id = ?`, accountID).Scan(&exists); err != nil || exists == 0 {
		return DeviceKey{}, "", errors.New("account not found")
	}
	rawTok := "afm_" + randHex(24)
	dk := DeviceKey{
		ID:          "dk_" + randHex(8),
		AccountID:   accountID,
		DeviceName:  strings.TrimSpace(deviceName),
		TokenPrefix: tokenPrefix(rawTok),
		CreatedAt:   time.Now().Unix(),
	}
	_, err := s.db.Exec(`
		INSERT INTO family_device_keys (id, account_id, device_name, token_hash, token_prefix, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		dk.ID, dk.AccountID, dk.DeviceName, hashToken(rawTok), dk.TokenPrefix, dk.CreatedAt)
	if err != nil {
		return DeviceKey{}, "", err
	}
	return dk, rawTok, nil
}

func (s *Service) handleRevokeKey(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	keyID := router.Param(r, "keyId")
	if err := s.RevokeDeviceKey(keyID); err != nil {
		httpx.Error(w, r, http.StatusNotFound, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"ok": true, "revoked": keyID})
	return nil
}

// RevokeDeviceKey immediately revokes one device key without affecting other devices.
func (s *Service) RevokeDeviceKey(keyID string) error {
	res, err := s.db.Exec(`UPDATE family_device_keys SET revoked_at = ? WHERE id = ? AND revoked_at = 0`, time.Now().Unix(), keyID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return errors.New("device key not found or already revoked")
	}
	return nil
}

// --- Helpers ---

func extractToken(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("X-Alma-Family-Token")); v != "" {
		return v
	}
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	if v := strings.TrimSpace(r.URL.Query().Get("family_token")); v != "" {
		return v
	}
	return ""
}

func isLoopback(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if host == "" || host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func tokenPrefix(tok string) string {
	if len(tok) <= 10 {
		return tok
	}
	return tok[:10] + "..."
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func extractJSONID(raw []byte) string {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	if s, ok := obj["id"].(string); ok {
		return s
	}
	if inner, ok := obj["thread"].(map[string]any); ok {
		if s, ok := inner["id"].(string); ok {
			return s
		}
	}
	if inner, ok := obj["memory"].(map[string]any); ok {
		if s, ok := inner["id"].(string); ok {
			return s
		}
	}
	return ""
}

type captureWriter struct {
	hdr  http.Header
	code int
	buf  bytes.Buffer
}

func newCaptureWriter() *captureWriter {
	return &captureWriter{hdr: make(http.Header), code: http.StatusOK}
}

func (c *captureWriter) Header() http.Header         { return c.hdr }
func (c *captureWriter) WriteHeader(statusCode int)  { c.code = statusCode }
func (c *captureWriter) Write(p []byte) (int, error) { return c.buf.Write(p) }

func (c *captureWriter) flushTo(w http.ResponseWriter) {
	for k, vals := range c.hdr {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(c.code)
	_, _ = w.Write(c.buf.Bytes())
}

func (c *captureWriter) writeFiltered(w http.ResponseWriter, body []byte) {
	for k, vals := range c.hdr {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "ETag") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(c.code)
	_, _ = w.Write(body)
}

package family

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/yetone/alma/server-go/internal/httpx"
	"github.com/yetone/alma/server-go/internal/router"
)

var (
	ErrOwnerRequired        = errors.New("owner_id is required; refusing to fall back to master owner memory")
	ErrInvalidOwnerID       = errors.New("invalid owner_id")
	ErrGuestNoPrivateMemory = errors.New("guest accounts are forbidden from accessing private memory")
	ErrInvalidMemoryPath    = errors.New("invalid memory file path")
)

var validOwnerIDRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// WeixinBinding maps a WeChat sender ID (weixin_user_id) to a family account
// owner_id so a single shared WeChat bot switches memory directories per sender
// without touching or duplicating weixin-state sync cursors.
type WeixinBinding struct {
	WeixinUserID string `json:"weixin_user_id"`
	OwnerID      string `json:"owner_id"`
	UpdatedAt    int64  `json:"updated_at"`
}

// SharedNote represents an item in the Family Shared Layer (e.g. family notes,
// discussion board). Guests can only read items explicitly marked GuestAllowed.
type SharedNote struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Content      string `json:"content"`
	AuthorID     string `json:"author_id"`
	GuestAllowed bool   `json:"guest_allowed"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

// ValidateOwnerID ensures owner_id is non-empty and safe for directory paths.
func ValidateOwnerID(ownerID string) (string, error) {
	id := strings.TrimSpace(ownerID)
	if id == "" {
		return "", ErrOwnerRequired
	}
	if !validOwnerIDRe.MatchString(id) {
		return "", ErrInvalidOwnerID
	}
	return id, nil
}

// MemoryDir returns the isolated per-person memory directory:
// <dataDir>/memories/<owner_id>
//
// Only the memory directory is split by owner_id; the root dataDir (containing
// weixin-state, probe.db, device bindings, and ports) remains shared and intact.
//
// Security invariant: missing/empty ownerID NEVER falls back to DefaultOwnerID,
// and guest accounts are unconditionally rejected.
func (s *Service) MemoryDir(ownerID string) (string, error) {
	if s == nil || strings.TrimSpace(s.dataDir) == "" {
		return "", ErrOwnerRequired
	}
	id, err := ValidateOwnerID(ownerID)
	if err != nil {
		return "", err
	}
	role, ok := s.accountRole(id)
	if ok && role == RoleGuest {
		return "", ErrGuestNoPrivateMemory
	}
	return filepath.Join(s.dataDir, "memories", id), nil
}

// EnsureMemoryDir creates <dataDir>/memories/<owner_id> (0700) on demand.
func (s *Service) EnsureMemoryDir(ownerID string) (string, error) {
	dir, err := s.MemoryDir(ownerID)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

func safeMemoryFile(dir, relName string) (string, error) {
	clean := filepath.Clean(strings.TrimSpace(relName))
	if clean == "" || clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
		return "", ErrInvalidMemoryPath
	}
	full := filepath.Join(dir, clean)
	rel, err := filepath.Rel(dir, full)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", ErrInvalidMemoryPath
	}
	return full, nil
}

// ReadMemoryFile reads a memory document strictly inside memories/<owner_id>/.
// Missing owner_id or guest role returns an error (never master owner memory).
func (s *Service) ReadMemoryFile(ownerID, relName string) (string, error) {
	dir, err := s.MemoryDir(ownerID)
	if err != nil {
		return "", err
	}
	full, err := safeMemoryFile(dir, relName)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(full)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	return string(b), nil
}

// WriteMemoryFile writes a memory document strictly inside memories/<owner_id>/.
func (s *Service) WriteMemoryFile(ownerID, relName, content string) error {
	dir, err := s.EnsureMemoryDir(ownerID)
	if err != nil {
		return err
	}
	full, err := safeMemoryFile(dir, relName)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		return err
	}
	return os.WriteFile(full, []byte(content), 0o600)
}

// ListMemoryFiles lists relative filenames inside memories/<owner_id>/.
func (s *Service) ListMemoryFiles(ownerID string) ([]string, error) {
	dir, err := s.MemoryDir(ownerID)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

func (s *Service) accountRole(accountID string) (string, bool) {
	var role string
	err := s.db.QueryRow(`SELECT role FROM family_accounts WHERE id = ?`, accountID).Scan(&role)
	if err != nil {
		return "", false
	}
	return role, true
}

// --- WeChat user -> owner_id mapping (shared single weixin-state) ---

// BindWeixinUser maps a WeChat user ID to an owner_id.
func (s *Service) BindWeixinUser(weixinUserID, ownerID string) error {
	wx := strings.TrimSpace(weixinUserID)
	if wx == "" {
		return errors.New("weixin_user_id is required")
	}
	id, err := ValidateOwnerID(ownerID)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
		INSERT INTO family_weixin_bindings(weixin_user_id, owner_id, updated_at)
		VALUES(?, ?, ?)
		ON CONFLICT(weixin_user_id) DO UPDATE SET owner_id=excluded.owner_id, updated_at=excluded.updated_at`,
		wx, id, time.Now().Unix())
	return err
}

// ResolveWeixinOwner resolves a WeChat sender ID to its mapped owner_id.
// Returns ("", false) when unmapped — NEVER falls back to DefaultOwnerID.
func (s *Service) ResolveWeixinOwner(weixinUserID string) (string, bool) {
	wx := strings.TrimSpace(weixinUserID)
	if wx == "" {
		return "", false
	}
	var ownerID string
	err := s.db.QueryRow(`SELECT owner_id FROM family_weixin_bindings WHERE weixin_user_id = ?`, wx).Scan(&ownerID)
	if err == sql.ErrNoRows || err != nil {
		return "", false
	}
	return ownerID, true
}

func (s *Service) ListWeixinBindings() ([]WeixinBinding, error) {
	rows, err := s.db.Query(`SELECT weixin_user_id, owner_id, updated_at FROM family_weixin_bindings ORDER BY weixin_user_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WeixinBinding
	for rows.Next() {
		var b WeixinBinding
		if err := rows.Scan(&b.WeixinUserID, &b.OwnerID, &b.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

func (s *Service) handleListWeixinBindings(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	list, err := s.ListWeixinBindings()
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	if list == nil {
		list = []WeixinBinding{}
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"bindings": list})
	return nil
}

func (s *Service) handlePutWeixinBinding(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	var in struct {
		WeixinUserID string `json:"weixin_user_id"`
		OwnerID      string `json:"owner_id"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "invalid json")
		return nil
	}
	if err := s.BindWeixinUser(in.WeixinUserID, in.OwnerID); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"ok": true})
	return nil
}

// --- Family Shared Layer: Shared Notes / Discussion Board ---

func (s *Service) ListSharedNotes(guestOnly bool) ([]SharedNote, error) {
	q := `SELECT id, title, content, author_id, guest_allowed, created_at, updated_at FROM family_shared_notes`
	if guestOnly {
		q += ` WHERE guest_allowed = 1`
	}
	q += ` ORDER BY updated_at DESC`
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SharedNote
	for rows.Next() {
		var n SharedNote
		var ga int
		if err := rows.Scan(&n.ID, &n.Title, &n.Content, &n.AuthorID, &ga, &n.CreatedAt, &n.UpdatedAt); err != nil {
			return nil, err
		}
		n.GuestAllowed = ga != 0
		out = append(out, n)
	}
	return out, nil
}

func (s *Service) CreateSharedNote(authorID, title, content string, guestAllowed bool) (SharedNote, error) {
	now := time.Now().Unix()
	n := SharedNote{
		ID:           "note_" + randHex(6),
		Title:        strings.TrimSpace(title),
		Content:      content,
		AuthorID:     authorID,
		GuestAllowed: guestAllowed,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	_, err := s.db.Exec(`
		INSERT INTO family_shared_notes(id, title, content, author_id, guest_allowed, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.Title, n.Content, n.AuthorID, boolInt(n.GuestAllowed), n.CreatedAt, n.UpdatedAt)
	if err != nil {
		return SharedNote{}, err
	}
	return n, nil
}

func (s *Service) handleListSharedNotes(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id := FromContext(r.Context())
	guestOnly := id != nil && id.IsGuest()
	notes, err := s.ListSharedNotes(guestOnly)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	if notes == nil {
		notes = []SharedNote{}
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"notes": notes})
	return nil
}

func (s *Service) handleCreateSharedNote(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	id := FromContext(r.Context())
	if id != nil && id.IsGuest() {
		httpx.Error(w, r, http.StatusForbidden, "guests cannot create shared notes")
		return nil
	}
	var in struct {
		Title        string `json:"title"`
		Content      string `json:"content"`
		GuestAllowed bool   `json:"guest_allowed"`
	}
	if err := json.Unmarshal(body, &in); err != nil || strings.TrimSpace(in.Title) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "title is required")
		return nil
	}
	author := DefaultOwnerID
	if id != nil && id.AccountID != "" {
		author = id.AccountID
	}
	note, err := s.CreateSharedNote(author, in.Title, in.Content, in.GuestAllowed)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusCreated, note)
	return nil
}

func (s *Service) handleDeleteSharedNote(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id := FromContext(r.Context())
	if id != nil && id.IsGuest() {
		httpx.Error(w, r, http.StatusForbidden, "guests cannot delete shared notes")
		return nil
	}
	noteID := router.Param(r, "id")
	_, err := s.db.Exec(`DELETE FROM family_shared_notes WHERE id = ?`, noteID)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"ok": true})
	return nil
}

package probe

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/yetone/alma/server-go/internal/family"
	"github.com/yetone/alma/server-go/internal/store"
)

type Store struct {
	db *sql.DB
}

func OpenStore(dataDir string) (*Store, error) {
	dbPath := filepath.Join(dataDir, "probe.db")
	conn, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	s := &Store{db: conn}
	if err := s.migrate(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS settings (
			k TEXT PRIMARY KEY,
			v TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS hosts (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			token TEXT NOT NULL UNIQUE,
			group_tag TEXT NOT NULL DEFAULT '默认',
			region TEXT NOT NULL DEFAULT '',
			os TEXT NOT NULL DEFAULT '',
			os_version TEXT NOT NULL DEFAULT '',
			kernel TEXT NOT NULL DEFAULT '',
			arch TEXT NOT NULL DEFAULT '',
			cpu_model TEXT NOT NULL DEFAULT '',
			cpu_cores INTEGER NOT NULL DEFAULT 0,
			cpu_threads INTEGER NOT NULL DEFAULT 0,
			mem_total INTEGER NOT NULL DEFAULT 0,
			swap_total INTEGER NOT NULL DEFAULT 0,
			ip_local TEXT NOT NULL DEFAULT '',
			ip_public TEXT NOT NULL DEFAULT '',
			agent_version TEXT NOT NULL DEFAULT '',
			allow_remote INTEGER NOT NULL DEFAULT 0,
			agent_allow_remote INTEGER NOT NULL DEFAULT 0,
			moonlight_host TEXT NOT NULL DEFAULT '',
			moonlight_app TEXT NOT NULL DEFAULT 'Desktop',
			note TEXT NOT NULL DEFAULT '',
			last_seen INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS metrics_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host_id TEXT NOT NULL,
			ts INTEGER NOT NULL,
			cpu_usage REAL NOT NULL,
			mem_percent REAL NOT NULL,
			net_rx_rate REAL NOT NULL,
			net_tx_rate REAL NOT NULL,
			disk_read_rate REAL NOT NULL,
			disk_write_rate REAL NOT NULL,
			FOREIGN KEY(host_id) REFERENCES hosts(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_history_host_ts ON metrics_history(host_id, ts)`,
		`CREATE TABLE IF NOT EXISTS alerts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host_id TEXT NOT NULL,
			host_name TEXT NOT NULL,
			level TEXT NOT NULL,
			rule TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL,
			detail TEXT NOT NULL,
			resolved INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC)`,
		`CREATE TABLE IF NOT EXISTS audit_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			host_id TEXT NOT NULL,
			host_name TEXT NOT NULL,
			action TEXT NOT NULL,
			target TEXT NOT NULL,
			ok INTEGER NOT NULL,
			message TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC)`,
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st); err != nil {
			return fmt.Errorf("probe migrate: %w", err)
		}
	}
	return nil
}

// SyncPreseededHosts idempotently upserts pre-provisioned hosts from private-config.json
// so devices auto-load with zero QR scan or manual registration.
func (s *Store) SyncPreseededHosts(hosts []family.PreseededHost) error {
	now := time.Now().Unix()
	for _, h := range hosts {
		id := strings.TrimSpace(h.ID)
		tok := strings.TrimSpace(h.Token)
		if id == "" || tok == "" {
			continue
		}
		name := strings.TrimSpace(h.Name)
		if name == "" {
			name = id
		}
		grp := strings.TrimSpace(h.GroupTag)
		if grp == "" {
			grp = "Home"
		}
		mlApp := strings.TrimSpace(h.MoonlightApp)
		if mlApp == "" {
			mlApp = "Desktop"
		}
		_, err := s.db.Exec(`
			INSERT INTO hosts(id, name, token, group_tag, region, allow_remote, moonlight_host, moonlight_app, note, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				name=excluded.name, token=excluded.token, group_tag=excluded.group_tag,
				region=excluded.region, allow_remote=excluded.allow_remote,
				moonlight_host=excluded.moonlight_host, moonlight_app=excluded.moonlight_app,
				note=excluded.note`,
			id, name, tok, grp, strings.TrimSpace(h.Region), boolToInt(h.AllowRemote),
			strings.TrimSpace(h.MoonlightHost), mlApp, strings.TrimSpace(h.Note), now)
		if err != nil {
			return err
		}
	}
	return nil
}

// --- Settings ---

func (s *Store) GetSetting(k string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT v FROM settings WHERE k = ?`, k).Scan(&v)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return v, err
}

func (s *Store) SetSetting(k, v string) error {
	_, err := s.db.Exec(`INSERT INTO settings(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`, k, v)
	return err
}

func (s *Store) GetThresholds() Thresholds {
	raw, err := s.GetSetting("thresholds")
	if err != nil || raw == "" {
		return DefaultThresholds()
	}
	th := DefaultThresholds()
	_ = json.Unmarshal([]byte(raw), &th)
	return th
}

func (s *Store) SetThresholds(th Thresholds) error {
	b, _ := json.Marshal(th)
	return s.SetSetting("thresholds", string(b))
}

func (s *Store) GetPingTargets() []PingTarget {
	raw, err := s.GetSetting("ping_targets")
	if err != nil || raw == "" {
		return DefaultPingTargets()
	}
	var pts []PingTarget
	if err := json.Unmarshal([]byte(raw), &pts); err != nil || len(pts) == 0 {
		return DefaultPingTargets()
	}
	return pts
}

func (s *Store) GetWatchlist() []string {
	raw, err := s.GetSetting("watchlist")
	if err != nil || raw == "" {
		return []string{"alma-server", "alma-lite", "sunshine", "dockerd", "nginx"}
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return []string{}
	}
	return list
}

func (s *Store) GetKnownProcesses() []string {
	raw, err := s.GetSetting("known_processes")
	if err != nil || raw == "" {
		return []string{
			"alma-server", "alma-lite", "sunshine", "moonlight", "dockerd", "containerd",
			"node", "claude", "codex", "go", "rustc", "clang", "python3", "ffmpeg",
			"WindowServer", "kernel_task", "System", "svchost.exe", "explorer.exe",
		}
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil
	}
	return list
}

func (s *Store) GetProbeConfig() ProbeConfig {
	raw, err := s.GetSetting("probe_config")
	if err != nil || raw == "" {
		return DefaultProbeConfig()
	}
	c := DefaultProbeConfig()
	_ = json.Unmarshal([]byte(raw), &c)
	if c.IdleIntervalSec < 10 {
		c.IdleIntervalSec = IdleReportIntervalSec
	}
	if c.ActiveIntervalSec < 1 {
		c.ActiveIntervalSec = ActiveReportIntervalSec
	}
	return c
}

// --- Hosts ---

const hostCols = `id, name, token, group_tag, region, os, os_version, kernel, arch, cpu_model,
	cpu_cores, cpu_threads, mem_total, swap_total, ip_local, ip_public, agent_version,
	allow_remote, agent_allow_remote, moonlight_host, moonlight_app, note, last_seen, created_at`

func scanHost(row interface{ Scan(...any) error }) (Host, error) {
	var h Host
	var allowRemote, agentAllowRemote int
	err := row.Scan(
		&h.ID, &h.Name, &h.Token, &h.GroupTag, &h.Region,
		&h.OS, &h.OSVersion, &h.Kernel, &h.Arch, &h.CPUModel,
		&h.CPUCores, &h.CPUThreads, &h.MemTotal, &h.SwapTotal,
		&h.IPLocal, &h.IPPublic, &h.AgentVersion,
		&allowRemote, &agentAllowRemote,
		&h.MoonlightHost, &h.MoonlightApp, &h.Note,
		&h.LastSeen, &h.CreatedAt,
	)
	h.AllowRemote = allowRemote != 0
	h.AgentAllowRemote = agentAllowRemote != 0
	return h, err
}

func (s *Store) ListHosts() ([]Host, error) {
	rows, err := s.db.Query(`SELECT ` + hostCols + ` FROM hosts ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Host
	for rows.Next() {
		h, err := scanHost(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

func (s *Store) GetHostByID(id string) (*Host, error) {
	h, err := scanHost(s.db.QueryRow(`SELECT `+hostCols+` FROM hosts WHERE id = ?`, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *Store) GetHostByToken(token string) (*Host, error) {
	h, err := scanHost(s.db.QueryRow(`SELECT `+hostCols+` FROM hosts WHERE token = ?`, token))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *Store) CreateHost(h Host) error {
	if h.CreatedAt == 0 {
		h.CreatedAt = time.Now().Unix()
	}
	if h.GroupTag == "" {
		h.GroupTag = "Home"
	}
	if h.MoonlightApp == "" {
		h.MoonlightApp = "Desktop"
	}
	_, err := s.db.Exec(`INSERT INTO hosts(id, name, token, group_tag, region, allow_remote, moonlight_host, moonlight_app, note, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		h.ID, h.Name, h.Token, h.GroupTag, h.Region, boolToInt(h.AllowRemote),
		h.MoonlightHost, h.MoonlightApp, h.Note, h.CreatedAt)
	return err
}

func (s *Store) UpdateHostHello(id string, p HelloPayload, ipPublic string) error {
	_, err := s.db.Exec(`UPDATE hosts SET os=?, os_version=?, kernel=?, arch=?, cpu_model=?, cpu_cores=?, cpu_threads=?,
		mem_total=?, swap_total=?, ip_local=?, ip_public=?, agent_version=?, agent_allow_remote=?, last_seen=? WHERE id=?`,
		p.OS, p.OSVersion, p.Kernel, p.Arch, p.CPUModel, p.CPUCores, p.CPUThreads,
		p.MemTotal, p.SwapTotal, p.IPLocal, ipPublic, p.AgentVersion, boolToInt(p.AllowRemote),
		time.Now().Unix(), id)
	return err
}

func (s *Store) TouchHostLastSeen(id string, ts int64) error {
	_, err := s.db.Exec(`UPDATE hosts SET last_seen=? WHERE id=?`, ts, id)
	return err
}

func (s *Store) DeleteHost(id string) error {
	_, err := s.db.Exec(`DELETE FROM hosts WHERE id=?`, id)
	return err
}

// --- History ---

func (s *Store) InsertHistory(hostID string, p HistoryPoint) error {
	_, err := s.db.Exec(`INSERT INTO metrics_history(host_id, ts, cpu_usage, mem_percent, net_rx_rate, net_tx_rate, disk_read_rate, disk_write_rate)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		hostID, p.TS, p.CPUUsage, p.MemPercent, p.NetRxRate, p.NetTxRate, p.DiskReadRate, p.DiskWriteRate)
	return err
}

func (s *Store) QueryHistory(hostID string, since int64, maxPoints int) ([]HistoryPoint, error) {
	rows, err := s.db.Query(`SELECT ts, cpu_usage, mem_percent, net_rx_rate, net_tx_rate, disk_read_rate, disk_write_rate
		FROM metrics_history WHERE host_id = ? AND ts >= ? ORDER BY ts ASC`, hostID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []HistoryPoint
	for rows.Next() {
		var p HistoryPoint
		if err := rows.Scan(&p.TS, &p.CPUUsage, &p.MemPercent, &p.NetRxRate, &p.NetTxRate, &p.DiskReadRate, &p.DiskWriteRate); err != nil {
			return nil, err
		}
		all = append(all, p)
	}
	if maxPoints <= 0 || len(all) <= maxPoints {
		return all, nil
	}
	step := float64(len(all)) / float64(maxPoints)
	out := make([]HistoryPoint, 0, maxPoints)
	for i := 0; i < maxPoints; i++ {
		idx := int(float64(i) * step)
		if idx >= len(all) {
			idx = len(all) - 1
		}
		out = append(out, all[idx])
	}
	return out, nil
}

func (s *Store) PruneHistory(before int64) error {
	_, err := s.db.Exec(`DELETE FROM metrics_history WHERE ts < ?`, before)
	return err
}

// --- Alerts & Audit ---

func (s *Store) InsertAlert(a AlertRecord) (int64, error) {
	if a.CreatedAt == 0 {
		a.CreatedAt = time.Now().Unix()
	}
	res, err := s.db.Exec(`INSERT INTO alerts(host_id, host_name, level, rule, title, detail, resolved, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
		a.HostID, a.HostName, a.Level, a.Rule, a.Title, a.Detail, boolToInt(a.Resolved), a.CreatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) ListAlerts(limit int) ([]AlertRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, host_id, host_name, level, rule, title, detail, resolved, created_at FROM alerts ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertRecord
	for rows.Next() {
		var a AlertRecord
		var res int
		if err := rows.Scan(&a.ID, &a.HostID, &a.HostName, &a.Level, &a.Rule, &a.Title, &a.Detail, &res, &a.CreatedAt); err != nil {
			return nil, err
		}
		a.Resolved = res != 0
		out = append(out, a)
	}
	return out, nil
}

func (s *Store) ResolveAlert(id int64) error {
	_, err := s.db.Exec(`UPDATE alerts SET resolved = 1 WHERE id = ?`, id)
	return err
}

func (s *Store) InsertAuditLog(l AuditLog) error {
	if l.CreatedAt == 0 {
		l.CreatedAt = time.Now().Unix()
	}
	_, err := s.db.Exec(`INSERT INTO audit_logs(host_id, host_name, action, target, ok, message, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)`,
		l.HostID, l.HostName, l.Action, l.Target, boolToInt(l.OK), l.Message, l.CreatedAt)
	return err
}

func (s *Store) ListAuditLogs(limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.Query(`SELECT id, host_id, host_name, action, target, ok, message, created_at FROM audit_logs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditLog
	for rows.Next() {
		var l AuditLog
		var ok int
		if err := rows.Scan(&l.ID, &l.HostID, &l.HostName, &l.Action, &l.Target, &ok, &l.Message, &l.CreatedAt); err != nil {
			return nil, err
		}
		l.OK = ok != 0
		out = append(out, l)
	}
	return out, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

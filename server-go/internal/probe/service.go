package probe

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/yetone/alma/server-go/internal/family"
	"github.com/yetone/alma/server-go/internal/httpx"
	"github.com/yetone/alma/server-go/internal/router"
)

// Service wires homelab-probe's Store and Hub onto Alma's router.Registry.
type Service struct {
	Store *Store
	Hub   *Hub
}

func Open(dataDir string, cfg family.PrivateConfig, extraHooks AnomalyHooks) (*Service, error) {
	st, err := OpenStore(dataDir)
	if err != nil {
		return nil, err
	}
	if len(cfg.ProbeHosts) > 0 {
		if err := st.SyncPreseededHosts(cfg.ProbeHosts); err != nil {
			_ = st.Close()
			return nil, err
		}
	}
	if cfg.Alerts.NetSpikeMBps > 0 {
		th := st.GetThresholds()
		th.NetSpikeMBps = cfg.Alerts.NetSpikeMBps
		_ = st.SetThresholds(th)
	}
	hooks := extraHooks
	if hooks.OnBarkNotify == nil && cfg.Alerts.BarkURL != "" {
		hooks.OnBarkNotify = NewBarkHook(cfg.Alerts.BarkURL)
	}
	if hooks.OnWeixinNotify == nil && cfg.Alerts.WeixinWebhook != "" {
		hooks.OnWeixinNotify = NewWeixinWebhookHook(cfg.Alerts.WeixinWebhook)
	}
	return &Service{
		Store: st,
		Hub:   NewHub(st, hooks),
	}, nil
}

func (s *Service) Close() {
	if s == nil {
		return
	}
	if s.Hub != nil {
		s.Hub.Close()
	}
	if s.Store != nil {
		_ = s.Store.Close()
	}
}

func (s *Service) Register(reg *router.Registry) {
	if s == nil || reg == nil {
		return
	}
	// Agent outbound WebSocket (protocol-compatible with whomaybe/homelab-probe).
	reg.HandleWS("/ws/agent", Group, http.HandlerFunc(s.handleAgentWS))
	// UI live stream WebSocket (acquires 1s live push while open; falls back to 45s on close).
	reg.HandleWS("/ws/probe/ui", Group, http.HandlerFunc(s.handleUIWS))

	// REST endpoints for Device Info Bar.
	reg.Handle(http.MethodGet, "/api/probe/hosts", Group, false, s.handleListHosts)
	reg.Handle(http.MethodPost, "/api/probe/hosts", Group, true, s.handleCreateHost)
	reg.Handle(http.MethodDelete, "/api/probe/hosts/:id", Group, false, s.handleDeleteHost)
	reg.Handle(http.MethodGet, "/api/probe/hosts/:id/history", Group, false, s.handleHostHistory)
	reg.Handle(http.MethodPost, "/api/probe/lease", Group, true, s.handleLease)
	reg.Handle(http.MethodPost, "/api/probe/hosts/:id/command", Group, true, s.handleCommand)
	reg.Handle(http.MethodPost, "/api/probe/hosts/:id/stream", Group, true, s.handleStream)
	reg.Handle(http.MethodGet, "/api/probe/alerts", Group, false, s.handleAlerts)
	reg.Handle(http.MethodPost, "/api/probe/alerts/:id/resolve", Group, false, s.handleResolveAlert)
	reg.Handle(http.MethodGet, "/api/probe/audit", Group, false, s.handleAudit)
}

func (s *Service) handleAgentWS(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(r.URL.Query().Get("token"))
	if tok == "" {
		http.Error(w, "missing token", http.StatusUnauthorized)
		return
	}
	host, err := s.Store.GetHostByToken(tok)
	if err != nil || host == nil {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ac := s.Hub.RegisterAgent(host.ID, conn)
	defer func() {
		s.Hub.UnregisterAgent(host.ID, ac)
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}()

	remoteIP := clientIP(r)
	for {
		_, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var env Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		switch env.Type {
		case "hello":
			var p HelloPayload
			if json.Unmarshal(env.Payload, &p) == nil {
				s.Hub.HandleHello(host.ID, p, remoteIP)
			}
		case "metrics":
			var f MetricsFrame
			if json.Unmarshal(env.Payload, &f) == nil {
				s.Hub.HandleMetrics(host.ID, f)
			}
		case "command_result":
			var res CommandResult
			if json.Unmarshal(env.Payload, &res) == nil {
				s.Hub.HandleCommandResult(res)
			}
		}
	}
}

func (s *Service) handleUIWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	client := s.Hub.RegisterUI(conn)
	defer s.Hub.UnregisterUI(client)

	for {
		_, _, err := conn.Read(r.Context())
		if err != nil {
			return
		}
	}
}

func (s *Service) handleListHosts(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	snap, err := s.Hub.BuildSnapshot()
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, snap)
	return nil
}

func (s *Service) handleCreateHost(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	var in struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		GroupTag      string `json:"group_tag"`
		Region        string `json:"region"`
		AllowRemote   bool   `json:"allow_remote"`
		MoonlightHost string `json:"moonlight_host"`
		MoonlightApp  string `json:"moonlight_app"`
		Note          string `json:"note"`
	}
	if err := json.Unmarshal(body, &in); err != nil || strings.TrimSpace(in.Name) == "" {
		httpx.Error(w, r, http.StatusBadRequest, "name is required")
		return nil
	}
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = "host_" + randHex(6)
	}
	h := Host{
		ID:            id,
		Name:          strings.TrimSpace(in.Name),
		Token:         "hlp_" + randHex(20),
		GroupTag:      strings.TrimSpace(in.GroupTag),
		Region:        strings.TrimSpace(in.Region),
		AllowRemote:   in.AllowRemote,
		MoonlightHost: strings.TrimSpace(in.MoonlightHost),
		MoonlightApp:  strings.TrimSpace(in.MoonlightApp),
		Note:          strings.TrimSpace(in.Note),
	}
	if err := s.Store.CreateHost(h); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusCreated, h)
	return nil
}

func (s *Service) handleDeleteHost(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id := router.Param(r, "id")
	if err := s.Store.DeleteHost(id); err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"ok": true})
	return nil
}

func (s *Service) handleHostHistory(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id := router.Param(r, "id")
	hours := 1
	if v, err := strconv.Atoi(r.URL.Query().Get("hours")); err == nil && v > 0 && v <= 168 {
		hours = v
	}
	since := time.Now().Add(-time.Duration(hours) * time.Hour).Unix()
	pts, err := s.Store.QueryHistory(id, since, 300)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"points": pts})
	return nil
}

func (s *Service) handleLease(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	var in struct {
		Active bool  `json:"active"`
		TTLSec int64 `json:"ttl_sec"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "invalid json")
		return nil
	}
	s.Hub.SetLiveLease(in.Active, in.TTLSec)
	mode, interval := s.Hub.Mode()
	httpx.JSON(w, r, http.StatusOK, map[string]any{
		"mode":                mode,
		"report_interval_sec": interval,
	})
	return nil
}

func (s *Service) handleCommand(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	id := router.Param(r, "id")
	var in struct {
		Action string `json:"action"`
		Target string `json:"target"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "invalid json")
		return nil
	}
	switch in.Action {
	case "kill_process", "docker_start", "docker_stop", "docker_restart", "stream_start", "stream_stop":
	default:
		httpx.Error(w, r, http.StatusBadRequest, "unsupported action")
		return nil
	}
	res, err := s.Hub.SendCommand(id, in.Action, in.Target)
	if err != nil {
		httpx.Error(w, r, http.StatusForbidden, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, res)
	return nil
}

// handleStream provides the on-demand Sunshine start/stop endpoint so Sunshine
// never needs to remain resident on remote hosts.
func (s *Service) handleStream(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	id := router.Param(r, "id")
	var in struct {
		Action string `json:"action"` // "start" | "stop"
		App    string `json:"app"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "invalid json")
		return nil
	}
	cmdAction := ""
	switch strings.ToLower(strings.TrimSpace(in.Action)) {
	case "start", "stream_start":
		cmdAction = "stream_start"
	case "stop", "stream_stop":
		cmdAction = "stream_stop"
	default:
		httpx.Error(w, r, http.StatusBadRequest, "action must be start or stop")
		return nil
	}
	host, err := s.Store.GetHostByID(id)
	if err != nil || host == nil {
		httpx.Error(w, r, http.StatusNotFound, "host not found")
		return nil
	}
	appName := strings.TrimSpace(in.App)
	if appName == "" {
		appName = host.MoonlightApp
	}
	if appName == "" {
		appName = "Desktop"
	}
	res, err := s.Hub.SendCommand(id, cmdAction, appName)
	if err != nil {
		httpx.Error(w, r, http.StatusForbidden, err.Error())
		return nil
	}
	mlHost := host.MoonlightHost
	if mlHost == "" {
		mlHost = host.IPLocal
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{
		"ok":             res.OK,
		"message":        res.Message,
		"action":         cmdAction,
		"moonlight_host": mlHost,
		"moonlight_app":  appName,
	})
	return nil
}

func (s *Service) handleAlerts(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	list, err := s.Store.ListAlerts(100)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	if list == nil {
		list = []AlertRecord{}
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"alerts": list})
	return nil
}

func (s *Service) handleResolveAlert(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id, err := strconv.ParseInt(router.Param(r, "id"), 10, 64)
	if err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "invalid alert id")
		return nil
	}
	if err := s.Store.ResolveAlert(id); err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"ok": true})
	return nil
}

func (s *Service) handleAudit(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	list, err := s.Store.ListAuditLogs(100)
	if err != nil {
		httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		return nil
	}
	if list == nil {
		list = []AuditLog{}
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"logs": list})
	return nil
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if xr := r.Header.Get("X-Real-IP"); xr != "" {
		return strings.TrimSpace(xr)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Keep unused context import check clean if needed.
var _ context.Context

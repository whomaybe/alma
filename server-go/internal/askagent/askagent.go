// Package askagent provides built-in, zero-MCP cross-machine multi-agent
// orchestration directly inside alma-lite. Any local CLI agent (claude, codex,
// agy, gemini) or human user can invoke `alma-lite ask` / `alma-lite status` or
// call /api/ask-agent/* over HTTP with pre-configured Bearer tokens.
package askagent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/yetone/alma/server-go/internal/httpx"
	"github.com/yetone/alma/server-go/internal/router"
)

const (
	Group          = "ask-agent"
	MaxDepth       = 2
	MaxSummaryByte = 4096
)

// Peer describes a pre-configured remote alma-lite node (no QR code needed).
type Peer struct {
	Name  string `json:"name"`
	URL   string `json:"url"`
	Token string `json:"token,omitempty"`
}

// Config configures the built-in askagent service.
type Config struct {
	NodeName string
	DataDir  string
	Token    string // Bearer token required for remote requests (empty = loopback only)
	Peers    []Peer
}

// TaskRequest is the payload for POST /api/ask-agent/tasks.
type TaskRequest struct {
	Node         string   `json:"node,omitempty"`           // target node name (empty or local = run here)
	Agent        string   `json:"agent"`                    // claude | codex | agy | gemini | shell
	Project      string   `json:"project,omitempty"`        // working directory
	Prompt       string   `json:"prompt"`                   // task prompt or command
	Mode         string   `json:"mode,omitempty"`           // readonly (default) | worktree
	ParentTaskID string   `json:"parent_task_id,omitempty"` // for depth tracking
	CallChain    []string `json:"call_chain,omitempty"`     // cycle guard: ["mac:claude", "emi:agy"]
	TimeoutSec   int      `json:"timeout_sec,omitempty"`    // default 600s
}

// Task is the persisted/in-memory state of an async agent task.
type Task struct {
	ID           string    `json:"id"`
	Node         string    `json:"node"`
	Agent        string    `json:"agent"`
	Project      string    `json:"project,omitempty"`
	Mode         string    `json:"mode"`
	Status       string    `json:"status"` // queued | running | done | failed
	Summary      string    `json:"summary,omitempty"`
	Error        string    `json:"error,omitempty"`
	WorktreePath string    `json:"worktree_path,omitempty"`
	LogFile      string    `json:"log_file,omitempty"`
	Depth        int       `json:"depth"`
	CallChain    []string  `json:"call_chain,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	FinishedAt   time.Time `json:"finished_at,omitempty"`
	RemoteURL    string    `json:"remote_url,omitempty"`
	RemoteID     string    `json:"remote_id,omitempty"`
}

// Service manages local execution queues and remote peer forwarding.
type Service struct {
	cfg     Config
	mu      sync.RWMutex
	tasks   map[string]*Task
	waiters map[string][]chan struct{}
	agyMu   sync.Mutex // FIFO serialization for agy on this host
	client  *http.Client
}

// New creates an askagent Service.
func New(cfg Config) *Service {
	if cfg.NodeName == "" {
		if h, err := os.Hostname(); err == nil && h != "" {
			cfg.NodeName = h
		} else {
			cfg.NodeName = "local"
		}
	}
	return &Service{
		cfg:     cfg,
		tasks:   make(map[string]*Task),
		waiters: make(map[string][]chan struct{}),
		client:  &http.Client{Timeout: 65 * time.Second},
	}
}

// Register mounts /api/ask-agent/* onto the shared router.Registry.
func (s *Service) Register(r *router.Registry) {
	r.Handle(http.MethodPost, "/api/ask-agent/tasks", Group, true, s.handleCreate)
	r.Handle(http.MethodGet, "/api/ask-agent/tasks", Group, false, s.handleList)
	r.Handle(http.MethodGet, "/api/ask-agent/tasks/:id", Group, false, s.handleGet)
	r.Handle(http.MethodGet, "/api/ask-agent/nodes", Group, false, s.handleNodes)
}

func (s *Service) authorized(r *http.Request) bool {
	if s.cfg.Token == "" {
		return true
	}
	// Allow local loopback UI/CLI without manual token entry; remote callers require Bearer token.
	if strings.HasPrefix(r.RemoteAddr, "127.0.0.1:") || strings.HasPrefix(r.RemoteAddr, "[::1]:") {
		return true
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(auth, "Bearer ") && strings.TrimSpace(strings.TrimPrefix(auth, "Bearer ")) == s.cfg.Token {
		return true
	}
	if r.Header.Get("X-Alma-Token") == s.cfg.Token {
		return true
	}
	return false
}

func (s *Service) findPeer(name string) (Peer, bool) {
	for _, p := range s.cfg.Peers {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return Peer{}, false
}

func (s *Service) handleNodes(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	if !s.authorized(r) {
		httpx.Error(w, r, http.StatusUnauthorized, "unauthorized")
		return nil
	}
	type nodeInfo struct {
		Name  string `json:"name"`
		Local bool   `json:"local"`
		URL   string `json:"url,omitempty"`
	}
	out := []nodeInfo{{Name: s.cfg.NodeName, Local: true}}
	for _, p := range s.cfg.Peers {
		out = append(out, nodeInfo{Name: p.Name, Local: false, URL: p.URL})
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"nodes": out})
	return nil
}

func (s *Service) handleList(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	if !s.authorized(r) {
		httpx.Error(w, r, http.StatusUnauthorized, "unauthorized")
		return nil
	}
	s.mu.RLock()
	list := make([]*Task, 0, len(s.tasks))
	for _, t := range s.tasks {
		cp := *t
		list = append(list, &cp)
	}
	s.mu.RUnlock()
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.After(list[j].CreatedAt) })
	if len(list) > 50 {
		list = list[:50]
	}
	httpx.JSON(w, r, http.StatusOK, map[string]any{"tasks": list})
	return nil
}

func (s *Service) handleCreate(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	if !s.authorized(r) {
		httpx.Error(w, r, http.StatusUnauthorized, "unauthorized")
		return nil
	}
	var req TaskRequest
	if err := json.Unmarshal(body, &req); err != nil {
		httpx.Error(w, r, http.StatusBadRequest, "invalid json: "+err.Error())
		return nil
	}
	task, statusCode, err := s.Submit(r.Context(), req)
	if err != nil {
		httpx.Error(w, r, statusCode, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusAccepted, task)
	return nil
}

func (s *Service) handleGet(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	if !s.authorized(r) {
		httpx.Error(w, r, http.StatusUnauthorized, "unauthorized")
		return nil
	}
	id := router.Param(r, "id")
	waitSec, _ := strconv.Atoi(r.URL.Query().Get("wait_sec"))
	if waitSec > 50 {
		waitSec = 50
	}
	task, err := s.Get(r.Context(), id, time.Duration(waitSec)*time.Second)
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, err.Error())
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, task)
	return nil
}

// Submit validates guardrails, forwards to a remote peer if requested, or runs locally.
func (s *Service) Submit(ctx context.Context, req TaskRequest) (*Task, int, error) {
	req.Prompt = strings.TrimSpace(req.Prompt)
	req.Agent = strings.ToLower(strings.TrimSpace(req.Agent))
	if req.Agent == "" {
		req.Agent = "claude"
	}
	if req.Prompt == "" {
		return nil, http.StatusBadRequest, errors.New("prompt is required")
	}
	if req.Mode == "" {
		req.Mode = "readonly"
	}
	if req.Mode != "readonly" && req.Mode != "worktree" {
		return nil, http.StatusBadRequest, errors.New("mode must be readonly or worktree")
	}
	if len(req.CallChain) >= MaxDepth {
		return nil, http.StatusLoopDetected, fmt.Errorf("max call depth (%d) exceeded: %v", MaxDepth, req.CallChain)
	}

	targetNode := strings.TrimSpace(req.Node)
	if targetNode == "" || strings.EqualFold(targetNode, "local") || strings.EqualFold(targetNode, s.cfg.NodeName) {
		targetNode = s.cfg.NodeName
	}

	hop := targetNode + ":" + req.Agent
	for _, seen := range req.CallChain {
		if strings.EqualFold(seen, hop) {
			return nil, http.StatusLoopDetected, fmt.Errorf("cycle detected in call chain: %v -> %s", req.CallChain, hop)
		}
	}
	chain := append(append([]string(nil), req.CallChain...), hop)

	// Remote forwarding to a configured peer node.
	if !strings.EqualFold(targetNode, s.cfg.NodeName) {
		peer, ok := s.findPeer(targetNode)
		if !ok {
			return nil, http.StatusNotFound, fmt.Errorf("unknown target node %q", targetNode)
		}
		fwd := req
		fwd.Node = peer.Name
		fwd.CallChain = req.CallChain
		remoteTask, err := s.forwardCreate(ctx, peer, fwd)
		if err != nil {
			return nil, http.StatusBadGateway, err
		}
		localID := newTaskID()
		now := time.Now()
		t := &Task{
			ID:        localID,
			Node:      peer.Name,
			Agent:     req.Agent,
			Project:   req.Project,
			Mode:      req.Mode,
			Status:    remoteTask.Status,
			Depth:     len(chain),
			CallChain: chain,
			CreatedAt: now,
			UpdatedAt: now,
			RemoteURL: strings.TrimRight(peer.URL, "/"),
			RemoteID:  remoteTask.ID,
		}
		s.mu.Lock()
		s.tasks[localID] = t
		s.mu.Unlock()
		cp := *t
		return &cp, http.StatusAccepted, nil
	}

	// Local execution.
	id := newTaskID()
	now := time.Now()
	logDir := filepath.Join(s.cfg.DataDir, "askagent")
	_ = os.MkdirAll(logDir, 0o755)
	t := &Task{
		ID:        id,
		Node:      s.cfg.NodeName,
		Agent:     req.Agent,
		Project:   req.Project,
		Mode:      req.Mode,
		Status:    "queued",
		Depth:     len(chain),
		CallChain: chain,
		LogFile:   filepath.Join(logDir, id+".log"),
		CreatedAt: now,
		UpdatedAt: now,
	}
	s.mu.Lock()
	s.tasks[id] = t
	s.mu.Unlock()

	go s.runLocal(id, req)
	cp := *t
	return &cp, http.StatusAccepted, nil
}

// Get returns a task, optionally long-polling up to wait for completion.
func (s *Service) Get(ctx context.Context, id string, wait time.Duration) (*Task, error) {
	s.mu.RLock()
	t, ok := s.tasks[id]
	if !ok {
		s.mu.RUnlock()
		return nil, fmt.Errorf("task %q not found", id)
	}
	cp := *t
	s.mu.RUnlock()

	if cp.RemoteURL != "" && cp.RemoteID != "" && (cp.Status == "queued" || cp.Status == "running") {
		peer, _ := s.findPeer(cp.Node)
		if rt, err := s.forwardGet(ctx, peer, cp.RemoteID, int(wait.Seconds())); err == nil {
			s.mu.Lock()
			if cur, ok := s.tasks[id]; ok {
				cur.Status = rt.Status
				cur.Summary = rt.Summary
				cur.Error = rt.Error
				cur.WorktreePath = rt.WorktreePath
				cur.UpdatedAt = time.Now()
				cur.FinishedAt = rt.FinishedAt
				cp = *cur
			}
			s.mu.Unlock()
		}
		return &cp, nil
	}

	if wait <= 0 || cp.Status == "done" || cp.Status == "failed" {
		return &cp, nil
	}

	ch := make(chan struct{}, 1)
	s.mu.Lock()
	if cur, ok := s.tasks[id]; ok && (cur.Status == "done" || cur.Status == "failed") {
		cp = *cur
		s.mu.Unlock()
		return &cp, nil
	}
	s.waiters[id] = append(s.waiters[id], ch)
	s.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	case <-ctx.Done():
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if cur, ok := s.tasks[id]; ok {
		res := *cur
		return &res, nil
	}
	return nil, fmt.Errorf("task %q not found", id)
}

func (s *Service) notifyWaiters(id string) {
	s.mu.Lock()
	ws := s.waiters[id]
	delete(s.waiters, id)
	s.mu.Unlock()
	for _, ch := range ws {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *Service) runLocal(id string, req TaskRequest) {
	// Serialize agy on this host to avoid concurrent session conflicts.
	if req.Agent == "agy" {
		s.agyMu.Lock()
		defer s.agyMu.Unlock()
	}

	s.mu.Lock()
	t := s.tasks[id]
	t.Status = "running"
	t.UpdatedAt = time.Now()
	logPath := t.LogFile
	s.mu.Unlock()

	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 30*time.Minute {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	workDir := strings.TrimSpace(req.Project)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}

	// Write isolation via git worktree when requested and inside a git repo.
	var worktreePath string
	if req.Mode == "worktree" && isGitRepo(workDir) {
		wt := filepath.Join(s.cfg.DataDir, "worktrees", id)
		_ = os.MkdirAll(filepath.Dir(wt), 0o755)
		branch := "alma-task-" + id
		cmd := exec.CommandContext(ctx, "git", "-C", workDir, "worktree", "add", "-b", branch, wt)
		if out, err := cmd.CombinedOutput(); err == nil {
			worktreePath = wt
			workDir = wt
		} else {
			log.Printf("[askagent] worktree fallback for %s: %v (%s)", id, err, strings.TrimSpace(string(out)))
		}
	}

	cmd, err := buildAgentCommand(ctx, req.Agent, req.Prompt, req.Mode, workDir)
	if err != nil {
		s.finish(id, "failed", "", err.Error(), worktreePath)
		return
	}
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(),
		"ALMA_PARENT_TASK_ID="+id,
		"ALMA_TASK_MODE="+req.Mode,
	)

	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	runErr := cmd.Run()
	raw := outBuf.Bytes()
	if logPath != "" {
		_ = os.WriteFile(logPath, raw, 0o600)
	}
	summary := truncateSummary(string(raw))
	if runErr != nil {
		s.finish(id, "failed", summary, runErr.Error(), worktreePath)
		return
	}
	s.finish(id, "done", summary, "", worktreePath)
}

func (s *Service) finish(id, status, summary, errMsg, worktreePath string) {
	now := time.Now()
	s.mu.Lock()
	if t, ok := s.tasks[id]; ok {
		t.Status = status
		t.Summary = summary
		t.Error = errMsg
		t.WorktreePath = worktreePath
		t.UpdatedAt = now
		t.FinishedAt = now
	}
	s.mu.Unlock()
	s.notifyWaiters(id)
}

func buildAgentCommand(ctx context.Context, agent, prompt, mode, _ string) (*exec.Cmd, error) {
	if mode == "readonly" {
		prompt = "[READONLY MODE: inspect/analyze only; do NOT modify files or run mutating commands]\n\n" + prompt
	}
	switch agent {
	case "claude":
		args := []string{"-p", prompt}
		if mode == "readonly" {
			args = append(args, "--permission-mode", "plan")
		}
		return exec.CommandContext(ctx, "claude", args...), nil
	case "codex":
		args := []string{"exec"}
		if mode == "readonly" {
			args = append(args, "--sandbox", "read-only")
		}
		args = append(args, prompt)
		return exec.CommandContext(ctx, "codex", args...), nil
	case "agy":
		return exec.CommandContext(ctx, "agy", "chat", "-p", prompt), nil
	case "gemini":
		return exec.CommandContext(ctx, "gemini", "-p", prompt), nil
	case "shell":
		if mode == "readonly" {
			return nil, errors.New("shell agent requires mode=worktree")
		}
		return exec.CommandContext(ctx, "sh", "-c", prompt), nil
	default:
		return nil, fmt.Errorf("unsupported agent %q (supported: claude, codex, agy, gemini, shell)", agent)
	}
}

func (s *Service) forwardCreate(ctx context.Context, peer Peer, req TaskRequest) (*Task, error) {
	payload, _ := json.Marshal(req)
	u := strings.TrimRight(peer.URL, "/") + "/api/ask-agent/tasks"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if peer.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+peer.Token)
	}
	resp, err := s.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("peer %s returned %d: %s", peer.Name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var t Task
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (s *Service) forwardGet(ctx context.Context, peer Peer, remoteID string, waitSec int) (*Task, error) {
	u := fmt.Sprintf("%s/api/ask-agent/tasks/%s?wait_sec=%d", strings.TrimRight(peer.URL, "/"), remoteID, waitSec)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if peer.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+peer.Token)
	}
	resp, err := s.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("peer %s returned %d: %s", peer.Name, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var t Task
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func isGitRepo(dir string) bool {
	if dir == "" {
		return false
	}
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree")
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func truncateSummary(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= MaxSummaryByte {
		return s
	}
	return s[:MaxSummaryByte] + "\n... [truncated; see full log file]"
}

func newTaskID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "t_" + hex.EncodeToString(b[:])
}

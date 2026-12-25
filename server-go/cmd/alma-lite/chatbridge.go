package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/yetone/alma/server-go/internal/askagent"
	"github.com/yetone/alma/server-go/internal/httpx"
	"github.com/yetone/alma/server-go/internal/router"
	"github.com/yetone/alma/server-go/internal/wshub"
)

type liteMessage struct {
	ID        string `json:"id"`
	Role      string `json:"role"`
	Content   string `json:"content"`
	CreatedAt string `json:"createdAt"`
}

type liteThread struct {
	ID        string        `json:"id"`
	Title     string        `json:"title"`
	Model     string        `json:"model"`
	CreatedAt string        `json:"createdAt"`
	UpdatedAt string        `json:"updatedAt"`
	Messages  []liteMessage `json:"messages"`
}

// liteChatBridge bridges the Alma mobile app's /api/threads & /api/chat routes
// directly to our built-in zero-MCP askagent (claude / codex / agy / gemini).
type liteChatBridge struct {
	ask     *askagent.Service
	ws      *wshub.Channel
	mu      sync.RWMutex
	threads map[string]*liteThread
}

func newLiteChatBridge(ask *askagent.Service, ws *wshub.Channel) *liteChatBridge {
	return &liteChatBridge{
		ask:     ask,
		ws:      ws,
		threads: make(map[string]*liteThread),
	}
}

func (b *liteChatBridge) Register(reg *router.Registry) {
	reg.Handle(http.MethodGet, "/api/threads", "threads", false, b.listThreads)
	reg.Handle(http.MethodPost, "/api/threads", "threads", true, b.createThread)
	reg.Handle(http.MethodGet, "/api/threads/:id", "threads", false, b.getThread)
	reg.Handle(http.MethodDelete, "/api/threads/:id", "threads", false, b.deleteThread)
	reg.Handle(http.MethodGet, "/api/threads/:id/messages", "threads", false, b.getMessages)
	reg.Handle(http.MethodPost, "/api/threads/:id/messages", "threads", true, b.postMessage)
	reg.Handle(http.MethodGet, "/api/threads/:id/file-writes", "threads", false, func(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
		httpx.JSON(w, r, http.StatusOK, []any{})
		return nil
	})
	reg.Handle(http.MethodGet, "/api/threads/:id/diff-stats", "threads", false, func(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
		httpx.JSON(w, r, http.StatusOK, map[string]any{"files": 0, "additions": 0, "deletions": 0})
		return nil
	})
	reg.Handle(http.MethodPost, "/api/chat", "threads", true, b.postChat)
}

func (b *liteChatBridge) listThreads(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	b.mu.RLock()
	out := make([]*liteThread, 0, len(b.threads))
	for _, t := range b.threads {
		cp := *t
		out = append(out, &cp)
	}
	b.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt > out[j].UpdatedAt })
	httpx.JSON(w, r, http.StatusOK, out)
	return nil
}

func (b *liteChatBridge) createThread(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	var in struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &in)
	id := strings.TrimSpace(in.ID)
	if id == "" {
		id = "thr_" + randHex(8)
	}
	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = "新对话"
	}
	model := strings.TrimSpace(in.Model)
	if model == "" {
		model = "alma-lite:claude"
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	t := &liteThread{
		ID:        id,
		Title:     title,
		Model:     model,
		CreatedAt: now,
		UpdatedAt: now,
		Messages:  []liteMessage{},
	}
	b.mu.Lock()
	b.threads[id] = t
	b.mu.Unlock()
	b.broadcast("thread_created", t)
	httpx.JSON(w, r, http.StatusCreated, t)
	return nil
}

func (b *liteChatBridge) getThread(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id := router.Param(r, "id")
	b.mu.RLock()
	t, ok := b.threads[id]
	b.mu.RUnlock()
	if !ok {
		now := time.Now().UTC().Format(time.RFC3339Nano)
		httpx.JSON(w, r, http.StatusOK, &liteThread{
			ID:        id,
			Title:     "新对话",
			Model:     "alma-lite:claude",
			CreatedAt: now,
			UpdatedAt: now,
			Messages:  []liteMessage{},
		})
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, t)
	return nil
}

func (b *liteChatBridge) deleteThread(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id := router.Param(r, "id")
	b.mu.Lock()
	delete(b.threads, id)
	b.mu.Unlock()
	httpx.JSON(w, r, http.StatusOK, map[string]any{"ok": true})
	return nil
}

func (b *liteChatBridge) getMessages(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
	id := router.Param(r, "id")
	b.mu.RLock()
	t, ok := b.threads[id]
	b.mu.RUnlock()
	if !ok {
		httpx.JSON(w, r, http.StatusOK, []any{})
		return nil
	}
	httpx.JSON(w, r, http.StatusOK, t.Messages)
	return nil
}

func (b *liteChatBridge) postMessage(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	id := router.Param(r, "id")
	return b.runChatTurn(w, r, id, body)
}

func (b *liteChatBridge) postChat(w http.ResponseWriter, r *http.Request, body []byte, _ bool) error {
	var peek struct {
		ThreadID string `json:"threadId"`
		ID       string `json:"id"`
	}
	_ = json.Unmarshal(body, &peek)
	id := peek.ThreadID
	if id == "" {
		id = peek.ID
	}
	if id == "" {
		id = "thr_" + randHex(8)
	}
	return b.runChatTurn(w, r, id, body)
}

func (b *liteChatBridge) runChatTurn(w http.ResponseWriter, r *http.Request, threadID string, body []byte) error {
	prompt := extractPrompt(body)
	if prompt == "" {
		httpx.Error(w, r, http.StatusBadRequest, "empty message")
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	userMsg := liteMessage{ID: "msg_" + randHex(6), Role: "user", Content: prompt, CreatedAt: now}

	b.mu.Lock()
	t, ok := b.threads[threadID]
	if !ok {
		t = &liteThread{
			ID:        threadID,
			Title:     shortTitle(prompt),
			Model:     "alma-lite:claude",
			CreatedAt: now,
			UpdatedAt: now,
		}
		b.threads[threadID] = t
	}
	t.Messages = append(t.Messages, userMsg)
	t.UpdatedAt = now
	b.mu.Unlock()

	req := parseWeixinDispatch(prompt)
	task, _, err := b.ask.Submit(r.Context(), req)
	replyText := ""
	if err != nil {
		replyText = "派活失败: " + err.Error()
	} else {
		res, gerr := b.ask.Get(context.Background(), task.ID, 50*time.Second)
		if gerr != nil {
			replyText = fmt.Sprintf("任务已提交 (%s)，查询失败: %v", task.ID, gerr)
		} else if res.Status == "done" {
			replyText = res.Summary
		} else if res.Status == "failed" {
			replyText = fmt.Sprintf("执行失败 (%s): %s\n%s", task.ID, res.Error, res.Summary)
		} else {
			replyText = fmt.Sprintf("任务 [%s] 正在 %s/%s 执行中...", res.ID, res.Node, res.Agent)
		}
	}

	replyNow := time.Now().UTC().Format(time.RFC3339Nano)
	asstMsg := liteMessage{ID: "msg_" + randHex(6), Role: "assistant", Content: replyText, CreatedAt: replyNow}
	b.mu.Lock()
	t.Messages = append(t.Messages, asstMsg)
	t.UpdatedAt = replyNow
	b.mu.Unlock()
	b.broadcast("thread_updated", t)

	httpx.JSON(w, r, http.StatusOK, map[string]any{
		"threadId": threadID,
		"message":  asstMsg,
		"content":  replyText,
	})
	return nil
}

func (b *liteChatBridge) broadcast(typ string, data any) {
	if b.ws == nil {
		return
	}
	msg, err := json.Marshal(map[string]any{"type": typ, "data": data})
	if err == nil {
		b.ws.Broadcast(msg, nil)
	}
}

func extractPrompt(body []byte) string {
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return ""
	}
	for _, k := range []string{"content", "prompt", "text", "message"} {
		if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	if msgs, ok := obj["messages"].([]any); ok && len(msgs) > 0 {
		for i := len(msgs) - 1; i >= 0; i-- {
			if m, ok := msgs[i].(map[string]any); ok {
				if s, ok := m["content"].(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
	}
	return ""
}

func shortTitle(s string) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) > 24 {
		return string(r[:24]) + "..."
	}
	return string(r)
}

func randHex(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// Command alma-lite is a pure-Go, zero-Node.js trimmed build of Alma's
// server-go backend. It leaves all upstream files untouched and imports only
// the core packages needed for multi-device remote control, WeChat dispatch,
// screen-live, computer-use, herdr multi-CLI management, and built-in
// cross-machine agent orchestration (`alma-lite ask` / `status` / `nodes`).
package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/yetone/alma/server-go/internal/askagent"
	"github.com/yetone/alma/server-go/internal/capturehost"
	"github.com/yetone/alma/server-go/internal/computeruse"
	"github.com/yetone/alma/server-go/internal/fsbrowse"
	"github.com/yetone/alma/server-go/internal/gctune"
	"github.com/yetone/alma/server-go/internal/health"
	"github.com/yetone/alma/server-go/internal/herdr"
	"github.com/yetone/alma/server-go/internal/herdrremote"
	"github.com/yetone/alma/server-go/internal/httpx"
	"github.com/yetone/alma/server-go/internal/jsonx"
	"github.com/yetone/alma/server-go/internal/mobilerelay"
	"github.com/yetone/alma/server-go/internal/nativepower"
	"github.com/yetone/alma/server-go/internal/originguard"
	"github.com/yetone/alma/server-go/internal/remotehosts"
	"github.com/yetone/alma/server-go/internal/router"
	"github.com/yetone/alma/server-go/internal/screenlive"
	"github.com/yetone/alma/server-go/internal/secrets"
	"github.com/yetone/alma/server-go/internal/settings"
	"github.com/yetone/alma/server-go/internal/store"
	"github.com/yetone/alma/server-go/internal/terminal"
	"github.com/yetone/alma/server-go/internal/weixin"
	"github.com/yetone/alma/server-go/internal/weixinbot"
	"github.com/yetone/alma/server-go/internal/wshub"
)

const defaultPort = 23001

var buildVersion = "alma-lite-dev"

type liteConfig struct {
	Port       int             `json:"port,omitempty"`
	Bind       string          `json:"bind,omitempty"`
	NodeName   string          `json:"node_name,omitempty"`
	Token      string          `json:"token,omitempty"`
	RelayURL   string          `json:"relay_url,omitempty"`
	RelayToken string          `json:"relay_token,omitempty"`
	Peers      []askagent.Peer `json:"peers,omitempty"`
}

func defaultDataDir() string {
	if v := strings.TrimSpace(os.Getenv("ALMA_DATA_DIR")); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".alma-lite")
}

func loadLiteConfig(dataDir string) liteConfig {
	cfg := liteConfig{Port: defaultPort, Bind: "127.0.0.1"}
	if b, err := os.ReadFile(filepath.Join(dataDir, "lite-config.json")); err == nil {
		_ = json.Unmarshal(b, &cfg)
	}
	if p, err := strconv.Atoi(os.Getenv("ALMA_PORT")); err == nil && p > 0 {
		cfg.Port = p
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_BIND")); v != "" {
		cfg.Bind = v
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_NODE_NAME")); v != "" {
		cfg.NodeName = v
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_TOKEN")); v != "" {
		cfg.Token = v
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_RELAY_URL")); v != "" {
		cfg.RelayURL = v
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_RELAY_TOKEN")); v != "" {
		cfg.RelayToken = v
	}
	if raw := strings.TrimSpace(os.Getenv("ALMA_PEERS")); raw != "" {
		var peers []askagent.Peer
		if json.Unmarshal([]byte(raw), &peers) == nil {
			cfg.Peers = peers
		}
	}
	if cfg.Port <= 0 {
		cfg.Port = defaultPort
	}
	if cfg.Bind == "" {
		cfg.Bind = "127.0.0.1"
	}
	return cfg
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "-v", "--version":
			fmt.Println(buildVersion)
			return
		case "ask":
			runAskCLI(os.Args[2:])
			return
		case "status":
			runStatusCLI(os.Args[2:])
			return
		case "nodes":
			runNodesCLI(os.Args[2:])
			return
		case "weixin-login":
			runWeixinLoginCLI(os.Args[2:])
			return
		case "relay-enable":
			runRelayEnableCLI(os.Args[2:])
			return
		case "serve":
			runServe(os.Args[2:])
			return
		case "help", "-h", "--help":
			printUsage()
			return
		}
	}
	runServe(os.Args[1:])
}

func printUsage() {
	fmt.Printf(`alma-lite (%s) — Pure-Go lightweight multi-device & multi-agent host

Usage:
  alma-lite [serve] [--port 23001] [--bind 127.0.0.1] [--data-dir ~/.alma-lite]
                    [--node-name emi] [--token <secret>] [--relay <url>]
  alma-lite ask [--server http://127.0.0.1:23001] [--token <secret>]
                [--node emi] [--agent claude|codex|agy|gemini] [--mode readonly|worktree]
                [--project /path] [--wait 30] "<prompt>"
  alma-lite status [--server http://127.0.0.1:23001] [--token <secret>] [--wait 30] <task_id>
  alma-lite nodes  [--server http://127.0.0.1:23001] [--token <secret>]
  alma-lite weixin-login [--server http://127.0.0.1:23001]
  alma-lite relay-enable [--server http://127.0.0.1:23001] [--url https://relay.alma.now]
  alma-lite version
`, buildVersion)
}

func runServe(args []string) {
	gctune.Start()

	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDirFlag := fs.String("data-dir", defaultDataDir(), "data directory")
	portFlag := fs.Int("port", 0, "listen port")
	bindFlag := fs.String("bind", "", "bind host")
	nodeNameFlag := fs.String("node-name", "", "node name for cross-machine dispatch")
	tokenFlag := fs.String("token", "", "pre-shared auth token (auto-connect without QR)")
	relayFlag := fs.String("relay", "", "pre-configured relay URL")
	_ = fs.Parse(args)

	dataDir := *dataDirFlag
	_ = os.MkdirAll(dataDir, 0o755)
	cfg := loadLiteConfig(dataDir)
	if *portFlag > 0 {
		cfg.Port = *portFlag
	}
	if *bindFlag != "" {
		cfg.Bind = *bindFlag
	}
	if *nodeNameFlag != "" {
		cfg.NodeName = *nodeNameFlag
	}
	if *tokenFlag != "" {
		cfg.Token = *tokenFlag
	}
	if *relayFlag != "" {
		cfg.RelayURL = *relayFlag
	}

	dbPath := filepath.Join(dataDir, "alma-lite.db")
	db, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("[alma-lite] open sqlite %s: %v", dbPath, err)
	}
	defer db.Close()
	if err := ensureLiteSchema(db, cfg); err != nil {
		log.Fatalf("[alma-lite] init schema: %v", err)
	}
	dbFn := func() *sql.DB { return db }

	reg := router.New("all")

	// 1. Core health, settings, secrets
	// Report protocol-compatible semver (>= 0.4.408) so official Alma mobile app
	// unlocks all native panels without prompting to update.
	healthSvc := &health.Service{
		DB:           dbFn,
		Ready:        func() bool { return true },
		DataDir:      dataDir,
		Version:      "0.9.0",
		BuildVersion: buildVersion,
		Headless:     func() bool { return runtime.GOOS == "linux" && os.Getenv("DISPLAY") == "" },
	}
	settingsW := &wshub.Channel{Name: "settings"}
	settingsSvc := &settings.Service{
		DB:      dbFn,
		Channel: settingsW,
		OnWrite: healthSvc.Invalidate,
	}
	reg.Handle(http.MethodGet, "/api/health", health.Group, false, healthSvc.Get)
	reg.Handle(http.MethodGet, "/api/settings", settings.Group, false, settingsSvc.Get)
	reg.Handle(http.MethodPut, "/api/settings", settings.Group, true, settingsSvc.Put)
	reg.Handle(http.MethodPost, "/api/settings/reset", settings.Group, false, settingsSvc.Reset)
	reg.HandleWS("/ws/settings", settings.Group, settingsW)
	// Mobile app opens /ws/threads as its primary sync/heartbeat WebSocket.
	threadsW := &wshub.Channel{Name: "threads"}
	reg.HandleWS("/ws/threads", "threads", threadsW)
	reg.Handle(http.MethodGet, "/api/workspaces", "workspaces", false, func(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
		httpx.JSON(w, r, http.StatusOK, []any{})
		return nil
	})
	// Lightweight empty stubs for optional mobile dashboard tabs so iPhone app stays clean with 0 errors.
	for _, p := range []string{"/api/thread-labels", "/api/cron/jobs", "/api/lead/all", "/api/bots", "/api/boards", "/api/personal/runs", "/api/herdr/archive"} {
		path := p
		reg.Handle(http.MethodGet, path, "lite-stubs", false, func(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
			httpx.JSON(w, r, http.StatusOK, []any{})
			return nil
		})
	}
	reg.Handle(http.MethodGet, "/api/models", "lite-stubs", false, func(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
		httpx.JSON(w, r, http.StatusOK, []map[string]any{
			{"id": "alma-lite:claude", "name": "Claude CLI (Local)", "provider": "alma-lite"},
			{"id": "alma-lite:agy", "name": "Antigravity CLI (Local)", "provider": "alma-lite"},
			{"id": "alma-lite:codex", "name": "Codex CLI (Local)", "provider": "alma-lite"},
		})
		return nil
	})
	for _, p := range []string{"/api/alma/vitals", "/api/personal", "/api/personal/today", "/api/personal/past", "/api/update/status", "/api/translate/live/model"} {
		path := p
		reg.Handle(http.MethodGet, path, "lite-stubs", false, func(w http.ResponseWriter, r *http.Request, _ []byte, _ bool) error {
			httpx.JSON(w, r, http.StatusOK, map[string]any{})
			return nil
		})
	}
	secrets.Register(reg, dbFn)

	// 2. Computer Use (upstream as-is, pure Go)
	(&computeruse.Service{DB: dbFn, Settings: settingsSvc.Stored}).Register(reg)

	// 3. Multi-CLI Herdr + Remote Hosts + Terminal + File Browser + NativePower + CaptureHost
	herdrRem := herdrremote.New()
	herdrRem.Register(reg)
	herdrSvc := &herdr.Service{
		DataDir: dataDir,
		DB:      dbFn,
		Idle:    func(context.Context) (herdr.IdleEnv, bool) { return herdr.IdleEnv{}, true },
	}
	herdrSvc.Register(reg)

	remotehosts.Register(reg, &remotehosts.Service{DB: dbFn})
	fsbrowse.RegisterIdle(reg, func() bool { return true })

	termMgr := terminal.NewManager(nil)
	termMgr.Idle = func() bool { return true }
	terminal.Register(reg, termMgr)
	reg.HandleWS("/ws/terminal", terminal.Group, &terminal.WS{
		M:         termMgr,
		WaitReady: func(context.Context) error { return nil },
	})

	nativePwr := &nativepower.Service{Idle: func() bool { return true }}
	nativePwr.Register(reg)

	captureSvc := &capturehost.Service{NodeUp: func() bool { return false }}
	captureSvc.Register(reg)

	// 4. Mobile E2EE Relay (pure Go, auto-connect via stored/pre-seeded settings, no QR needed)
	localAddr := fmt.Sprintf("127.0.0.1:%d", cfg.Port)
	relayRT := mobilerelay.NewRuntime(mobilerelay.RuntimeConfig{
		LocalAddr: localAddr,
		RelayHTTP: func() *http.Client { return http.DefaultClient },
	})
	relaySync := mobilerelay.NewSyncer(mobilerelay.SyncerConfig{
		Relay:    relayRT,
		Settings: settingsSvc.Stored,
		DeviceName: func(st *jsonx.Object) string {
			if cfg.NodeName != "" {
				return cfg.NodeName
			}
			var raw any
			if st != nil {
				raw = st.Val("deviceName")
			}
			return health.ResolveDeviceName(raw, health.AutoDeviceName())
		},
		LogFile:      filepath.Join(dataDir, "logs", "mobile-relay.log"),
		LocalAddr:    localAddr,
		DeclinedPath: filepath.Join(dataDir, "lan-firewall-tailnet-declined"),
	})
	mobilerelay.Register(reg, &mobilerelay.Service{
		Settings: settingsSvc,
		Relay:    relayRT,
		Sync:     relaySync.Sync,
		Live: func(ctx context.Context, sync bool, _ *jsonx.Object) (*jsonx.Object, error) {
			if sync {
				relaySync.Sync(ctx)
			}
			b, err := json.Marshal(relayRT.Status())
			if err != nil {
				return jsonx.NewObject(), nil
			}
			v, err := jsonx.Parse(b)
			if err != nil {
				return jsonx.NewObject(), nil
			}
			o, ok := jsonx.AsObject(v)
			if !ok {
				o = jsonx.NewObject()
			}
			o.Set("lanFirewall", relaySync.LanFirewall())
			return o, nil
		},
	})

	// 5. Built-in cross-machine multi-agent orchestrator (no MCP!) + mobile chat bridge + /ws/screen
	askSvc := askagent.New(askagent.Config{
		NodeName: cfg.NodeName,
		DataDir:  dataDir,
		Token:    cfg.Token,
		Peers:    cfg.Peers,
	})
	askSvc.Register(reg)
	newLiteChatBridge(askSvc, threadsW).Register(reg)

	screenSocks := &screenlive.Sockets{
		Hub: screenlive.NewHub(screenlive.Deps{
			Platform: runtime.GOOS,
			Logf:     log.Printf,
		}),
	}
	reg.HandleWS("/ws/screen", "screen-live", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		screenSocks.ServeHTTP(w, r, screenlive.Options{}, false, true)
	}))

	// 6. Pure-Go WeChat channel (login routes + live bot wired directly to askagent)
	wxStateDir := filepath.Join(dataDir, "weixin-state")
	wxBot := weixinbot.New(weixinbot.Config{
		StateDir: wxStateDir,
		LogDir:   filepath.Join(dataDir, "logs"),
		Logf:     log.Printf,
		OnMessage: func(userID, text, _ string, _ []weixinbot.Media) (weixinbot.Reply, error) {
			req := parseWeixinDispatch(text)
			t, _, err := askSvc.Submit(context.Background(), req)
			if err != nil {
				return weixinbot.Reply{Text: "派活失败: " + err.Error()}, nil
			}
			res, err := askSvc.Get(context.Background(), t.ID, 45*time.Second)
			if err != nil {
				return weixinbot.Reply{Text: fmt.Sprintf("任务已提交 (%s)，查询失败: %v", t.ID, err)}, nil
			}
			if res.Status == "done" {
				return weixinbot.Reply{Text: res.Summary}, nil
			}
			if res.Status == "failed" {
				return weixinbot.Reply{Text: fmt.Sprintf("执行失败 (%s): %s\n%s", t.ID, res.Error, res.Summary)}, nil
			}
			return weixinbot.Reply{Text: fmt.Sprintf("任务 [%s] 正在 %s/%s 执行中，可稍后查询", res.ID, res.Node, res.Agent)}, nil
		},
	})
	wxSvc := &weixin.Service{
		DataDir: dataDir,
		Bot:     &liteWeixinBot{b: wxBot},
		Idle:    func() bool { return true },
		Start:   func() { go wxBot.Start() },
	}
	wxSvc.Register(reg)
	if wxBot.UserLoggedIn() {
		go wxBot.Start()
		log.Printf("[alma-lite] WeChat bot active (credentials loaded)")
	}

	// Start E2EE relay sync asynchronously.
	go relaySync.Sync(context.Background())

	webUI := newWebUIHandler()
	handler := newLiteHTTPHandler(reg, webUI)
	addr := net.JoinHostPort(cfg.Bind, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("[alma-lite] listen %s: %v", addr, err)
	}

	routes, ws := reg.Routes()
	log.Printf("[alma-lite] %s listening on http://%s (pure Go, 0 Node.js, %d HTTP routes, %d WS routes, node=%q)",
		buildVersion, addr, len(routes), len(ws), cfg.NodeName)

	hs := &http.Server{Handler: handler, ReadHeaderTimeout: 30 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[alma-lite] http serve error: %v", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Printf("[alma-lite] shutting down...")
	relaySync.Close()
	sctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
}

func ensureLiteSchema(db *sql.DB, cfg liteConfig) error {
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS app_settings (
			id TEXT PRIMARY KEY,
			settings_data TEXT NOT NULL,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS memories (id TEXT PRIMARY KEY);
		CREATE TABLE IF NOT EXISTS memory_metadata (key TEXT PRIMARY KEY, value TEXT);
	`); err != nil {
		return err
	}
	var count int
	if err := db.QueryRow(`SELECT count(*) FROM app_settings WHERE id = 'default'`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		seed := map[string]any{}
		if cfg.NodeName != "" {
			seed["deviceName"] = cfg.NodeName
		}
		if cfg.RelayURL != "" {
			relay := map[string]any{
				"enabled": true,
				"url":     cfg.RelayURL,
			}
			if cfg.RelayToken != "" {
				relay["token"] = cfg.RelayToken
			}
			seed["mobileRelay"] = relay
		}
		b, _ := json.Marshal(seed)
		now := time.Now().UTC().Format(time.RFC3339)
		_, err := db.Exec(`INSERT INTO app_settings (id, settings_data, created_at, updated_at) VALUES ('default', ?, ?, ?)`, string(b), now, now)
		return err
	}
	return nil
}

func newLiteHTTPHandler(reg *router.Registry, webUI http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if originguard.Refuse(w, r) {
			return
		}
		if ws := reg.LookupWS(r); ws != nil {
			ws.Handler.ServeHTTP(w, r)
			return
		}
		rt := reg.Lookup(r)
		if rt == nil {
			if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/ws/") && webUI != nil {
				webUI.ServeHTTP(w, r)
				return
			}
			log.Printf("[alma-lite] 404 %s %s", r.Method, r.URL.Path)
			httpx.Error(w, r, http.StatusNotFound, "not found in alma-lite")
			return
		}
		var (
			body []byte
			over bool
		)
		if rt.WantBody && r.Body != nil {
			b, err := io.ReadAll(io.LimitReader(r.Body, httpx.BodyLimit+1))
			if err != nil {
				httpx.Error(w, r, http.StatusBadRequest, err.Error())
				return
			}
			if int64(len(b)) > httpx.BodyLimit {
				over = true
				b = b[:httpx.BodyLimit]
			}
			body = b
		}
		if err := rt.Handler(w, r, body, over); err != nil {
			httpx.Error(w, r, http.StatusInternalServerError, err.Error())
		}
	})
}

// parseWeixinDispatch parses "@node @agent prompt" or plain prompt from WeChat.
func parseWeixinDispatch(text string) askagent.TaskRequest {
	req := askagent.TaskRequest{Agent: "claude", Mode: "readonly"}
	fields := strings.Fields(text)
	var rest []string
	for _, f := range fields {
		if strings.HasPrefix(f, "@") && len(f) > 1 {
			tag := strings.ToLower(strings.TrimPrefix(f, "@"))
			switch tag {
			case "claude", "codex", "agy", "gemini":
				req.Agent = tag
			case "write", "worktree":
				req.Mode = "worktree"
			default:
				if req.Node == "" {
					req.Node = tag
				}
			}
			continue
		}
		rest = append(rest, f)
	}
	req.Prompt = strings.Join(rest, " ")
	if req.Prompt == "" {
		req.Prompt = strings.TrimSpace(text)
	}
	return req
}

// --- Built-in CLI subcommands (zero MCP needed) ---

func cliBase(serverFlag, tokenFlag string) (string, string) {
	cfg := loadLiteConfig(defaultDataDir())
	srv := strings.TrimSpace(serverFlag)
	if srv == "" {
		srv = fmt.Sprintf("http://127.0.0.1:%d", cfg.Port)
	}
	tok := strings.TrimSpace(tokenFlag)
	if tok == "" {
		tok = cfg.Token
	}
	return strings.TrimRight(srv, "/"), tok
}

func runAskCLI(args []string) {
	fs := flag.NewFlagSet("ask", flag.ExitOnError)
	serverFlag := fs.String("server", "", "alma-lite server URL")
	tokenFlag := fs.String("token", "", "auth token")
	nodeFlag := fs.String("node", "", "target node (default: local)")
	agentFlag := fs.String("agent", "claude", "agent: claude|codex|agy|gemini")
	modeFlag := fs.String("mode", "readonly", "mode: readonly|worktree")
	projectFlag := fs.String("project", "", "working directory")
	waitFlag := fs.Int("wait", 30, "seconds to wait for result (0 = async return task_id immediately)")
	_ = fs.Parse(args)

	prompt := strings.TrimSpace(strings.Join(fs.Args(), " "))
	if prompt == "" {
		fmt.Fprintln(os.Stderr, "error: prompt is required")
		os.Exit(1)
	}
	srv, tok := cliBase(*serverFlag, *tokenFlag)
	payload, _ := json.Marshal(askagent.TaskRequest{
		Node:    *nodeFlag,
		Agent:   *agentFlag,
		Mode:    *modeFlag,
		Project: *projectFlag,
		Prompt:  prompt,
	})
	req, _ := http.NewRequest(http.MethodPost, srv+"/api/ask-agent/tasks", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		fmt.Fprintf(os.Stderr, "error (%d): %s\n", resp.StatusCode, strings.TrimSpace(string(body)))
		os.Exit(1)
	}
	var task askagent.Task
	_ = json.Unmarshal(body, &task)
	if *waitFlag <= 0 {
		fmt.Println(string(body))
		return
	}
	pollTask(srv, tok, task.ID, *waitFlag)
}

func runStatusCLI(args []string) {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	serverFlag := fs.String("server", "", "alma-lite server URL")
	tokenFlag := fs.String("token", "", "auth token")
	waitFlag := fs.Int("wait", 0, "long-poll seconds")
	_ = fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: alma-lite status [--wait 30] <task_id>")
		os.Exit(1)
	}
	srv, tok := cliBase(*serverFlag, *tokenFlag)
	pollTask(srv, tok, fs.Arg(0), *waitFlag)
}

func pollTask(srv, tok, id string, waitSec int) {
	u := fmt.Sprintf("%s/api/ask-agent/tasks/%s?wait_sec=%d", srv, id, waitSec)
	req, _ := http.NewRequest(http.MethodGet, u, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: time.Duration(waitSec+15) * time.Second}).Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
}

func runNodesCLI(args []string) {
	fs := flag.NewFlagSet("nodes", flag.ExitOnError)
	serverFlag := fs.String("server", "", "alma-lite server URL")
	tokenFlag := fs.String("token", "", "auth token")
	_ = fs.Parse(args)
	srv, tok := cliBase(*serverFlag, *tokenFlag)
	req, _ := http.NewRequest(http.MethodGet, srv+"/api/ask-agent/nodes", nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
}

type liteWeixinBot struct{ b *weixinbot.Bot }

func (w *liteWeixinBot) Prepare() bool         { return w.b.UserLoggedIn() && !w.b.TokenStale() }
func (w *liteWeixinBot) Adopt()                { w.b.Adopt() }
func (w *liteWeixinBot) Logout() bool          { w.b.Forget(); return true }
func (w *liteWeixinBot) Status() *jsonx.Object { return w.b.Status() }

func runWeixinLoginCLI(args []string) {
	fs := flag.NewFlagSet("weixin-login", flag.ExitOnError)
	serverFlag := fs.String("server", "", "alma-lite server URL")
	_ = fs.Parse(args)
	srv, _ := cliBase(*serverFlag, "")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Get(srv + "/api/weixin/qrcode")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Println(string(body))
}

func runRelayEnableCLI(args []string) {
	fs := flag.NewFlagSet("relay-enable", flag.ExitOnError)
	serverFlag := fs.String("server", "", "alma-lite server URL")
	urlFlag := fs.String("url", "", "optional custom relay URL (default: official relay.alma.now)")
	_ = fs.Parse(args)
	srv, _ := cliBase(*serverFlag, "")
	payload := map[string]any{"e2e": true}
	if strings.TrimSpace(*urlFlag) != "" {
		payload["serverUrl"] = strings.TrimSpace(*urlFlag)
	}
	b, _ := json.Marshal(payload)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Post(srv+"/api/mobile-relay/enable", "application/json", bytes.NewReader(b))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	fmt.Println(string(out))
}

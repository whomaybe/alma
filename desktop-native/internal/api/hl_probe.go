package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// ProbeHost mirrors server-go/internal/probe.Host.
type ProbeHost struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	GroupTag         string `json:"group_tag"`
	Region           string `json:"region"`
	OS               string `json:"os"`
	OSVersion        string `json:"os_version"`
	Arch             string `json:"arch"`
	CPUModel         string `json:"cpu_model"`
	CPUCores         int    `json:"cpu_cores"`
	MemTotal         uint64 `json:"mem_total"`
	IPLocal          string `json:"ip_local"`
	AllowRemote      bool   `json:"allow_remote"`
	AgentAllowRemote bool   `json:"agent_allow_remote"`
	MoonlightHost    string `json:"moonlight_host"`
	MoonlightApp     string `json:"moonlight_app"`
	StreamActive     bool   `json:"stream_active"`
	Online           bool   `json:"online"`
	LastSeen         int64  `json:"last_seen"`
}

type ProbeDisk struct {
	Name  string `json:"name"`
	Mount string `json:"mount"`
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
}

type ProbeTemp struct {
	Label   string  `json:"label"`
	Celsius float64 `json:"celsius"`
}

type ProbeMetrics struct {
	TS            int64       `json:"ts"`
	Uptime        uint64      `json:"uptime"`
	CPUUsage      float64     `json:"cpu_usage"`
	MemUsed       uint64      `json:"mem_used"`
	NetRxRate     float64     `json:"net_rx_rate"`
	NetTxRate     float64     `json:"net_tx_rate"`
	DiskReadRate  float64     `json:"disk_read_rate"`
	DiskWriteRate float64     `json:"disk_write_rate"`
	Disks         []ProbeDisk `json:"disks"`
	Temps         []ProbeTemp `json:"temps"`
}

type ProbeHostWithMetrics struct {
	Host    ProbeHost     `json:"host"`
	Metrics *ProbeMetrics `json:"metrics,omitempty"`
	Status  string        `json:"status"` // ok | warn | crit | off
}

type ProbeSnapshot struct {
	Type              string                 `json:"type"`
	Mode              string                 `json:"mode"` // "idle" | "live"
	ReportIntervalSec int                    `json:"report_interval_sec"`
	Hosts             []ProbeHostWithMetrics `json:"hosts"`
	TS                int64                  `json:"ts"`
}

type ProbeAlert struct {
	ID        int64  `json:"id"`
	HostID    string `json:"host_id"`
	HostName  string `json:"host_name"`
	Level     string `json:"level"`
	Rule      string `json:"rule"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	Resolved  bool   `json:"resolved"`
	CreatedAt int64  `json:"created_at"`
}

type ProbeStreamResponse struct {
	OK            bool   `json:"ok"`
	Message       string `json:"message"`
	Action        string `json:"action"`
	MoonlightHost string `json:"moonlight_host"`
	MoonlightApp  string `json:"moonlight_app"`
}

type FamilyIdentity struct {
	AccountID        string `json:"account_id"`
	Name             string `json:"name"`
	Role             string `json:"role"`
	DeviceID         string `json:"device_id,omitempty"`
	DeviceName       string `json:"device_name,omitempty"`
	CanRemoteControl bool   `json:"can_remote_control"`
	CanTerminal      bool   `json:"can_terminal"`
	Authenticated    bool   `json:"authenticated"`
}

type FamilyAccount struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Role             string `json:"role"`
	CanRemoteControl bool   `json:"can_remote_control"`
	CanTerminal      bool   `json:"can_terminal"`
}

// familyTokenStore keeps per-client family device keys without altering Client's
// upstream struct layout beyond one tiny hook in doReq.
var familyTokens sync.Map // *Client -> string

func (c *Client) SetFamilyToken(tok string) {
	if c == nil {
		return
	}
	if tok == "" {
		familyTokens.Delete(c)
		return
	}
	familyTokens.Store(c, tok)
}

func (c *Client) FamilyToken() string {
	if c == nil {
		return ""
	}
	v, ok := familyTokens.Load(c)
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func (c *Client) applyFamilyHeader(req *http.Request) {
	if tok := c.FamilyToken(); tok != "" {
		req.Header.Set("X-Alma-Family-Token", tok)
	}
}

func (c *Client) ProbeHosts(ctx context.Context) (ProbeSnapshot, error) {
	var out ProbeSnapshot
	err := c.do(ctx, http.MethodGet, "/api/probe/hosts", nil, &out)
	return out, err
}

func (c *Client) ProbeAlerts(ctx context.Context) ([]ProbeAlert, error) {
	var resp struct {
		Alerts []ProbeAlert `json:"alerts"`
	}
	err := c.do(ctx, http.MethodGet, "/api/probe/alerts", nil, &resp)
	return resp.Alerts, err
}

func (c *Client) ProbeStream(ctx context.Context, hostID, action, app string) (ProbeStreamResponse, error) {
	var out ProbeStreamResponse
	body := map[string]string{"action": action, "app": app}
	err := c.do(ctx, http.MethodPost, "/api/probe/hosts/"+url.PathEscape(hostID)+"/stream", body, &out)
	return out, err
}

func (c *Client) FamilyMe(ctx context.Context) (FamilyIdentity, error) {
	var out FamilyIdentity
	err := c.do(ctx, http.MethodGet, "/api/family/me", nil, &out)
	return out, err
}

func (c *Client) FamilyAccounts(ctx context.Context) ([]FamilyAccount, error) {
	var resp struct {
		Accounts []FamilyAccount `json:"accounts"`
	}
	err := c.do(ctx, http.MethodGet, "/api/family/accounts", nil, &resp)
	return resp.Accounts, err
}

// RunProbeWS opens /ws/probe/ui (switching the probe control plane into 1s
// live push mode while open) and invokes onSnap on each snapshot until ctx is
// canceled (which closes the socket and lets the backend fall back to 45s).
func (c *Client) RunProbeWS(ctx context.Context, onSnap func(ProbeSnapshot), onErr func(error)) {
	if c == nil {
		return
	}
	u := c.WSURL("/ws/probe/ui")
	if tok := c.FamilyToken(); tok != "" {
		u += "?family_token=" + url.QueryEscape(tok)
	}
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		conn, _, err := websocket.Dial(ctx, u, nil)
		if err != nil {
			if onErr != nil {
				onErr(err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				if backoff < 5*time.Second {
					backoff *= 2
				}
			}
			continue
		}
		backoff = time.Second
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				_ = conn.Close(websocket.StatusNormalClosure, "")
				break
			}
			var snap ProbeSnapshot
			if json.Unmarshal(data, &snap) == nil && onSnap != nil {
				onSnap(snap)
			}
		}
	}
}

// Package probe integrates the homelab-probe control plane into Alma's Go
// server with interaction-driven frequency scaling (45s idle heartbeat ->
// 1s live push when the Device Info Bar is open -> automatic fallback),
// deterministic Go anomaly rules with reserved AI/Bark/WeChat callback hooks,
// and on-demand Sunshine/Moonlight streaming commands.
package probe

import "encoding/json"

const (
	Group = "probe"

	// Interaction-driven frequency scaling defaults.
	IdleReportIntervalSec   = 45
	ActiveReportIntervalSec = 1
	DefaultLeaseTTLSec      = 20
)

type Envelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

type HelloPayload struct {
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	OSVersion    string `json:"os_version"`
	Kernel       string `json:"kernel"`
	Arch         string `json:"arch"`
	CPUModel     string `json:"cpu_model"`
	CPUCores     int    `json:"cpu_cores"`
	CPUThreads   int    `json:"cpu_threads"`
	MemTotal     uint64 `json:"mem_total"`
	SwapTotal    uint64 `json:"swap_total"`
	BootTime     uint64 `json:"boot_time"`
	IPLocal      string `json:"ip_local"`
	AgentVersion string `json:"agent_version"`
	AllowRemote  bool   `json:"allow_remote"`
}

type DiskInfo struct {
	Name  string `json:"name"`
	Mount string `json:"mount"`
	FS    string `json:"fs"`
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
}

type TempInfo struct {
	Label   string  `json:"label"`
	Celsius float64 `json:"celsius"`
}

type ProcessInfo struct {
	PID      uint32  `json:"pid"`
	Name     string  `json:"name"`
	User     string  `json:"user"`
	CPU      float64 `json:"cpu"`
	MemBytes uint64  `json:"mem_bytes"`
	Status   string  `json:"status"`
}

type WatchProcessPoint struct {
	TS       int64   `json:"ts"`
	Name     string  `json:"name"`
	CPU      float64 `json:"cpu"`
	MemBytes uint64  `json:"mem_bytes"`
}

type ServiceInfo struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`   // docker | systemd | windows
	Status string `json:"status"` // running | exited | unhealthy | stopped
	Image  string `json:"image"`
	Ports  string `json:"ports"`
	Uptime string `json:"uptime"`
}

type PingInfo struct {
	Target string  `json:"target"`
	Name   string  `json:"name"`
	MS     float64 `json:"ms"`
	OK     bool    `json:"ok"`
}

type MetricsFrame struct {
	TS            int64               `json:"ts"`
	Uptime        uint64              `json:"uptime"`
	CPUUsage      float64             `json:"cpu_usage"`
	CPUFreqGHz    float64             `json:"cpu_freq_ghz"`
	CPUPerCore    []float64           `json:"cpu_per_core"`
	Load1         float64             `json:"load1"`
	Load5         float64             `json:"load5"`
	Load15        float64             `json:"load15"`
	MemUsed       uint64              `json:"mem_used"`
	MemAvailable  uint64              `json:"mem_available"`
	MemCached     uint64              `json:"mem_cached"`
	SwapUsed      uint64              `json:"swap_used"`
	NetRxRate     float64             `json:"net_rx_rate"`
	NetTxRate     float64             `json:"net_tx_rate"`
	NetRxTotal    uint64              `json:"net_rx_total"`
	NetTxTotal    uint64              `json:"net_tx_total"`
	DiskReadRate  float64             `json:"disk_read_rate"`
	DiskWriteRate float64             `json:"disk_write_rate"`
	Disks         []DiskInfo          `json:"disks"`
	Temps         []TempInfo          `json:"temps"`
	Processes     []ProcessInfo       `json:"processes"`
	WatchPoints   []WatchProcessPoint `json:"watch_points,omitempty"`
	Services      []ServiceInfo       `json:"services"`
	Pings         []PingInfo          `json:"pings"`
}

type HistoryPoint struct {
	TS            int64   `json:"ts"`
	CPUUsage      float64 `json:"cpu_usage"`
	MemPercent    float64 `json:"mem_percent"`
	NetRxRate     float64 `json:"net_rx_rate"`
	NetTxRate     float64 `json:"net_tx_rate"`
	DiskReadRate  float64 `json:"disk_read_rate"`
	DiskWriteRate float64 `json:"disk_write_rate"`
}

type Host struct {
	ID               string  `json:"id"`
	Name             string  `json:"name"`
	Token            string  `json:"token,omitempty"`
	GroupTag         string  `json:"group_tag"`
	Region           string  `json:"region"`
	OS               string  `json:"os"`
	OSVersion        string  `json:"os_version"`
	Kernel           string  `json:"kernel"`
	Arch             string  `json:"arch"`
	CPUModel         string  `json:"cpu_model"`
	CPUCores         int     `json:"cpu_cores"`
	CPUThreads       int     `json:"cpu_threads"`
	MemTotal         uint64  `json:"mem_total"`
	SwapTotal        uint64  `json:"swap_total"`
	IPLocal          string  `json:"ip_local"`
	IPPublic         string  `json:"ip_public"`
	AgentVersion     string  `json:"agent_version"`
	AllowRemote      bool    `json:"allow_remote"`
	AgentAllowRemote bool    `json:"agent_allow_remote"`
	MoonlightHost    string  `json:"moonlight_host,omitempty"`
	MoonlightApp     string  `json:"moonlight_app,omitempty"`
	StreamActive     bool    `json:"stream_active"`
	Note             string  `json:"note"`
	Online           bool    `json:"online"`
	LastSeen         int64   `json:"last_seen"`
	CreatedAt        int64   `json:"created_at"`
}

type HostWithMetrics struct {
	Host    Host          `json:"host"`
	Metrics *MetricsFrame `json:"metrics,omitempty"`
	Status  string        `json:"status"` // ok | warn | crit | off
}

type AlertRecord struct {
	ID        int64  `json:"id"`
	HostID    string `json:"host_id"`
	HostName  string `json:"host_name"`
	Level     string `json:"level"` // crit | warn | ok
	Rule      string `json:"rule,omitempty"`
	Title     string `json:"title"`
	Detail    string `json:"detail"`
	Resolved  bool   `json:"resolved"`
	CreatedAt int64  `json:"created_at"`
}

type AuditLog struct {
	ID        int64  `json:"id"`
	HostID    string `json:"host_id"`
	HostName  string `json:"host_name"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	OK        bool   `json:"ok"`
	Message   string `json:"message"`
	CreatedAt int64  `json:"created_at"`
}

type Thresholds struct {
	CPUWarn          float64 `json:"cpu_warn"`
	CPUCrit          float64 `json:"cpu_crit"`
	MemWarn          float64 `json:"mem_warn"`
	MemCrit          float64 `json:"mem_crit"`
	DiskWarn         float64 `json:"disk_warn"`
	DiskCrit         float64 `json:"disk_crit"`
	TempWarn         float64 `json:"temp_warn"`
	TempCrit         float64 `json:"temp_crit"`
	NetSpikeMBps     float64 `json:"net_spike_mbps"`     // hard rule: abnormal RX/TX spike in MB/s
	UnknownProcCPU   float64 `json:"unknown_proc_cpu"`   // hard rule: unknown process CPU% threshold
	UnknownProcMemMB float64 `json:"unknown_proc_mem_mb"` // hard rule: unknown process RSS MB threshold
}

func DefaultThresholds() Thresholds {
	return Thresholds{
		CPUWarn:          75,
		CPUCrit:          90,
		MemWarn:          80,
		MemCrit:          92,
		DiskWarn:         80,
		DiskCrit:         90,
		TempWarn:         78,
		TempCrit:         88,
		NetSpikeMBps:     80,
		UnknownProcCPU:   65,
		UnknownProcMemMB: 2048,
	}
}

type PingTarget struct {
	Name   string `json:"name"`
	Target string `json:"target"`
}

type ProbeConfig struct {
	IdleIntervalSec   int `json:"idle_interval_sec"`
	ActiveIntervalSec int `json:"active_interval_sec"`
	WatchIntervalSec  int `json:"watch_interval_sec"`
	PingIntervalSec   int `json:"ping_interval_sec"`
}

func DefaultProbeConfig() ProbeConfig {
	return ProbeConfig{
		IdleIntervalSec:   IdleReportIntervalSec,
		ActiveIntervalSec: ActiveReportIntervalSec,
		WatchIntervalSec:  60,
		PingIntervalSec:   60,
	}
}

func DefaultPingTargets() []PingTarget {
	return []PingTarget{
		{Name: "Cloudflare", Target: "1.1.1.1:443"},
		{Name: "AliDNS", Target: "223.5.5.5:443"},
	}
}

type CommandPayload struct {
	ID     string `json:"id"`
	Action string `json:"action"`
	Target string `json:"target"`
}

type CommandResult struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Message string `json:"message"`
}

type SnapshotPayload struct {
	Type              string            `json:"type"`
	Mode              string            `json:"mode"` // "idle" | "live"
	ReportIntervalSec int               `json:"report_interval_sec"`
	Hosts             []HostWithMetrics `json:"hosts"`
	TS                int64             `json:"ts"`
}

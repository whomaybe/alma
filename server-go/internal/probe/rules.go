package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// AnomalyEvent is emitted by deterministic Go rules before any optional AI
// summarization or Bark/WeChat notification hook runs.
type AnomalyEvent struct {
	HostID   string `json:"host_id"`
	HostName string `json:"host_name"`
	Rule     string `json:"rule"`  // cpu_crit | cpu_warn | mem_crit | disk_crit | unknown_process | net_spike | host_offline
	Level    string `json:"level"` // crit | warn | ok
	Title    string `json:"title"`
	Summary  string `json:"summary"`
	TS       int64  `json:"ts"`
}

// AnomalyHook is an asynchronous callback invoked when a hard Go anomaly rule fires.
type AnomalyHook func(ctx context.Context, ev AnomalyEvent)

// AnomalyHooks holds reserved downstream callbacks for anomaly summaries.
type AnomalyHooks struct {
	OnAISummary    AnomalyHook
	OnBarkNotify   AnomalyHook
	OnWeixinNotify AnomalyHook
}

func (hooks AnomalyHooks) dispatch(ev AnomalyEvent) {
	fire := func(fn AnomalyHook) {
		if fn == nil {
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			fn(ctx, ev)
		}()
	}
	fire(hooks.OnAISummary)
	fire(hooks.OnBarkNotify)
	fire(hooks.OnWeixinNotify)
}

// NewBarkHook creates a Bark push callback for a configured Bark server URL
// (e.g. https://api.day.app/<device_key>). Returns nil if barkURL is empty.
func NewBarkHook(barkURL string) AnomalyHook {
	base := strings.TrimRight(strings.TrimSpace(barkURL), "/")
	if base == "" {
		return nil
	}
	cli := &http.Client{Timeout: 8 * time.Second}
	return func(ctx context.Context, ev AnomalyEvent) {
		endpoint := fmt.Sprintf("%s/%s/%s", base, url.PathEscape(ev.Title), url.PathEscape(ev.Summary))
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return
		}
		resp, err := cli.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}
}

// NewWeixinWebhookHook creates a WeChat webhook callback for anomaly summaries.
// Returns nil if webhookURL is empty.
func NewWeixinWebhookHook(webhookURL string) AnomalyHook {
	target := strings.TrimSpace(webhookURL)
	if target == "" {
		return nil
	}
	cli := &http.Client{Timeout: 8 * time.Second}
	return func(ctx context.Context, ev AnomalyEvent) {
		body, _ := json.Marshal(map[string]any{
			"msgtype": "text",
			"text": map[string]string{
				"content": fmt.Sprintf("[%s] %s\n%s", strings.ToUpper(ev.Level), ev.Title, ev.Summary),
			},
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := cli.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
	}
}

// evaluateHardRules runs deterministic Go anomaly checks on each metrics frame:
// high CPU, high memory, disk full, unknown high-resource processes, and
// abnormal network traffic spikes.
func (h *Hub) evaluateHardRules(host *Host, f *MetricsFrame, memPct float64) {
	th := h.store.GetThresholds()
	now := f.TS
	if now == 0 {
		now = time.Now().Unix()
	}

	sustainedCheck := func(rule string, active bool, minSec int64, level, title, detail string) {
		fullKey := host.ID + ":" + rule
		h.mu.Lock()
		if !active {
			delete(h.alertStreak, fullKey)
			h.mu.Unlock()
			return
		}
		start, ok := h.alertStreak[fullKey]
		if !ok {
			h.alertStreak[fullKey] = now
			if minSec > 0 {
				h.mu.Unlock()
				return
			}
			start = now
		}
		if now-start < minSec {
			h.mu.Unlock()
			return
		}
		if last := h.alertCool[fullKey]; now-last < 300 {
			h.mu.Unlock()
			return
		}
		h.alertCool[fullKey] = now
		h.mu.Unlock()

		h.emitAnomaly(AnomalyEvent{
			HostID:   host.ID,
			HostName: host.Name,
			Rule:     rule,
			Level:    level,
			Title:    title,
			Summary:  detail,
			TS:       now,
		})
	}

	// 1. High CPU (sustained 30s)
	sustainedCheck("cpu_crit", f.CPUUsage >= th.CPUCrit, 30, "crit",
		fmt.Sprintf("%s CPU 负载过高", host.Name),
		fmt.Sprintf("CPU 持续高于 %.0f%%（当前 %.1f%%）", th.CPUCrit, f.CPUUsage))
	sustainedCheck("cpu_warn", f.CPUUsage >= th.CPUWarn && f.CPUUsage < th.CPUCrit, 30, "warn",
		fmt.Sprintf("%s CPU 负载偏高", host.Name),
		fmt.Sprintf("CPU 持续高于 %.0f%%（当前 %.1f%%）", th.CPUWarn, f.CPUUsage))

	// 2. High Memory (sustained 30s)
	sustainedCheck("mem_crit", memPct >= th.MemCrit, 30, "crit",
		fmt.Sprintf("%s 内存严重不足", host.Name),
		fmt.Sprintf("内存占用持续高于 %.0f%%（当前 %.1f%%）", th.MemCrit, memPct))

	// 3. Disk Full (immediate)
	for _, d := range f.Disks {
		if d.Total == 0 {
			continue
		}
		pct := float64(d.Used) / float64(d.Total) * 100
		sustainedCheck("disk_"+d.Mount, pct >= th.DiskCrit, 0, "crit",
			fmt.Sprintf("%s 磁盘空间不足", host.Name),
			fmt.Sprintf("挂载点 %s 已使用 %.1f%%（阈值 %.0f%%）", d.Mount, pct, th.DiskCrit))
	}

	// 4. Abnormal Network Traffic Spike (MB/s)
	if th.NetSpikeMBps > 0 {
		rxMB := f.NetRxRate / (1024 * 1024)
		txMB := f.NetTxRate / (1024 * 1024)
		sustainedCheck("net_spike", rxMB >= th.NetSpikeMBps || txMB >= th.NetSpikeMBps, 0, "warn",
			fmt.Sprintf("%s 流量异常飙升", host.Name),
			fmt.Sprintf("实时速率 RX %.1f MB/s / TX %.1f MB/s（阈值 %.0f MB/s）", rxMB, txMB, th.NetSpikeMBps))
	}

	// 5. Unknown High-Resource Process
	if len(f.Processes) > 0 && (th.UnknownProcCPU > 0 || th.UnknownProcMemMB > 0) {
		known := make(map[string]bool)
		for _, k := range h.store.GetKnownProcesses() {
			known[strings.ToLower(strings.TrimSpace(k))] = true
		}
		for _, proc := range f.Processes {
			name := strings.ToLower(strings.TrimSpace(proc.Name))
			if name == "" || known[name] {
				continue
			}
			memMB := float64(proc.MemBytes) / (1024 * 1024)
			highCPU := th.UnknownProcCPU > 0 && proc.CPU >= th.UnknownProcCPU
			highMem := th.UnknownProcMemMB > 0 && memMB >= th.UnknownProcMemMB
			if highCPU || highMem {
				sustainedCheck("unknown_proc_"+name, true, 0, "warn",
					fmt.Sprintf("%s 发现高占用陌生进程: %s", host.Name, proc.Name),
					fmt.Sprintf("PID %d (%s) CPU=%.1f%% MEM=%.0fMB（不在已知白名单中）", proc.PID, proc.User, proc.CPU, memMB))
			}
		}
	}
}

func (h *Hub) emitAnomaly(ev AnomalyEvent) {
	_, _ = h.store.InsertAlert(AlertRecord{
		HostID:    ev.HostID,
		HostName:  ev.HostName,
		Level:     ev.Level,
		Rule:      ev.Rule,
		Title:     ev.Title,
		Detail:    ev.Summary,
		CreatedAt: ev.TS,
	})
	h.hooks.dispatch(ev)
}

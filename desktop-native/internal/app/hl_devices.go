package app

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/yetone/alma/desktop-native/internal/api"
	"github.com/yetone/alma/desktop-native/internal/theme"
)

const hlDevicesRoute = "/devices"

// hlState holds all state for the native Device Info Bar (homelab-probe) and
// Family Account switcher, keeping upstream App struct changes to 1 field.
type hlState struct {
	// Probe live stream state (only connected while /devices is open).
	wsCancel  context.CancelFunc
	mode      string // "idle" | "live"
	interval  int
	hosts     []api.ProbeHostWithMetrics
	alerts    []api.ProbeAlert
	statusMsg string
	errMsg    string
	busyHost  string

	// Family account state.
	me          api.FamilyIdentity
	accounts    []api.FamilyAccount
	familyOpen  bool
	tokenDraft  string
	savedTokens map[string]string // accountID -> device key entered in this session
}

// hlOpenDevices navigates to the native Device Info Bar.
func (a *App) hlOpenDevices() { a.navigate(hlDevicesRoute) }

// hlDevicesRouteHook is called by cvEnter(route). Opening /devices connects
// /ws/probe/ui (switching agents to 1s live push); leaving /devices closes it
// immediately so agents automatically fall back to 45s idle heartbeats.
func (a *App) hlDevicesRouteHook(route string) {
	if route == hlDevicesRoute {
		a.hlStartProbeWS()
		a.hlFetchAlerts()
		return
	}
	a.hlStopProbeWS()
}

func (a *App) hlStartProbeWS() {
	if a.hl.wsCancel != nil || a.client == nil {
		return
	}
	parent := a.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	a.hl.wsCancel = cancel
	cli := a.client

	go cli.RunProbeWS(ctx, func(snap api.ProbeSnapshot) {
		a.update(func() {
			a.hl.mode = snap.Mode
			a.hl.interval = snap.ReportIntervalSec
			a.hl.hosts = snap.Hosts
			a.hl.errMsg = ""
		})
	}, func(err error) {
		if ctx.Err() != nil {
			return
		}
		a.update(func() {
			a.hl.errMsg = err.Error()
		})
	})
}

func (a *App) hlStopProbeWS() {
	if a.hl.wsCancel != nil {
		a.hl.wsCancel()
		a.hl.wsCancel = nil
	}
}

func (a *App) hlFetchAlerts() {
	cli := a.client
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		alerts, err := cli.ProbeAlerts(ctx)
		if err != nil {
			return
		}
		a.update(func() { a.hl.alerts = alerts })
	}()
}

func (a *App) hlRefreshHosts() {
	cli := a.client
	if cli == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap, err := cli.ProbeHosts(ctx)
		if err != nil {
			a.update(func() { a.hl.errMsg = err.Error() })
			return
		}
		a.update(func() {
			a.hl.mode = snap.Mode
			a.hl.interval = snap.ReportIntervalSec
			a.hl.hosts = snap.Hosts
			a.hl.errMsg = ""
		})
	}()
}

// hlTriggerStream starts or stops remote Sunshine on demand, and launches
// local Moonlight when action == "start" (neither stays resident).
func (a *App) hlTriggerStream(host api.ProbeHost, action string) {
	cli := a.client
	if cli == nil {
		return
	}
	a.hl.busyHost = host.ID
	a.hl.statusMsg = fmt.Sprintf("%s: %s...", host.Name, action)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, err := cli.ProbeStream(ctx, host.ID, action, host.MoonlightApp)
		a.update(func() {
			a.hl.busyHost = ""
			if err != nil {
				a.hl.statusMsg = fmt.Sprintf("%s 串流操作失败: %v", host.Name, err)
				return
			}
			a.hl.statusMsg = fmt.Sprintf("%s: %s", host.Name, res.Message)
			if action == "start" && res.OK && res.MoonlightHost != "" {
				if lerr := hlLaunchMoonlight(res.MoonlightHost, res.MoonlightApp); lerr != nil {
					a.hl.statusMsg = fmt.Sprintf("Sunshine 已就绪 (%s)，本地唤起 Moonlight 失败: %v", res.MoonlightHost, lerr)
				} else {
					a.hl.statusMsg = fmt.Sprintf("已按需拉起 Moonlight → %s (%s)", res.MoonlightHost, res.MoonlightApp)
				}
			}
		})
		a.hlRefreshHosts()
	}()
}

// hlLaunchMoonlight invokes the local Moonlight client on demand without keeping
// any streaming daemon resident.
func hlLaunchMoonlight(host, appName string) error {
	if strings.TrimSpace(appName) == "" {
		appName = "Desktop"
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		if p, err := exec.LookPath("moonlight"); err == nil {
			cmd = exec.Command(p, "stream", host, appName)
		} else {
			cmd = exec.Command("open", "-a", "Moonlight", "--args", "stream", host, appName)
		}
	case "windows":
		cmd = exec.Command("Moonlight.exe", "stream", host, appName)
	default:
		cmd = exec.Command("moonlight", "stream", host, appName)
	}
	return cmd.Start()
}

// hlDevicesButton draws the compact "设备" button in the sidebar footer.
func (a *App) hlDevicesButton(c *ui.Context, p *theme.Palette) {
	active := a.cv.page == hlDevicesRoute
	bg := p.Secondary
	fg := p.MutedForeground
	if active {
		bg = p.Accent
		fg = p.Foreground
	}
	b := ui.ButtonBase(c.Key("hl-devices-btn")).Padding(3, 7).Radius(radiusMd).Background(bg).Margin(0, 0, 0, 4).Label("设备")
	b.Children(func() {
		ui.Text(c, "设备").FontSize(textXs).LineHeight(lhXs).TextColor(fg)
	})
	if b.Clicked() {
		if active {
			a.navigate("")
		} else {
			a.hlOpenDevices()
		}
	}
}

// hlDevicesPage renders the native "设备信息栏" view.
func (a *App) hlDevicesPage(c *ui.Context, p *theme.Palette) {
	ui.Scroll(c.Key("hl-devices-scroll")).Grow(1).Children(func() {
		ui.Column(c).Padding(20, 24).Gap(12).Children(func() {
			a.cvPageBack(c, p)

			// Header row
			ui.Row(c).AlignItems(ui.Center).Gap(10).Children(func() {
				ui.Text(c, "设备信息栏").FontSize(18).LineHeight(24).TextColor(p.Foreground)
				modeLabel := "IDLE 45s"
				if a.hl.mode == "live" {
					modeLabel = fmt.Sprintf("LIVE %ds", max(1, a.hl.interval))
				}
				ui.Row(c).Padding(2, 8).Radius(radiusMd).Background(p.Secondary).Children(func() {
					ui.Text(c, modeLabel).FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
				})
				ui.Spacer(c)
				ref := ui.ButtonBase(c.Key("hl-refresh")).Padding(4, 10).Radius(radiusMd).Background(p.Secondary).Label("刷新")
				ref.Children(func() {
					ui.Text(c, "刷新").FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
				})
				if ref.Clicked() {
					a.hlRefreshHosts()
					a.hlFetchAlerts()
				}
			})

			if a.hl.statusMsg != "" {
				ui.Text(c, a.hl.statusMsg).FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
			}
			if a.hl.errMsg != "" {
				ui.Text(c, "探针连接异常: "+a.hl.errMsg).FontSize(textXs).LineHeight(lhXs).TextColor(p.Destructive)
			}

			// Unresolved anomaly alerts strip
			var activeAlerts []api.ProbeAlert
			for _, al := range a.hl.alerts {
				if !al.Resolved {
					activeAlerts = append(activeAlerts, al)
					if len(activeAlerts) >= 3 {
						break
					}
				}
			}
			if len(activeAlerts) > 0 {
				ui.Column(c).Padding(10, 12).Radius(radiusMd).Background(p.Card).Border(1, p.Border).Gap(4).Children(func() {
					ui.Text(c, "最近异常告警").FontSize(textXs).LineHeight(lhXs).TextColor(p.Destructive)
					for _, al := range activeAlerts {
						ui.Text(c, fmt.Sprintf("• [%s] %s — %s", strings.ToUpper(al.Level), al.Title, al.Detail)).
							FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
					}
				})
			}

			// Device cards
			if len(a.hl.hosts) == 0 {
				ui.Column(c).Padding(16).Radius(radiusMd).Background(p.Card).Border(1, p.Border).Children(func() {
					ui.Text(c, "暂无探针设备。请在本地 private-config.json 配置 probe_hosts 或让 homelab-probe Agent 连接到 /ws/agent。").
						FontSize(textSm).LineHeight(lhSm).TextColor(p.MutedForeground)
				})
				return
			}

			canRemote := a.hl.me.AccountID == "" || a.hl.me.CanRemoteControl
			for _, item := range a.hl.hosts {
				h := item.Host
				m := item.Metrics
				ui.Column(c.Key("hl-host-"+h.ID)).Padding(14, 16).Radius(radiusMd).Background(p.Card).Border(1, p.Border).Gap(6).Children(func() {
					ui.Row(c).AlignItems(ui.Center).Gap(8).Children(func() {
						dot := "●"
						stateTxt := "离线"
						dotColor := p.MutedForeground
						if h.Online {
							stateTxt = "在线"
							dotColor = p.Foreground
							if item.Status == "crit" {
								dotColor = p.Destructive
							}
						}
						ui.Text(c, dot).FontSize(textSm).LineHeight(lhSm).TextColor(dotColor)
						ui.Text(c, h.Name).FontSize(textSm).LineHeight(lhSm).TextColor(p.Foreground)
						ui.Text(c, fmt.Sprintf("(%s · %s/%s)", stateTxt, h.OS, h.Arch)).
							FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
						ui.Spacer(c)
						if canRemote && h.Online && h.AllowRemote {
							startBtn := ui.ButtonBase(c.Key("hl-stream-start-"+h.ID)).Padding(3, 8).Radius(radiusMd).Background(p.Secondary).Label("启动串流")
							startBtn.Children(func() {
								ui.Text(c, "启动串流").FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
							})
							if startBtn.Clicked() && a.hl.busyHost == "" {
								a.hlTriggerStream(h, "start")
							}
							stopBtn := ui.ButtonBase(c.Key("hl-stream-stop-"+h.ID)).Padding(3, 8).Radius(radiusMd).Background(p.Secondary).Label("停止串流")
							stopBtn.Children(func() {
								ui.Text(c, "停止串流").FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
							})
							if stopBtn.Clicked() && a.hl.busyHost == "" {
								a.hlTriggerStream(h, "stop")
							}
						}
					})

					if m != nil && h.Online {
						memPct := 0.0
						if h.MemTotal > 0 {
							memPct = float64(m.MemUsed) / float64(h.MemTotal) * 100
						}
						line := fmt.Sprintf("CPU %.1f%% · 内存 %.1f%% · 网络 ↓%.1f / ↑%.1f MB/s · 运行 %dh",
							m.CPUUsage, memPct, m.NetRxRate/(1024*1024), m.NetTxRate/(1024*1024), m.Uptime/3600)
						ui.Text(c, line).FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
					} else {
						ui.Text(c, "等待探针心跳上报…").FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
					}
				})
			}
		})
	})
}

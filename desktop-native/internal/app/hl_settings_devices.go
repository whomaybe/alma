package app

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"

	"github.com/egoist/mygo/ui"

	"github.com/yetone/alma/desktop-native/internal/api"
	"github.com/yetone/alma/desktop-native/internal/theme"
)

func init() {
	settingsPages["devices"] = (*App).hlSettingsDevices
}

// hlSettingsDevices renders the standalone "设备与云服务" settings page under
// "远程访问", aligned with existing settings styling (rounded cards, group
// headers, muted subtitles, and spacing).
func (a *App) hlSettingsDevices(c *ui.Context, p *theme.Palette) {
	// Ensure probe live stream is active while viewing this settings tab.
	if a.hl.wsCancel == nil && a.client != nil {
		a.hlStartProbeWS()
		a.hlFetchAlerts()
	}

	ui.Column(c.Key("hl-settings-devices")).Gap(16).Children(func() {
		// Page title & 45s <-> 1s lease status pill.
		ui.Row(c).AlignItems(ui.Center).Gap(10).Children(func() {
			ui.Column(c).Gap(2).Children(func() {
				ui.Text(c, "设备与云服务").FontSize(18).FontWeight(600).LineHeight(24).TextColor(p.Foreground)
				ui.Text(c, "实时查看 homelab-probe 探针状态、按需串流与团队共享接入说明。").
					FontSize(textSm).LineHeight(lhSm).TextColor(p.MutedForeground)
			})
			ui.Spacer(c)
			modeLabel := "降频租约 · 45s 空闲"
			if a.hl.mode == "live" {
				modeLabel = fmt.Sprintf("降频租约 · %ds 实时", max(1, a.hl.interval))
			}
			ui.Row(c).Padding(4, 10).Radius(radiusMd).Background(p.Secondary).Children(func() {
				ui.Text(c, modeLabel).FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
			})
			ref := ui.ButtonBase(c.Key("hl-set-refresh")).Padding(4, 10).Radius(radiusMd).Background(p.Secondary).Label("刷新")
			ref.Children(func() {
				ui.Text(c, "刷新").FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
			})
			if ref.Clicked() {
				a.hlRefreshHosts()
				a.hlFetchAlerts()
			}
		})

		if a.hl.statusMsg != "" {
			ui.Row(c).Padding(8, 12).Radius(radiusMd).Background(p.Secondary).Children(func() {
				ui.Text(c, a.hl.statusMsg).FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
			})
		}
		if a.hl.errMsg != "" {
			ui.Row(c).Padding(8, 12).Radius(radiusMd).Background(p.Card).Border(1, p.Border).Children(func() {
				ui.Text(c, "探针连接异常: "+a.hl.errMsg).FontSize(textXs).LineHeight(lhXs).TextColor(p.Destructive)
			})
		}

		// Alerts section.
		var activeAlerts []api.ProbeAlert
		for _, al := range a.hl.alerts {
			if !al.Resolved {
				activeAlerts = append(activeAlerts, al)
				if len(activeAlerts) >= 5 {
					break
				}
			}
		}
		if len(activeAlerts) > 0 {
			ui.Column(c).Gap(8).Children(func() {
				ui.Text(c, "异常告警").FontSize(textSm).FontWeight(600).LineHeight(lhSm).TextColor(p.Foreground)
				ui.Column(c).Padding(12, 16).Radius(radiusMd).Background(p.Card).Border(1, p.Border).Gap(6).Children(func() {
					for _, al := range activeAlerts {
						ui.Text(c, fmt.Sprintf("• [%s] %s — %s", strings.ToUpper(al.Level), al.Title, al.Detail)).
							FontSize(textXs).LineHeight(lhXs).TextColor(p.Destructive)
					}
				})
			})
		}

		// Devices & cloud servers section.
		ui.Column(c).Gap(8).Children(func() {
			ui.Text(c, "设备与云服务器").FontSize(textSm).FontWeight(600).LineHeight(lhSm).TextColor(p.Foreground)
			if len(a.hl.hosts) == 0 {
				ui.Column(c).Padding(16).Radius(radiusMd).Background(p.Card).Border(1, p.Border).Gap(4).Children(func() {
					ui.Text(c, "暂无探针设备").FontSize(textSm).LineHeight(lhSm).TextColor(p.Foreground)
					ui.Text(c, "请在本地 private-config.json 配置 probe_hosts，或让 homelab-probe Agent 连接到 /ws/agent。").
						FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
				})
			} else {
				canRemote := a.hl.me.AccountID == "" || a.hl.me.CanRemoteControl
				for _, item := range a.hl.hosts {
					a.hlRenderDeviceCard(c, p, item, canRemote)
				}
			}
		})

		// Sunshine & Moonlight onboarding (decoupled separate process).
		a.hlRenderStreamingGuide(c, p)

		// Team channel & shared model gateway note (no real secrets).
		ui.Column(c).Gap(8).Children(func() {
			ui.Text(c, "Team 频道与共享模型网关").FontSize(textSm).FontWeight(600).LineHeight(lhSm).TextColor(p.Foreground)
			ui.Column(c).Padding(14, 16).Radius(radiusMd).Background(p.Card).Border(1, p.Border).Gap(6).Children(func() {
				ui.Text(c, "• 本机为个人主力机定制版；家人可直接使用官方 Alma，对话、记忆、任务与 Herdr 完全物理隔离在各自电脑。").
					FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground).Wrap()
				ui.Text(c, "• 共享模型额度：通过外部统一 API 网关（如 new-api / LiteLLM）发放限额 Key，在「提供商」页填写网关 Base URL 与个人限额 Key 即可，请勿在仓库或配置中硬编码真实密钥。").
					FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground).Wrap()
				ui.Text(c, "• Agent 协作串台：直接复用原版 Team 共享频道（默认端口 23111）或共用群聊，无需开启多租户。").
					FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground).Wrap()
			})
		})
	})
}

func (a *App) hlRenderDeviceCard(c *ui.Context, p *theme.Palette, item api.ProbeHostWithMetrics, canRemote bool) {
	h := item.Host
	m := item.Metrics
	ui.Column(c.Key("hl-set-host-"+h.ID)).Padding(14, 16).Radius(radiusMd).Background(p.Card).Border(1, p.Border).Gap(8).Children(func() {
		ui.Row(c).AlignItems(ui.Center).Gap(8).Children(func() {
			dotColor := p.MutedForeground
			stateTxt := "离线"
			if h.Online {
				stateTxt = "在线"
				dotColor = p.Foreground
				if item.Status == "crit" {
					dotColor = p.Destructive
				}
			}
			ui.Text(c, "●").FontSize(textSm).LineHeight(lhSm).TextColor(dotColor)
			ui.Text(c, h.Name).FontSize(textSm).FontWeight(500).LineHeight(lhSm).TextColor(p.Foreground)
			ui.Text(c, fmt.Sprintf("%s · %s/%s", stateTxt, h.OS, h.Arch)).
				FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
			if h.MoonlightHost != "" {
				ui.Row(c).Padding(2, 6).Radius(radiusMd).Background(p.Secondary).Children(func() {
					ui.Text(c, "Tailscale/IP: "+h.MoonlightHost).FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
				})
			}
			ui.Spacer(c)
			if canRemote && h.Online && h.AllowRemote {
				startBtn := ui.ButtonBase(c.Key("hl-set-start-"+h.ID)).Padding(4, 10).Radius(radiusMd).Background(p.Secondary).Label("启动串流")
				startBtn.Children(func() {
					ui.Text(c, "启动串流").FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
				})
				if startBtn.Clicked() && a.hl.busyHost == "" {
					a.hlTriggerStream(h, "start")
				}
				stopBtn := ui.ButtonBase(c.Key("hl-set-stop-"+h.ID)).Padding(4, 10).Radius(radiusMd).Background(p.Secondary).Label("停止串流")
				stopBtn.Children(func() {
					ui.Text(c, "停止串流").FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
				})
				if stopBtn.Clicked() && a.hl.busyHost == "" {
					a.hlTriggerStream(h, "stop")
				}
			}
			if h.MoonlightHost != "" {
				mlBtn := ui.ButtonBase(c.Key("hl-set-ml-"+h.ID)).Padding(4, 10).Radius(radiusMd).Background(p.Secondary).Label("唤起 Moonlight")
				mlBtn.Children(func() {
					ui.Text(c, "唤起 Moonlight").FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
				})
				if mlBtn.Clicked() {
					if err := hlLaunchMoonlight(h.MoonlightHost, h.MoonlightApp); err != nil {
						a.hl.statusMsg = fmt.Sprintf("唤起 Moonlight 失败: %v", err)
					} else {
						a.hl.statusMsg = fmt.Sprintf("已按需唤起 Moonlight → %s", h.MoonlightHost)
					}
				}
			}
		})

		if m != nil && h.Online {
			memPct := 0.0
			if h.MemTotal > 0 {
				memPct = float64(m.MemUsed) / float64(h.MemTotal) * 100
			}
			metricsLine := fmt.Sprintf("CPU %.1f%% · 内存 %.1f%% · 网络 ↓%.1f / ↑%.1f MB/s · 运行 %dh",
				m.CPUUsage, memPct, m.NetRxRate/(1024*1024), m.NetTxRate/(1024*1024), m.Uptime/3600)
			ui.Text(c, metricsLine).FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
		} else {
			ui.Text(c, "等待探针心跳上报…").FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
		}
	})
}

// hlDetectSunshine checks whether a standalone Sunshine binary is installed
// locally without hard-linking it into the Alma binary.
func hlDetectSunshine() (installed bool, pathHint string) {
	if p, err := exec.LookPath("sunshine"); err == nil {
		return true, p
	}
	candidates := []string{
		"/Applications/Sunshine.app/Contents/MacOS/sunshine",
		"/opt/homebrew/bin/sunshine",
		"/usr/local/bin/sunshine",
		"C:\\Program Files\\Sunshine\\sunshine.exe",
	}
	for _, cand := range candidates {
		if _, err := os.Stat(cand); err == nil {
			return true, cand
		}
	}
	switch runtime.GOOS {
	case "darwin":
		return false, "/Applications/Sunshine.app/Contents/MacOS/sunshine"
	case "windows":
		return false, "C:\\Program Files\\Sunshine\\sunshine.exe"
	default:
		return false, "/usr/local/bin/sunshine"
	}
}

func (a *App) hlRenderStreamingGuide(c *ui.Context, p *theme.Palette) {
	installed, pathHint := hlDetectSunshine()
	ui.Column(c).Gap(8).Children(func() {
		ui.Text(c, "按需串流与开箱引导").FontSize(textSm).FontWeight(600).LineHeight(lhSm).TextColor(p.Foreground)
		ui.Column(c).Padding(14, 16).Radius(radiusMd).Background(p.Card).Border(1, p.Border).Gap(6).Children(func() {
			if installed {
				ui.Text(c, "已检测到 Sunshine（独立进程解耦，不串流时零常驻）："+pathHint).
					FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground).Wrap()
			} else {
				ui.Text(c, "未检测到 Sunshine：请安装便携版或独立安装包（不会硬链进 Alma 主二进制）。默认探测路径："+pathHint).
					FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground).Wrap()
				ui.Text(c, "自动安装扩展钩子：在本地脚本目录放置 install-sunshine.sh / .ps1 并由 homelab-agent 按需调用。").
					FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground).Wrap()
			}
			ui.Text(c, "必要系统权限清单：1) 屏幕录制（Screen Recording）  2) 辅助功能（Accessibility）  3) 本地网络（Local Network）  4) 手柄驱动（macOS 可选 / Windows ViGEmBus）").
				FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground).Wrap()
		})
	})
}

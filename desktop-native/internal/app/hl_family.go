package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/egoist/mygo/ui"

	"github.com/yetone/alma/desktop-native/internal/api"
	"github.com/yetone/alma/desktop-native/internal/theme"
)

// hlLoadFamily fetches the active family identity and account list from the
// backend when desktop-native connects.
func (a *App) hlLoadFamily(cli *api.Client) {
	if cli == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	me, err := cli.FamilyMe(ctx)
	if err != nil {
		return
	}
	accs, _ := cli.FamilyAccounts(ctx)
	a.update(func() {
		a.hl.me = me
		a.hl.accounts = accs
		if tok := cli.FamilyToken(); tok != "" && me.AccountID != "" {
			if a.hl.savedTokens == nil {
				a.hl.savedTokens = map[string]string{}
			}
			a.hl.savedTokens[me.AccountID] = tok
		}
	})
}

// hlSwitchFamilyToken switches the active per-device family key on the client
// and reloads threads + family identity under the new owner_id.
func (a *App) hlSwitchFamilyToken(tok string) {
	if a.client == nil {
		return
	}
	tok = strings.TrimSpace(tok)
	a.client.SetFamilyToken(tok)
	a.hl.familyOpen = false
	a.hl.tokenDraft = ""
	cli := a.client
	go a.hlLoadFamily(cli)
	a.refreshAll()
	if a.cv.page == hlDevicesRoute {
		a.hlStopProbeWS()
		a.hlStartProbeWS()
	}
}

// hlFamilyChip renders a compact family-account indicator in the sidebar footer
// with a popover to enter/switch per-device keys across Admin / Member / Guest.
func (a *App) hlFamilyChip(c *ui.Context, p *theme.Palette) {
	name := a.hl.me.Name
	if name == "" {
		name = "Owner"
	}
	label := name
	switch a.hl.me.Role {
	case "member":
		label = fmt.Sprintf("%s·%s", name, "家人")
	case "guest":
		label = fmt.Sprintf("%s·%s", name, "访客")
	}
	btn := ui.ButtonBase(c.Key("hl-family-chip")).Padding(3, 7).Radius(radiusMd).Background(p.Secondary).Margin(0, 0, 0, 4).Label(label)
	btn.Children(func() {
		ui.Text(c, label).FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
	})
	if btn.Clicked() {
		a.hl.familyOpen = !a.hl.familyOpen
		if a.hl.familyOpen && a.client != nil {
			go a.hlLoadFamily(a.client)
		}
	}
	if !a.hl.familyOpen {
		return
	}
	ui.Overlay(c, func() {
		pop := ui.Column(c.Key("hl-family-pop")).AttachTo(btn, ui.AnchorTop, ui.AnchorBottom).Margin(0, 0, 6, 0).
			Width(260).Padding(10).Radius(radiusMd).Background(p.Popover).Border(1, p.Border).Gap(6)
		pop.Children(func() {
			ui.Text(c, "账号模式（三层边界 · 按人隔离记忆）").FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
			perm := "只读探针 / 独立记忆 / 无远控与终端权"
			switch {
			case a.hl.me.Role == "guest":
				perm = "访客受限（仅白名单对话/共享，无私人记忆与远控）"
			case a.hl.me.CanRemoteControl:
				perm = "管理员完整权限（含远控、终端与按需串流）"
			}
			ui.Text(c, fmt.Sprintf("当前: %s (%s)", name, perm)).FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)

			// Per-device key input for switching to any family/guest account.
			submit := func() {
				if strings.TrimSpace(a.hl.tokenDraft) != "" {
					a.hlSwitchFamilyToken(a.hl.tokenDraft)
				}
			}
			in := ui.TextInputBase(c.Key("hl-fam-token-in"), &a.hl.tokenDraft).
				Placeholder("输入设备密钥 (afm_...)").
				PlaceholderColor(p.MutedForeground).
				TextColor(p.Foreground).
				FontSize(textXs).LineHeight(lhXs).
				Height(26).Padding(0, 8).Radius(radiusMd).Border(1, p.Input).MinWidth(0).
				OnTextKey(func(k ui.TextKey) bool {
					if k.Key == ui.KeyEnter && k.Mods == 0 {
						submit()
						return true
					}
					return false
				})
			if in.Focused() {
				in.BorderColor(p.Ring)
			}

			ui.Row(c).Gap(6).Children(func() {
				applyBtn := ui.ButtonBase(c.Key("hl-fam-apply")).Padding(4, 8).Radius(radiusMd).Background(p.Accent).Label("切换密钥")
				applyBtn.Children(func() {
					ui.Text(c, "切换密钥").FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
				})
				if applyBtn.Clicked() {
					submit()
				}
				resetBtn := ui.ButtonBase(c.Key("hl-fam-owner")).Padding(4, 8).Radius(radiusMd).Background(p.Secondary).Label("切回本机 Owner")
				resetBtn.Children(func() {
					ui.Text(c, "切回本机 Owner").FontSize(textXs).LineHeight(lhXs).TextColor(p.MutedForeground)
				})
				if resetBtn.Clicked() {
					a.hlSwitchFamilyToken("")
				}
			})

			// Quick-switch chips for device keys already verified in this session.
			for accID, savedTok := range a.hl.savedTokens {
				if accID == a.hl.me.AccountID {
					continue
				}
				idCopy, tokCopy := accID, savedTok
				sw := ui.ButtonBase(c.Key("hl-fam-sw-"+idCopy)).Padding(3, 8).Radius(radiusMd).Background(p.Secondary).Label("切换至 " + idCopy)
				sw.Children(func() {
					ui.Text(c, "快速切换: "+idCopy).FontSize(textXs).LineHeight(lhXs).TextColor(p.Foreground)
				})
				if sw.Clicked() {
					a.hlSwitchFamilyToken(tokCopy)
				}
			}
		})
	})
}

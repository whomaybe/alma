// Package family implements private zero-QR auto-configuration, per-person
// account isolation (owner_id for threads & memories), per-device revocable
// keys, and default least-privilege access control while sharing host/model/
// probe/CLI resources across family members.
package family

import (
	"database/sql"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Build-time injectable defaults via -ldflags "-X github.com/yetone/alma/server-go/internal/family.BuildRelayURL=..."
// MUST remain empty in source control so no real tokens/URLs are ever committed to a public repository.
var (
	BuildRelayURL   = ""
	BuildRelayToken = ""
	BuildDeviceName = ""
)

// PrivateConfig holds local-only (chmod 0600) or build-time-injected settings
// for zero-QR private relay connection, pre-provisioned probe hosts, family
// accounts, and anomaly notification hooks.
type PrivateConfig struct {
	DeviceName     string             `json:"device_name,omitempty"`
	RelayURL       string             `json:"relay_url,omitempty"`
	RelayToken     string             `json:"relay_token,omitempty"`
	StrictAuth     bool               `json:"strict_auth,omitempty"`
	Accounts       []PreseededAccount `json:"accounts,omitempty"`
	WeixinBindings map[string]string  `json:"weixin_bindings,omitempty"` // weixin_user_id -> owner_id
	ProbeHosts     []PreseededHost    `json:"probe_hosts,omitempty"`
	Alerts         AlertHookConfig    `json:"alerts,omitempty"`
}

// PreseededAccount defines a family account and optional pre-provisioned
// per-device keys loaded from the local 0600 config file.
type PreseededAccount struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	Role             string         `json:"role"` // "admin" | "member"
	CanRemoteControl bool           `json:"can_remote_control,omitempty"`
	CanTerminal      bool           `json:"can_terminal,omitempty"`
	DeviceKeys       []PreseededKey `json:"device_keys,omitempty"`
}

// PreseededKey defines one revocable per-device key.
type PreseededKey struct {
	ID         string `json:"id"`
	DeviceName string `json:"device_name"`
	Token      string `json:"token"`
}

// PreseededHost defines a pre-provisioned homelab-probe host so devices
// connect automatically without QR scanning or manual UI onboarding.
type PreseededHost struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Token         string `json:"token"`
	GroupTag      string `json:"group_tag,omitempty"`
	Region        string `json:"region,omitempty"`
	AllowRemote   bool   `json:"allow_remote,omitempty"`
	MoonlightHost string `json:"moonlight_host,omitempty"`
	MoonlightApp  string `json:"moonlight_app,omitempty"`
	Note          string `json:"note,omitempty"`
}

// AlertHookConfig configures optional external notification callbacks for
// hard-rule anomaly alerts (Bark / WeChat / AI triage summary).
type AlertHookConfig struct {
	BarkURL          string  `json:"bark_url,omitempty"`
	WeixinWebhook    string  `json:"weixin_webhook,omitempty"`
	AISummaryEnabled bool    `json:"ai_summary_enabled,omitempty"`
	NetSpikeMBps     float64 `json:"net_spike_mbps,omitempty"`
}

// DefaultPrivateConfigPath returns the default local 0600 config file path.
func DefaultPrivateConfigPath(dataDir string) string {
	if p := strings.TrimSpace(os.Getenv("ALMA_PRIVATE_CONFIG")); p != "" {
		return p
	}
	return filepath.Join(dataDir, "private-config.json")
}

// LoadPrivateConfig loads private configuration with precedence:
// build-time ldflags < local private-config.json < environment variables.
func LoadPrivateConfig(dataDir string) PrivateConfig {
	cfg := PrivateConfig{
		DeviceName: strings.TrimSpace(BuildDeviceName),
		RelayURL:   strings.TrimSpace(BuildRelayURL),
		RelayToken: strings.TrimSpace(BuildRelayToken),
	}

	cfgPath := DefaultPrivateConfigPath(dataDir)
	if info, err := os.Stat(cfgPath); err == nil && !info.IsDir() {
		if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			log.Printf("[family] warning: %s has mode %o (recommended 0600)", cfgPath, info.Mode().Perm())
		}
		if raw, err := os.ReadFile(cfgPath); err == nil {
			var fileCfg PrivateConfig
			if err := json.Unmarshal(raw, &fileCfg); err == nil {
				mergePrivateConfig(&cfg, fileCfg)
			} else {
				log.Printf("[family] failed to parse %s: %v", cfgPath, err)
			}
		}
	}

	if v := strings.TrimSpace(os.Getenv("ALMA_PRIVATE_DEVICE_NAME")); v != "" {
		cfg.DeviceName = v
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_PRIVATE_RELAY_URL")); v != "" {
		cfg.RelayURL = v
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_PRIVATE_RELAY_TOKEN")); v != "" {
		cfg.RelayToken = v
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_FAMILY_STRICT_AUTH")); v == "1" || strings.EqualFold(v, "true") {
		cfg.StrictAuth = true
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_ALERT_BARK_URL")); v != "" {
		cfg.Alerts.BarkURL = v
	}
	if v := strings.TrimSpace(os.Getenv("ALMA_ALERT_WEIXIN_WEBHOOK")); v != "" {
		cfg.Alerts.WeixinWebhook = v
	}
	return cfg
}

func mergePrivateConfig(dst *PrivateConfig, src PrivateConfig) {
	if strings.TrimSpace(src.DeviceName) != "" {
		dst.DeviceName = strings.TrimSpace(src.DeviceName)
	}
	if strings.TrimSpace(src.RelayURL) != "" {
		dst.RelayURL = strings.TrimSpace(src.RelayURL)
	}
	if strings.TrimSpace(src.RelayToken) != "" {
		dst.RelayToken = strings.TrimSpace(src.RelayToken)
	}
	if src.StrictAuth {
		dst.StrictAuth = true
	}
	if len(src.Accounts) > 0 {
		dst.Accounts = src.Accounts
	}
	if len(src.WeixinBindings) > 0 {
		if dst.WeixinBindings == nil {
			dst.WeixinBindings = make(map[string]string, len(src.WeixinBindings))
		}
		for k, v := range src.WeixinBindings {
			dst.WeixinBindings[k] = v
		}
	}
	if len(src.ProbeHosts) > 0 {
		dst.ProbeHosts = src.ProbeHosts
	}
	if src.Alerts.BarkURL != "" {
		dst.Alerts.BarkURL = src.Alerts.BarkURL
	}
	if src.Alerts.WeixinWebhook != "" {
		dst.Alerts.WeixinWebhook = src.Alerts.WeixinWebhook
	}
	if src.Alerts.AISummaryEnabled {
		dst.Alerts.AISummaryEnabled = true
	}
	if src.Alerts.NetSpikeMBps > 0 {
		dst.Alerts.NetSpikeMBps = src.Alerts.NetSpikeMBps
	}
}

// SeedRelaySettings idempotently seeds app_settings.mobileRelay in Alma's
// SQLite database so mobilerelay auto-connects to the private relay without
// requiring QR code scanning. Existing non-empty relay settings are preserved.
func SeedRelaySettings(db *sql.DB, cfg PrivateConfig) error {
	if db == nil || (cfg.RelayURL == "" && cfg.DeviceName == "") {
		return nil
	}
	var raw string
	err := db.QueryRow(`SELECT settings_data FROM app_settings WHERE id = 'default'`).Scan(&raw)
	if err == sql.ErrNoRows {
		seed := map[string]any{}
		if cfg.DeviceName != "" {
			seed["deviceName"] = cfg.DeviceName
		}
		if cfg.RelayURL != "" {
			relay := map[string]any{
				"enabled":   true,
				"serverUrl": cfg.RelayURL,
				"url":       cfg.RelayURL,
				"e2e":       true,
			}
			if cfg.RelayToken != "" {
				relay["token"] = cfg.RelayToken
			}
			seed["mobileRelay"] = relay
		}
		b, _ := json.Marshal(seed)
		now := time.Now().UTC().Format(time.RFC3339)
		_, err = db.Exec(
			`INSERT INTO app_settings (id, settings_data, created_at, updated_at) VALUES ('default', ?, ?, ?)`,
			string(b), now, now,
		)
		return err
	}
	if err != nil {
		return err
	}

	var obj map[string]any
	if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
		obj = map[string]any{}
	}
	changed := false
	if cfg.DeviceName != "" {
		if cur, _ := obj["deviceName"].(string); strings.TrimSpace(cur) == "" {
			obj["deviceName"] = cfg.DeviceName
			changed = true
		}
	}
	if cfg.RelayURL != "" {
		relay, _ := obj["mobileRelay"].(map[string]any)
		if relay == nil {
			relay = map[string]any{}
		}
		curURL, _ := relay["serverUrl"].(string)
		if strings.TrimSpace(curURL) == "" {
			curURL, _ = relay["url"].(string)
		}
		if strings.TrimSpace(curURL) == "" {
			relay["enabled"] = true
			relay["serverUrl"] = cfg.RelayURL
			relay["url"] = cfg.RelayURL
			relay["e2e"] = true
			if cfg.RelayToken != "" {
				relay["token"] = cfg.RelayToken
			}
			obj["mobileRelay"] = relay
			changed = true
		}
	}
	if !changed {
		return nil
	}
	b, _ := json.Marshal(obj)
	now := time.Now().UTC().Format(time.RFC3339)
	_, err = db.Exec(`UPDATE app_settings SET settings_data = ?, updated_at = ? WHERE id = 'default'`, string(b), now)
	return err
}

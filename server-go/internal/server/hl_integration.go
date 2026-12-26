package server

import (
	"context"
	"database/sql"
	"log"
	"net/http"
	"sync/atomic"

	"github.com/yetone/alma/server-go/internal/family"
	"github.com/yetone/alma/server-go/internal/probe"
)

// hlIntegration keeps all personal-adaptation modules (homelab-probe control
// plane, family account isolation, and zero-QR private relay autoloading)
// isolated from upstream server.go so future upstream merges stay conflict-free.
type hlIntegration struct {
	cfg         family.PrivateConfig
	family      *family.Service
	probe       *probe.Service
	relaySeeded atomic.Bool
}

func (s *Server) initHL() {
	if s.cfg.DataDir == "" {
		return
	}
	cfg := family.LoadPrivateConfig(s.cfg.DataDir)
	hl := &hlIntegration{cfg: cfg}

	if famSvc, err := family.Open(s.cfg.DataDir, cfg); err == nil {
		hl.family = famSvc
		famSvc.Register(s.Registry)
	} else {
		log.Printf("[hl] init family service failed: %v", err)
	}

	hooks := probe.AnomalyHooks{}
	if cfg.Alerts.AISummaryEnabled {
		// Reserved hook: forward compact hard-rule anomaly summary to AI triage.
		hooks.OnAISummary = func(_ context.Context, ev probe.AnomalyEvent) {
			log.Printf("[hl-ai-hook] host=%s rule=%s level=%s title=%q summary=%q",
				ev.HostID, ev.Rule, ev.Level, ev.Title, ev.Summary)
		}
	}
	if probeSvc, err := probe.Open(s.cfg.DataDir, cfg, hooks); err == nil {
		hl.probe = probeSvc
		probeSvc.Register(s.Registry)
	} else {
		log.Printf("[hl] init probe service failed: %v", err)
	}

	s.hl = hl
}

func (s *Server) seedHLRelay(db *sql.DB) {
	if s.hl == nil || db == nil {
		return
	}
	if !s.hl.relaySeeded.CompareAndSwap(false, true) {
		return
	}
	if err := family.SeedRelaySettings(db, s.hl.cfg); err != nil {
		log.Printf("[hl] seed private relay settings failed: %v", err)
	}
}

func (s *Server) hlServe(w http.ResponseWriter, r *http.Request) {
	if s.hl != nil && s.hl.family != nil {
		s.hl.family.Wrap(http.HandlerFunc(s.serve)).ServeHTTP(w, r)
		return
	}
	s.serve(w, r)
}

package main

// Receita de referência para o "prejuízo em reais" (v3 feature 3, 25/11/2026).
// Só pedidos reais aprovados (source='live', status='completed'); simulação nunca entra.
// O painel lê em GET /api/v1/internal/revenue-baseline e faz as contas; a loja só soma.

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"time"
)

type revenueWindow struct {
	Days        int     `json:"days"`
	Revenue     float64 `json:"revenue"`
	Orders      int     `json:"orders"`
	CoveredDays float64 `json:"covered_days"` // dias entre o 1º pedido real da janela e agora (≤ days)
}

type RevenueBaseline struct {
	At      string        `json:"at"`
	Last30  revenueWindow `json:"last_30"`
	Last365 revenueWindow `json:"last_365"`
}

func (s *Server) revenueWindow(now time.Time, days int) revenueWindow {
	w := revenueWindow{Days: days}
	since := now.Add(-time.Duration(days) * 24 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	var first *string
	_ = s.db.QueryRow(`SELECT COALESCE(SUM(total),0), COUNT(*), MIN(created_at) FROM orders
		WHERE status='completed' AND source='live' AND created_at >= ?`, since).Scan(&w.Revenue, &w.Orders, &first)
	if first != nil {
		if t, err := time.Parse("2006-01-02 15:04:05", *first); err == nil {
			d := now.UTC().Sub(t).Hours() / 24
			if d > float64(days) {
				d = float64(days)
			}
			w.CoveredDays = d
		}
	}
	return w
}

func (s *Server) handleInternalRevenueBaseline(w http.ResponseWriter, r *http.Request) {
	expectedKey := getEnvOrDefault("INTERNAL_API_KEY", "")
	providedKey := r.Header.Get("X-Internal-Token")
	if expectedKey == "" || subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Unauthorized", "message": "Token de serviço interno inválido ou não fornecido"})
		return
	}
	now := time.Now().UTC()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(RevenueBaseline{At: now.Format(time.RFC3339), Last30: s.revenueWindow(now, 30), Last365: s.revenueWindow(now, 365)})
}

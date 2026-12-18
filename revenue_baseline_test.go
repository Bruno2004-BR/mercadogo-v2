package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// v3 feature 3: a receita de referência soma só pedidos reais aprovados, por janela.
func TestReceitaReferencia_SoPedidosReaisAprovados(t *testing.T) {
	db, s := setupTestDB(t)
	defer db.Close()
	resetChainTables(t, s)
	t.Setenv("INTERNAL_API_KEY", "tok-receita")
	at := func(d time.Duration) string { return time.Now().UTC().Add(-d).Format("2006-01-02 15:04:05") }
	for _, o := range []struct {
		total          float64
		status, source string
		ago            time.Duration
	}{
		{100, "completed", "live", 2 * 24 * time.Hour},
		{50, "completed", "live", 10 * 24 * time.Hour},
		{999, "completed", "simulation", 24 * time.Hour}, // simulação não entra
		{777, "failed", "live", 24 * time.Hour},          // recusado não entra
		{400, "completed", "live", 200 * 24 * time.Hour}, // só na janela de 365 dias
	} {
		if _, err := db.Exec(`INSERT INTO orders (user_id, subtotal, discount, total, status, source, created_at) VALUES ('cliente', ?, 0, ?, ?, ?, ?)`,
			o.total, o.total, o.status, o.source, at(o.ago)); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest("GET", "/api/v1/internal/revenue-baseline", nil)
	req.Header.Set("X-Internal-Token", "tok-receita")
	w := httptest.NewRecorder()
	s.handleInternalRevenueBaseline(w, req)
	var b RevenueBaseline
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &b) != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if b.Last30.Revenue != 150 || b.Last30.Orders != 2 || b.Last365.Revenue != 550 || b.Last365.Orders != 3 {
		t.Fatalf("janelas: %+v", b)
	}
	if b.Last30.CoveredDays < 9.9 || b.Last30.CoveredDays > 10.1 || b.Last365.CoveredDays < 199.9 {
		t.Fatalf("dias cobertos: %+v", b)
	}
	req = httptest.NewRequest("GET", "/api/v1/internal/revenue-baseline", nil)
	w = httptest.NewRecorder()
	s.handleInternalRevenueBaseline(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("sem token: %d", w.Code)
	}
}

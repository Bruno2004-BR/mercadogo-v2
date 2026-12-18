package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

// PERF-LOJA (24/11): a leitura reduzida (scope=risk) que o relatório de cenários do painel pede
// tem de dar exatamente os mesmos números de risco que a leitura completa, e só vale pela rota interna.
func TestInternalMetricsRiskScopeKeepsEveryRiskNumber(t *testing.T) {
	db, server := setupIsolatedStoreDB(t)
	defer db.Close()
	t.Setenv("INTERNAL_API_KEY", "qa-scope-key")
	base := time.Now().UTC().Add(-2 * time.Hour)
	for i, status := range []string{"completed", "failed", "completed", "failed", "pending", "completed"} {
		source := "live"
		if i == 4 {
			source = "simulation"
		}
		insertRecoveryOrder(t, server, "cliente", status, source, base.Add(time.Duration(i)*10*time.Minute), 1+i%3)
	}
	for i, ev := range []string{"login_failed", "login_failed", "login_failed", "unauthorized_access", "coupon_invalid", "login_success", "stock_audit", "fraud_blocked"} {
		if _, err := db.Exec(`INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES (?, 'u1', '10.0.0.9', 'qa', 'INFO', ?)`,
			ev, base.Add(time.Duration(i)*time.Minute).Format("2006-01-02 15:04:05")); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 20; i++ {
		code := 200
		if i%7 == 0 {
			code = 503
		}
		if _, err := db.Exec(`INSERT INTO http_metrics (route, method, status_code, duration_ms, ip_address, created_at) VALUES ('/products', 'GET', ?, ?, '10.0.0.9', ?)`,
			code, float64(10+i*5), base.Add(time.Duration(i)*time.Minute).Format("2006-01-02 15:04:05")); err != nil {
			t.Fatal(err)
		}
	}

	call := func(path string, internal bool) map[string]json.RawMessage {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-Internal-Token", "qa-scope-key")
		w := httptest.NewRecorder()
		if internal {
			server.handleInternalMetrics(w, req)
		} else {
			server.handleGetAdminMetrics(w, req)
		}
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if w.Header().Get("Server-Timing") == "" {
			t.Fatalf("%s: sem Server-Timing", path)
		}
		var out map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	obj := func(raw json.RawMessage) map[string]any {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}

	full := call("/api/v1/internal/metrics?period=all", true)
	risk := call("/api/v1/internal/metrics?period=all&scope=risk", true)

	// Os números de risco (tudo em kri, menos o feed de eventos) e os totais de pedidos são iguais.
	fullKRI, riskKRI := obj(full["kri"]), obj(risk["kri"])
	if fullKRI["recent_events"] == nil {
		t.Fatal("a leitura completa deveria trazer o feed de eventos (fixture)")
	}
	delete(fullKRI, "recent_events")
	delete(riskKRI, "recent_events")
	if !reflect.DeepEqual(fullKRI, riskKRI) {
		t.Fatalf("kri difere entre completa e scope=risk:\ncompleta=%v\nrisco=%v", fullKRI, riskKRI)
	}
	fullKPI, riskKPI := obj(full["kpi"]), obj(risk["kpi"])
	for _, k := range []string{"total_orders", "failed_orders", "completed_orders", "simulated_orders", "gmv"} {
		if !reflect.DeepEqual(fullKPI[k], riskKPI[k]) {
			t.Fatalf("kpi.%s difere: completa=%v risco=%v", k, fullKPI[k], riskKPI[k])
		}
	}
	if fullKRI["brute_force_attempts"] == float64(0) || fullKRI["avg_latency_ms"] == float64(0) {
		t.Fatalf("fixture deveria mover força bruta e latência: %v", fullKRI)
	}

	// O que a leitura reduzida pula sai como null (nunca zero) e ela se identifica.
	if string(risk["scope"]) != `"risk"` {
		t.Fatalf("scope = %s, quer \"risk\"", risk["scope"])
	}
	for _, k := range []string{"indicators", "security_indicators"} {
		if string(risk[k]) != "null" {
			t.Fatalf("%s na leitura reduzida = %s, quer null", k, risk[k])
		}
		if string(full[k]) == "null" {
			t.Fatalf("%s na leitura completa não pode ser null", k)
		}
	}
	for _, k := range []string{"top_categories", "top_products"} {
		if riskKPI[k] != nil {
			t.Fatalf("kpi.%s na leitura reduzida = %v, quer null", k, riskKPI[k])
		}
	}

	// Fora da rota interna (painel admin da loja), scope=risk é ignorado: leitura completa.
	admin := call("/api/v1/admin/metrics?period=all&scope=risk", false)
	if _, ok := admin["scope"]; ok || string(admin["indicators"]) == "null" || string(admin["security_indicators"]) == "null" {
		t.Fatalf("rota admin com scope=risk deveria devolver a leitura completa: scope=%s indicators=%.40s", admin["scope"], admin["indicators"])
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// PERF-SEC (24/11): scope=security (resumo de segurança do painel) devolve a mesma contagem por tipo e os
// mesmos indicadores da leitura completa, e só vale pela rota interna.
func TestInternalMetricsSecurityScopeMatchesFullRead(t *testing.T) {
	db, server := setupIsolatedStoreDB(t)
	defer db.Close()
	t.Setenv("INTERNAL_API_KEY", "qa-scope-key")
	base := time.Now().UTC().Add(-2 * time.Hour)
	insertRecoveryOrder(t, server, "cliente", "completed", "live", base, 1)
	for i, ev := range []string{"login_failed", "login_failed", "login_failed", "unauthorized_access", "coupon_invalid", "login_success", "fraud_blocked"} {
		if _, err := db.Exec(`INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES (?, 'u1', '10.0.0.9', 'qa', 'INFO', ?)`,
			ev, base.Add(time.Duration(i)*time.Minute).Format("2006-01-02 15:04:05")); err != nil {
			t.Fatal(err)
		}
	}
	// Evento antigo: fora de "7days", dentro de "all".
	if _, err := db.Exec(`INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES ('login_failed', 'u2', '10.0.0.8', 'qa', 'INFO', ?)`,
		time.Now().UTC().AddDate(0, 0, -20).Format("2006-01-02 15:04:05")); err != nil {
		t.Fatal(err)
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
		var out map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	eventsOf := func(m map[string]json.RawMessage) string {
		var kri struct {
			Events map[string]int `json:"events_by_type"`
		}
		_ = json.Unmarshal(m["kri"], &kri)
		b, _ := json.Marshal(kri.Events)
		return string(b)
	}
	// Os indicadores trazem o instante do cálculo; compara sem esse campo.
	indOf := func(m map[string]json.RawMessage) string {
		var ind map[string]map[string]any
		if err := json.Unmarshal(m["security_indicators"], &ind); err != nil || len(ind) == 0 {
			t.Fatalf("indicadores ausentes: %s", m["security_indicators"])
		}
		for _, v := range ind {
			for k := range v {
				if k == "computed_at" || k == "collected_at" || k == "as_of" {
					delete(v, k)
				}
			}
		}
		b, _ := json.Marshal(ind)
		return string(b)
	}
	for _, period := range []string{"7days", "all", "today"} {
		full := call("/api/v1/internal/metrics?period="+period, true)
		sec := call("/api/v1/internal/metrics?period="+period+"&scope=security", true)
		if string(sec["scope"]) != `"security"` {
			t.Fatalf("%s: scope = %s", period, sec["scope"])
		}
		if eventsOf(full) != eventsOf(sec) {
			t.Fatalf("%s: eventos por tipo diferentes: completa %s, segurança %s", period, eventsOf(full), eventsOf(sec))
		}
		if indOf(full) != indOf(sec) {
			t.Fatalf("%s: indicadores diferentes:\n%s\n%s", period, indOf(full), indOf(sec))
		}
		if _, ok := sec["kpi"]; ok {
			t.Fatalf("%s: a leitura de segurança não deveria trazer kpi", period)
		}
	}
	if got := eventsOf(call("/api/v1/internal/metrics?period=all&scope=security", true)); got != `{"coupon_invalid":1,"fraud_blocked":1,"login_failed":4,"login_success":1,"unauthorized_access":1}` {
		t.Fatalf("contagem all = %s", got)
	}
	// Pela rota de admin, scope=security é ignorado: sai a leitura completa.
	admin := call("/api/v1/admin/metrics?period=7days&scope=security", false)
	if _, ok := admin["kpi"]; !ok || string(admin["scope"]) == `"security"` {
		t.Fatal("a rota de admin não pode honrar scope=security")
	}
}

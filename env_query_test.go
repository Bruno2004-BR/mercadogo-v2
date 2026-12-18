package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func envQuery(t *testing.T, s *Server, q, period, token string) (int, envQueryResult) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/v1/internal/env-query?q="+url.QueryEscape(q)+"&period="+url.QueryEscape(period), nil)
	if token != "" {
		req.Header.Set("X-Internal-Token", token)
	}
	w := httptest.NewRecorder()
	s.handleInternalEnvQuery(w, req)
	var out envQueryResult
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// v3 feature 5: catálogo fechado, só agregados, período estrito, simulação fora de pedidos e pagamentos.
func TestConsultasAmbiente_CatalogoFechado(t *testing.T) {
	db, s := setupTestDB(t)
	defer db.Close()
	resetChainTables(t, s)
	for _, tb := range []string{"orders", "payment_attempts", "security_events"} {
		if _, err := db.Exec("DELETE FROM " + tb); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("INTERNAL_API_KEY", "tok-amb")
	now := time.Now().UTC()
	str := func(d time.Duration) string { return now.Add(-d).Format("2006-01-02 15:04:05") }
	for _, o := range []struct {
		total          float64
		status, source string
		ago            time.Duration
	}{
		{100, "completed", "live", 2 * time.Hour},
		{50.5, "completed", "live", 3 * 24 * time.Hour},
		{999, "completed", "simulation", time.Hour},
		{70, "failed", "live", time.Hour},
		{400, "completed", "live", 40 * 24 * time.Hour},
	} {
		if _, err := db.Exec(`INSERT INTO orders (user_id, subtotal, discount, total, status, source, created_at) VALUES ('c', ?, 0, ?, ?, ?, ?)`, o.total, o.total, o.status, o.source, str(o.ago)); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []struct {
		method, result, decision, source string
		amount                           float64
	}{
		{"pix", "approved", "approve", "live", 100}, {"card", "declined", "block", "live", 70}, {"card", "approved", "review", "live", 30}, {"card", "approved", "approve", "simulation", 5},
	} {
		if _, err := db.Exec(`INSERT INTO payment_attempts(user_id,method,amount,result,fraud_decision,source,created_at) VALUES('c',?,?,?,?,?,?)`, p.method, p.amount, p.result, p.decision, p.source, str(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	// security_events grava time.Time (formato texto do Go): o filtro por prefixo tem de funcionar igual.
	for _, e := range []struct {
		kind string
		ago  time.Duration
	}{{"login_failed", time.Hour}, {"login_failed", time.Hour}, {"login_failed", 5 * time.Hour}, {"isca_conta", time.Hour}, {"login_failed", 40 * 24 * time.Hour}} {
		if _, err := db.Exec(`INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES (?, 'c', '198.51.100.1', '<script>x</script>', 'WARNING', ?)`, e.kind, now.Add(-e.ago)); err != nil {
			t.Fatal(err)
		}
	}

	code, r := envQuery(t, s, "pedidos_por_status", "7d", "tok-amb")
	if code != 200 || len(r.Rows) != 2 || r.Rows[0]["status"] != "completed" || r.Rows[0]["quantidade"].(float64) != 2 || r.Rows[0]["valor_centavos"].(float64) != 15050 || r.Rows[1]["status"] != "failed" {
		t.Fatalf("pedidos 7d: %d %+v", code, r.Rows)
	}
	if r.Note == "" || r.From == "" || len(r.Columns) != 3 {
		t.Fatalf("metadados: %+v", r)
	}
	if _, r = envQuery(t, s, "pedidos_por_status", "30d", "tok-amb"); len(r.Rows) != 2 {
		t.Fatalf("pedido de 40 dias entrou em 30d: %+v", r.Rows)
	}
	_, r = envQuery(t, s, "vendas_por_dia", "7d", "tok-amb")
	var sum float64
	for _, row := range r.Rows {
		sum += row["valor_centavos"].(float64)
	}
	if sum != 15050 || len(r.Rows) < 1 {
		t.Fatalf("vendas por dia: %+v", r.Rows)
	}
	_, r = envQuery(t, s, "pagamentos_por_metodo", "24h", "tok-amb")
	if len(r.Rows) != 3 {
		t.Fatalf("pagamentos (simulação fora): %+v", r.Rows)
	}
	_, r = envQuery(t, s, "antifraude_decisoes", "24h", "tok-amb")
	if len(r.Rows) != 3 {
		t.Fatalf("antifraude: %+v", r.Rows)
	}
	_, r = envQuery(t, s, "eventos_seguranca_por_tipo", "24h", "tok-amb")
	if len(r.Rows) != 2 || r.Rows[0]["tipo"] != "login_failed" || r.Rows[0]["quantidade"].(float64) != 3 {
		t.Fatalf("eventos 24h: %+v", r.Rows)
	}
	_, r = envQuery(t, s, "logins_falhos_por_hora", "24h", "tok-amb")
	var n float64
	for _, row := range r.Rows {
		n += row["quantidade"].(float64)
	}
	if n != 3 || len(r.Rows) != 2 {
		t.Fatalf("logins por hora: %+v", r.Rows)
	}
	raw, _ := json.Marshal(r)
	for _, leak := range []string{"198.51.100.1", "<script>", "\"c\""} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("resposta vaza %q: %s", leak, raw)
		}
	}
	// Estrito: consulta ou período fora do catálogo = 400 (nunca um padrão silencioso); sem token = 401.
	for _, bad := range [][2]string{{"pedidos_por_status", "90d"}, {"pedidos_por_status", ""}, {"DROP TABLE orders", "7d"}, {"", "7d"}} {
		if code, _ := envQuery(t, s, bad[0], bad[1], "tok-amb"); code != http.StatusBadRequest {
			t.Fatalf("%v deveria dar 400, deu %d", bad, code)
		}
	}
	if code, _ := envQuery(t, s, "pedidos_por_status", "7d", ""); code != http.StatusUnauthorized {
		t.Fatalf("sem token: %d", code)
	}
}

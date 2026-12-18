package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPrometheusMetricsTrackActualRequests(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	server.telemetry.observe("POST", "/login", http.StatusUnauthorized, 25*time.Millisecond)

	w := httptest.NewRecorder()
	server.handlePrometheusMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics retornou %d", w.Code)
	}
	body := w.Body.String()
	for _, expected := range []string{
		`mercadogo_http_requests_total{route="POST /login",status="401",origin="real"} 1`,
		`mercadogo_http_duration_ms_count{route="POST /login",status="401",origin="real"} 1`,
		"mercadogo_storage_capacity_bytes",
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("Métrica esperada ausente: %s", expected)
		}
	}
}

func TestObservabilityIncludesSourceAndMissingSamples(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	serverURL := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/query_range":
			fmt.Fprint(w, `{"status":"success","data":{"resultType":"matrix","result":[{"values":[[1700000000,"100"],[1700000060,"95"]]}]}}`)
		case "/api/v1/alerts":
			fmt.Fprint(w, `{"status":"success","data":{"alerts":[{"labels":{"alertname":"LojaIndisponivel","severity":"critical"},"state":"firing","activeAt":"2026-09-15T12:00:00Z"}]}}`)
		default:
			if strings.Contains(r.URL.Query().Get("query"), "mercadogo_container_cpu_usage") {
				fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
			} else {
				fmt.Fprint(w, `{"status":"success","data":{"resultType":"vector","result":[{"value":[1700000000,"1"]}]}}`)
			}
		}
	}))
	defer serverURL.Close()
	t.Setenv("PROMETHEUS_URL", serverURL.URL)

	w := httptest.NewRecorder()
	server.handleObservability(w, httptest.NewRequest("GET", "/api/admin/observability", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("Observabilidade retornou %d: %s", w.Code, w.Body.String())
	}
	var response observabilityResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Services) != 3 || len(response.Metrics) != 8 || len(response.Trend) != 2 {
		t.Errorf("Resposta incompleta: serviços=%d métricas=%d tendência=%d",
			len(response.Services), len(response.Metrics), len(response.Trend))
	}
	if response.Metrics["cpu"].Value != nil {
		t.Error("Ausência de amostra de CPU não pode ser convertida em zero")
	}
	if response.Metrics["availability"].Query == "" || response.Metrics["availability"].Source == "" {
		t.Error("Indicador precisa expor consulta e fonte")
	}
	if response.Metrics["availability"].Nature == "" || response.Metrics["availability"].Action == "" || response.Metrics["availability"].Target == "" || response.Metrics["availability"].Window == "" {
		t.Error("Indicador precisa explicar natureza, ação, meta e janela")
	}
	if len(response.Alerts) != 1 || response.Alerts[0].State != "firing" || response.Alerts[0].Severity != "critical" {
		t.Error("Alertas ativos devem vir da API Prometheus")
	}
}

func TestSoldProductsExcludeFailedOrders(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	completed, _ := db.Exec("INSERT INTO orders (user_id, subtotal, discount, total, coupon_applied, status, source, created_at) VALUES ('cliente', 100, 0, 100, '', 'completed', 'live', datetime('now'))")
	failed, _ := db.Exec("INSERT INTO orders (user_id, subtotal, discount, total, coupon_applied, status, source, created_at) VALUES ('cliente', 100, 0, 100, '', 'failed', 'simulation', datetime('now'))")
	completedID, _ := completed.LastInsertId()
	failedID, _ := failed.LastInsertId()
	_, _ = db.Exec("INSERT INTO order_items (order_id, product_id, product_name, unit_price) VALUES (?, 1, 'Produto', 100)", completedID)
	_, _ = db.Exec("INSERT INTO order_items (order_id, product_id, product_name, unit_price) VALUES (?, 1, 'Produto', 100)", failedID)

	w := httptest.NewRecorder()
	server.handleGetAdminMetrics(w, httptest.NewRequest("GET", "/api/admin/metrics", nil))
	var response ExecutiveMetricsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.KPI.SimulatedOrders != 1 {
		t.Errorf("Esperava 1 pedido marcado como simulação, obteve %d", response.KPI.SimulatedOrders)
	}
	for _, product := range response.KPI.TopProducts {
		if product.ID == 1 && product.SoldQty != 1 {
			t.Errorf("Pedido recusado foi contado como venda: %d", product.SoldQty)
		}
	}
}

func TestTelemetrySeparatesSimulatedTraffic(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	handler := server.telemetryMiddleware(server.BuildMux())

	send := func(header string) {
		req := httptest.NewRequest("GET", "/health", nil)
		req.URL.Path = "/index.html"
		req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)")
		if header != "" {
			req.Header.Set("X-Lab-Simulation", header)
		}
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	send("1")
	send("1")
	send("")
	send("yes") // valor diferente de "1" não é simulação e não cria série nova

	w := httptest.NewRecorder()
	server.handlePrometheusMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, expected := range []string{
		`mercadogo_http_requests_by_device_total{device_type="mobile",origin="simulation"} 2`,
		`mercadogo_http_requests_by_device_total{device_type="mobile",origin="real"} 2`,
		`origin="simulation"} 2`,
		`origin="real"} 2`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("Série esperada ausente: %s\n%s", expected, body)
		}
	}
	if strings.Contains(body, `origin="yes"`) {
		t.Errorf("Origem fora do conjunto fixo virou label:\n%s", body)
	}
}

// Contadores consultados pelos alertas precisam existir em 0 antes do primeiro evento:
// senão a primeira rajada após um reinício nasce com valor e increase() a ignora.
func TestAlertedCountersStartAtZero(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	w := httptest.NewRecorder()
	server.handlePrometheusMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	body := w.Body.String()
	for _, origin := range []string{"real", "simulation"} {
		for _, series := range []string{
			`mercadogo_http_requests_total{route="POST /login",status="401",origin="` + origin + `"} 0`,
			`mercadogo_http_requests_total{route="POST /login",status="429",origin="` + origin + `"} 0`,
			`mercadogo_http_requests_total{route="POST /checkout",status="402",origin="` + origin + `"} 0`,
		} {
			if !strings.Contains(body, series) {
				t.Errorf("série do alerta ausente antes do primeiro evento: %s", series)
			}
		}
	}
	// Séries pré-criadas com contagem 0 não podem distorcer a latência média.
	if strings.Contains(body, "NaN") {
		t.Errorf("/metrics não pode expor NaN:\n%s", body)
	}
}

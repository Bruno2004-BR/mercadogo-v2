package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRoutesInventoryAuthAndParity(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	routes := server.Routes()
	if len(routes) == 0 {
		t.Fatal("Nenhuma rota registrada no inventário")
	}

	summary := server.GetRoutesInventory()
	if summary.Summary.AuthenticatedPct == 0 {
		t.Errorf("AuthenticatedPct não deveria ser zero: %.2f", summary.Summary.AuthenticatedPct)
	}

	// Verificar se /metrics está marcado como public_by_decision
	var metricsRoute *RouteDefinition
	for _, r := range routes {
		if r.Path == "/metrics" {
			rc := r
			metricsRoute = &rc
			break
		}
	}
	if metricsRoute == nil {
		t.Fatal("Rota /metrics ausente do inventário")
	}
	if !metricsRoute.PublicByDecision || metricsRoute.PublicReason == "" {
		t.Errorf("/metrics deve ser marcada como public_by_decision com motivo justificado: %+v", metricsRoute)
	}

	mux := server.BuildMux()

	// Testar que todas as rotas protegidas (não públicas) rejeitam chamadas anônimas
	for _, route := range routes {
		if route.Auth == "public" {
			continue
		}

		// Rotas internas exigem X-Internal-Token
		if route.Auth == "internal_token" {
			req := httptest.NewRequest(route.Method, route.Path, nil)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Errorf("Rota interna %s %s sem token deveria retornar 401, retornou %d", route.Method, route.Path, w.Code)
			}
			continue
		}

		// Substituir placeholders de path ex /products/{id}/stock -> /products/1/stock
		testPath := strings.Replace(route.Path, "{id}", "1", -1)
		req := httptest.NewRequest(route.Method, testPath, nil)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)

		if route.Auth == "admin" || route.Auth == "session" {
			if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden && w.Code != http.StatusFound && w.Code != http.StatusSeeOther {
				t.Errorf("Rota protegida %s %s sem sessão/admin deveria retornar 401/403/302/303, retornou %d", route.Method, testPath, w.Code)
			}
		}
	}
}

func TestInternalRoutesEndpoint(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	t.Setenv("INTERNAL_API_KEY", "secret-test-token")

	mux := server.BuildMux()

	// 1. Sem token -> 401
	req := httptest.NewRequest("GET", "/api/v1/internal/routes", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("Esperava 401 sem token, obteve %d", w.Code)
	}

	// 2. Com token correto -> 200 e payload completo
	reqValid := httptest.NewRequest("GET", "/api/v1/internal/routes", nil)
	reqValid.Header.Set("X-Internal-Token", "secret-test-token")
	wValid := httptest.NewRecorder()
	mux.ServeHTTP(wValid, reqValid)
	if wValid.Code != http.StatusOK {
		t.Fatalf("Esperava 200 com token, obteve %d: %s", wValid.Code, wValid.Body.String())
	}

	var resp RoutesInventoryResponse
	if err := json.Unmarshal(wValid.Body.Bytes(), &resp); err != nil {
		t.Fatalf("Erro ao decodificar resposta JSON de rotas: %v", err)
	}

	if len(resp.Routes) == 0 {
		t.Fatal("Lista de rotas vazia no inventário")
	}
	if resp.Summary.AuthenticatedPct <= 0 || resp.Summary.AdminRoleCheckedPct <= 0 {
		t.Errorf("Métricas de resumo inválidas: %+v", resp.Summary)
	}
	if len(resp.Summary.PublicByDecision) == 0 {
		t.Errorf("Esperava lista de rotas public_by_decision no summary, obteve vazio")
	}
}

func TestTelemetryHistogramAndDeviceClassification(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	// Registrar requisições com diferentes UAs e latências
	server.telemetry.observe("GET", "/api/products", http.StatusOK, 15*time.Millisecond, "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X)")
	server.telemetry.observe("POST", "/checkout", http.StatusOK, 250*time.Millisecond, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")
	server.telemetry.observe("GET", "/metrics", http.StatusOK, 5*time.Millisecond, "Prometheus/2.45.0")
	server.telemetry.observe("GET", "/ping", http.StatusOK, 2*time.Millisecond, "CustomClient/1.0")

	w := httptest.NewRecorder()
	server.handlePrometheusMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /metrics falhou: %d", w.Code)
	}

	body := w.Body.String()

	// Verificar histograma
	if !strings.Contains(body, `mercadogo_http_request_duration_seconds_bucket`) {
		t.Errorf("Bucket de histograma ausente no output de métricas:\n%s", body)
	}
	if !strings.Contains(body, `mercadogo_http_request_duration_seconds_sum`) {
		t.Errorf("Sum do histograma ausente")
	}
	if !strings.Contains(body, `mercadogo_http_request_duration_seconds_count`) {
		t.Errorf("Count do histograma ausente")
	}

	// Verificar contadores de device_type
	if !strings.Contains(body, `mercadogo_http_requests_by_device_total{device_type="mobile",origin="real"} 1`) {
		t.Errorf("Contador mobile ausente:\n%s", body)
	}
	if !strings.Contains(body, `mercadogo_http_requests_by_device_total{device_type="desktop",origin="real"} 1`) {
		t.Errorf("Contador desktop ausente:\n%s", body)
	}
	if !strings.Contains(body, `mercadogo_http_requests_by_device_total{device_type="bot",origin="real"} 1`) {
		t.Errorf("Contador bot ausente:\n%s", body)
	}
	if !strings.Contains(body, `mercadogo_http_requests_by_device_total{device_type="unknown",origin="real"} 1`) {
		t.Errorf("Contador unknown ausente:\n%s", body)
	}
}

func TestCartAbandonmentAndStockAudit(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	t.Setenv("INTERNAL_API_KEY", "secret-test-token")

	// 1. Simular início de carrinho e abandono
	server.mu.Lock()
	server.totalCartsStarted = 10
	server.totalCartsConverted = 4
	server.mu.Unlock()

	ratio, abandoned := server.getCartAbandonmentStats()
	if ratio != 60.0 || abandoned != 6 {
		t.Errorf("Esperava 60%% e 6 carrinhos abandonados, obteve ratio=%.2f, count=%d", ratio, abandoned)
	}

	// Janela de 30 min: carrinhos abertos há pouco não contam como abandono nem no denominador.
	now := time.Now().UTC()
	server.mu.Lock()
	server.totalCartsStarted = 12
	server.userCartStartedAt["recente"] = now.Add(-10 * time.Minute)
	server.userCartStartedAt["antigo"] = now.Add(-45 * time.Minute)
	server.userCartStartedAt["no-limite"] = now.Add(-30 * time.Minute)
	server.mu.Unlock()
	ratio, abandoned, eligible := server.cartAbandonmentStatsAt(now)
	if eligible != 11 {
		t.Errorf("esperava 11 carrinhos elegíveis, obteve %d", eligible)
	}
	// elegíveis = 12 - 1 recente = 11; abandonados = 11 - 4 convertidos = 7
	if abandoned != 7 || ratio < 63.6 || ratio > 63.7 {
		t.Errorf("janela de 30 min: esperava 7 abandonos de 11 (63,6%%), obteve %d e %.2f", abandoned, ratio)
	}
	server.mu.Lock()
	server.totalCartsStarted = 10
	server.userCartStartedAt = map[string]time.Time{}
	server.mu.Unlock()

	// 2. Testar auditoria de estoque via restock interno
	restockBody := `{"items":[{"product_id":1,"quantity":10}]}`
	reqRestock := httptest.NewRequest("POST", "/api/v1/internal/restock", bytes.NewBufferString(restockBody))
	reqRestock.Header.Set("X-Internal-Token", "secret-test-token")
	reqRestock.Header.Set("Content-Type", "application/json")
	wRestock := httptest.NewRecorder()
	server.handleInternalRestock(wRestock, reqRestock)

	if wRestock.Code != http.StatusOK {
		t.Fatalf("Restock falhou com %d: %s", wRestock.Code, wRestock.Body.String())
	}

	// Aguardar goroutine de logSecurityEvent
	time.Sleep(50 * time.Millisecond)

	// Verificar se o evento de segurança stock_audit foi persistido
	var auditCount int
	err := db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event_type = 'stock_audit'").Scan(&auditCount)
	if err != nil {
		t.Fatalf("Erro ao consultar security_events: %v", err)
	}
	if auditCount == 0 {
		t.Error("Evento de auditoria de estoque não foi inserido em security_events")
	}

	// 3. Testar cálculo de cobertura de estoque no GET /api/admin/metrics
	wMetrics := httptest.NewRecorder()
	server.handleGetAdminMetrics(wMetrics, httptest.NewRequest("GET", "/api/admin/metrics", nil))
	if wMetrics.Code != http.StatusOK {
		t.Fatalf("handleGetAdminMetrics falhou: %d", wMetrics.Code)
	}

	var adminResp ExecutiveMetricsResponse
	if err := json.Unmarshal(wMetrics.Body.Bytes(), &adminResp); err != nil {
		t.Fatalf("Erro ao decodificar JSON de métricas: %v", err)
	}

	if adminResp.KRI.CartAbandonmentRate != 60.0 {
		t.Errorf("Esperava KRI CartAbandonmentRate=60.0, obteve %.2f", adminResp.KRI.CartAbandonmentRate)
	}
	if len(adminResp.KRI.ProductCoverage) == 0 {
		t.Error("Esperava lista de cobertura de produtos no KRI")
	}
}

// Carrinho convertido dentro da janela não pode entrar no denominador antes do abandonado:
// logo depois de um reinício a taxa sairia 0% em vez de "sem leitura".
func TestCartAbandonmentCohortIgnoresYoungConversions(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)

	// 3 carrinhos de 10 min: 2 convertidos, 1 aberto.
	server.totalCartsStarted = 3
	server.totalCartsConverted = 2
	server.userCartStartedAt = map[string]time.Time{"aberto": now.Add(-10 * time.Minute)}
	server.recordYoungConversionLocked(now.Add(-10*time.Minute), now)
	server.recordYoungConversionLocked(now.Add(-10*time.Minute), now)
	if _, _, eligible := server.cartAbandonmentStatsAt(now); eligible != 0 {
		t.Fatalf("nenhum carrinho completou 30 min; elegíveis = %d", eligible)
	}

	// 25 min depois os três completaram a janela: 1 abandonado de 3.
	later := now.Add(25 * time.Minute)
	ratio, abandoned, eligible := server.cartAbandonmentStatsAt(later)
	if eligible != 3 || abandoned != 1 {
		t.Fatalf("esperava 1 abandonado de 3 elegíveis, obteve %d de %d", abandoned, eligible)
	}
	if ratio < 33.3 || ratio > 33.4 {
		t.Fatalf("taxa esperada ~33,3%%, obteve %.2f", ratio)
	}

	// A lista é podada: conversões antigas saem quando outra é registrada.
	server.recordYoungConversionLocked(later, later)
	if len(server.youngConversions) != 1 {
		t.Fatalf("conversões fora da janela deveriam ser descartadas; restam %d", len(server.youngConversions))
	}
}

func TestStoreBrandRouteValidAndInvalidNames(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	mux := server.BuildMux()

	// 1. Arquivo existente e válido -> 200, Content-Type image/png, Cache-Control razoável
	reqValid := httptest.NewRequest("GET", "/brands/sentinelone.png", nil)
	recValid := httptest.NewRecorder()
	mux.ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK {
		t.Fatalf("esperava 200 para GET /brands/sentinelone.png, obteve %d", recValid.Code)
	}
	if ct := recValid.Header().Get("Content-Type"); ct != "image/png" {
		t.Errorf("Content-Type esperado image/png, obteve %q", ct)
	}
	if cc := recValid.Header().Get("Cache-Control"); cc != "public, max-age=86400" {
		t.Errorf("Cache-Control esperado 'public, max-age=86400', obteve %q", cc)
	}
	if recValid.Body.Len() == 0 {
		t.Error("corpo de /brands/sentinelone.png não deveria ser vazio")
	}

	// Testar também sentinelone-wordmark.png (válido e existente)
	reqWordmark := httptest.NewRequest("GET", "/brands/sentinelone-wordmark.png", nil)
	recWordmark := httptest.NewRecorder()
	mux.ServeHTTP(recWordmark, reqWordmark)
	if recWordmark.Code != http.StatusOK {
		t.Fatalf("esperava 200 para sentinelone-wordmark.png, obteve %d", recWordmark.Code)
	}

	// 2. Nome válido pelo regex (^[a-z0-9-]+\.png$), mas arquivo não existe no disco -> 404
	reqInexistente := httptest.NewRequest("GET", "/brands/inexistente-logo.png", nil)
	recInexistente := httptest.NewRecorder()
	mux.ServeHTTP(recInexistente, reqInexistente)
	if recInexistente.Code != http.StatusNotFound {
		t.Errorf("esperava 404 para inexistente-logo.png, obteve %d", recInexistente.Code)
	}

	// 3. Nomes inválidos: ../x.png, Maiuscula.png, x.svg -> 404
	invalidNames := []string{
		"../x.png",
		"Maiuscula.png",
		"x.svg",
		"sentinelone.jpg",
		"sentinel_one.png",
	}
	for _, name := range invalidNames {
		// Teste direto no handler com SetPathValue
		reqDirect := httptest.NewRequest("GET", "/brands/test", nil)
		reqDirect.SetPathValue("file", name)
		recDirect := httptest.NewRecorder()
		server.handleBrand(recDirect, reqDirect)
		if recDirect.Code != http.StatusNotFound {
			t.Errorf("esperava 404 direto no handler para %q, obteve %d", name, recDirect.Code)
		}

		// Teste no mux para nomes que não contêm ..
		if !strings.Contains(name, "..") {
			req := httptest.NewRequest("GET", "/brands/"+name, nil)
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("esperava 404 no mux para %q, obteve %d", name, rec.Code)
			}
		}
	}

	// 4. Verificar inventário de rotas
	var brandRoute *RouteDefinition
	for _, r := range server.Routes() {
		if r.Path == "/brands/{file}" && r.Method == "GET" {
			rc := r
			brandRoute = &rc
			break
		}
	}
	if brandRoute == nil {
		t.Fatal("rota GET /brands/{file} não encontrada no inventário")
	}
	if brandRoute.Auth != "public" || !brandRoute.PublicByDecision {
		t.Errorf("rota /brands/{file} deve ser Auth=public e PublicByDecision=true, obteve: %+v", brandRoute)
	}
}

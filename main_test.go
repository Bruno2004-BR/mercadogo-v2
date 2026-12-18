package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func setupTestDB(t *testing.T) (*sql.DB, *Server) {
	// Cria banco temporário em memória para testes garantindo conexão única compartilhada
	db, err := sql.Open("sqlite", "file:memtest?mode=memory&cache=shared")
	if err != nil {
		t.Fatalf("Erro ao abrir banco de testes em memória: %v", err)
	}
	db.SetMaxOpenConns(1)

	if err := setupDatabase(db); err != nil {
		t.Fatalf("Erro ao executar setupDatabase: %v", err)
	}

	// Insere usuário de teste admin e customer caso necessário
	_, _ = db.Exec(`INSERT OR REPLACE INTO users (id, password, name, email, role) VALUES ('admin', 'admin123', 'Administrador', 'admin@test.com', 'admin')`)
	clienteHash, _ := hashPassword("123456")
	_, _ = db.Exec(`INSERT OR REPLACE INTO users (id, password, name, email, role) VALUES ('cliente', ?, 'Cliente Teste', 'cliente@test.com', 'customer')`, clienteHash)

	server := NewServer(db)
	return db, server
}

func TestSetupDatabaseTables(t *testing.T) {
	db, _ := setupTestDB(t)
	defer db.Close()

	// Verifica se as novas tabelas de telemetria foram criadas
	tables := []string{"security_events", "http_metrics", "products", "coupons", "users", "orders", "order_items"}
	for _, table := range tables {
		var name string
		err := db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name)
		if err != nil || name != table {
			t.Errorf("Tabela obrigatória %s não foi encontrada no banco", table)
		}
	}
}

func TestSecurityEventLoggingOnFailedLogin(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	loginPayload := map[string]string{
		"username": "admin",
		"password": "wrongpassword",
	}
	body, _ := json.Marshal(loginPayload)
	req := httptest.NewRequest("POST", "/login", bytes.NewReader(body))
	w := httptest.NewRecorder()

	server.handleLogin(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Errorf("Esperava status 401 Unauthorized, obteve %d", w.Code)
	}

	// Aguarda um instante para a goroutine assíncrona salvar o evento
	time.Sleep(100 * time.Millisecond)

	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event_type = 'login_failed' AND user_id = 'admin'").Scan(&count)
	if err != nil || count == 0 {
		t.Errorf("Evento de segurança 'login_failed' não foi registrado no banco: %v", err)
	}
}

func TestLoginDatabaseFailureIsNotReportedAsWrongPassword(t *testing.T) {
	db, server := setupTestDB(t)
	_ = db.Close()
	request := httptest.NewRequest("POST", "/login",
		bytes.NewBufferString(`{"username":"admin","password":"admin123"}`))
	w := httptest.NewRecorder()
	server.handleLogin(w, request)
	if w.Code != http.StatusInternalServerError {
		t.Errorf("Falha do banco deve retornar 500, obteve %d", w.Code)
	}
}

func TestUnauthorizedAccessSecurityEvent(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	// Requisição com usuário 'cliente' para rota restrita
	req := httptest.NewRequest("GET", "/api/admin/metrics", nil)
	req.Header.Set("X-User-ID", "cliente")
	w := httptest.NewRecorder()

	handler := server.adminOnlyMiddleware(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	handler(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("Esperava status 403 Forbidden para cliente comum em rota admin, obteve %d", w.Code)
	}

	time.Sleep(100 * time.Millisecond)

	var count int
	err := db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event_type = 'unauthorized_access' AND user_id = 'cliente'").Scan(&count)
	if err != nil || count == 0 {
		t.Errorf("Evento de segurança 'unauthorized_access' não foi registrado: %v", err)
	}
}

func TestAdminMetricsEndpoint(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	// Insere produtos e pedido aprovado para teste de KPI
	_, _ = db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Notebook', 3000.0, 'Eletrônicos', 5)")
	_, _ = db.Exec("INSERT INTO orders (user_id, subtotal, discount, total, coupon_applied, status, created_at) VALUES ('cliente', 3000.0, 0, 3000.0, '', 'completed', datetime('now'))")

	req := httptest.NewRequest("GET", "/api/admin/metrics?period=all", nil)
	req.Header.Set("X-User-ID", "admin")
	w := httptest.NewRecorder()

	server.handleGetAdminMetrics(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Esperava status 200 OK, obteve %d", w.Code)
	}

	var resp ExecutiveMetricsResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("Erro ao decodificar JSON retornado pelo endpoint de métricas: %v", err)
	}

	if resp.KPI.GMV < 3000.0 {
		t.Errorf("Esperava GMV >= 3000.0, obteve %.2f", resp.KPI.GMV)
	}
	if resp.KPI.CompletedOrders != 1 {
		t.Errorf("Esperava 1 pedido concluído, obteve %d", resp.KPI.CompletedOrders)
	}
	if resp.KRI.OverallRiskLevel == "" {
		t.Errorf("OverallRiskLevel não deve ser vazio")
	}
	if resp.Status != "available" || resp.Source == "" || resp.Nature == "" || resp.CollectedAt == "" {
		t.Errorf("Metadados de qualidade ausentes na resposta: status=%q source=%q nature=%q collected_at=%q", resp.Status, resp.Source, resp.Nature, resp.CollectedAt)
	}
}

func TestSimulateTrafficEndpoint(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	// Garante produto no banco para a simulação
	_, _ = db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Smartphone', 2000.0, 'Eletrônicos', 10)")

	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", server.handleLogin)
	mux.HandleFunc("GET /products", server.requireAuthMiddleware(server.handleGetProducts))
	mux.HandleFunc("POST /cart", server.requireAuthMiddleware(server.handleAddToCart))
	mux.HandleFunc("POST /checkout", server.requireAuthMiddleware(server.handleCheckout))
	mux.HandleFunc("POST /coupons/apply", server.requireAuthMiddleware(server.handleApplyCoupon))
	lab := httptest.NewServer(server.telemetryMiddleware(mux))
	defer lab.Close()
	t.Setenv("LAB_BASE_URL", lab.URL)

	req := httptest.NewRequest("POST", "/api/admin/simulate", nil)
	req.Header.Set("X-User-ID", "admin")
	w := httptest.NewRecorder()

	server.handleSimulateTraffic(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("Esperava status 200 na simulação, obteve %d", w.Code)
	}

	time.Sleep(200 * time.Millisecond)

	// Verifica se pedidos foram criados
	var orderCount int
	_ = db.QueryRow("SELECT COUNT(*) FROM orders").Scan(&orderCount)
	if orderCount < 5 {
		t.Errorf("Esperava pelo menos 5 pedidos gerados na simulação, obteve %d", orderCount)
	}
	var simulatedCount int
	_ = db.QueryRow("SELECT COUNT(*) FROM orders WHERE source = 'simulation'").Scan(&simulatedCount)
	if simulatedCount != orderCount {
		t.Errorf("Pedidos da simulação devem estar marcados com sua origem: %d de %d", simulatedCount, orderCount)
	}

	// Verifica se eventos de segurança de força bruta foram criados
	var eventCount int
	_ = db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event_type = 'login_failed'").Scan(&eventCount)
	if eventCount == 0 {
		t.Errorf("Esperava eventos de segurança gerados pela simulação")
	}
}

func TestStoreRequireAuthMiddleware_InfrastructureError(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	// Cria sessão para o cliente
	token := storeSessions.issue("cliente")

	handler := server.requireAuthMiddleware(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	// 1. Sessão válida com banco saudável => 200
	reqValid := httptest.NewRequest("GET", "/profile", nil)
	reqValid.AddCookie(&http.Cookie{Name: "session_user", Value: token})
	recValid := httptest.NewRecorder()
	handler(recValid, reqValid)
	if recValid.Code != http.StatusOK {
		t.Errorf("Esperava 200 para sessão válida, obteve %d", recValid.Code)
	}

	// 2. Queda do banco (erro de infraestrutura) => 503 e cookie PRESERVADO
	_ = db.Close()

	// (a) Requisição de API quando banco está fora
	reqAPI := httptest.NewRequest("GET", "/profile", nil)
	reqAPI.AddCookie(&http.Cookie{Name: "session_user", Value: token})
	recAPI := httptest.NewRecorder()
	handler(recAPI, reqAPI)

	if recAPI.Code != http.StatusServiceUnavailable {
		t.Errorf("Esperava 503 para falha de banco na API, obteve %d", recAPI.Code)
	}
	if recAPI.Header().Get("Retry-After") == "" {
		t.Errorf("Esperava cabeçalho Retry-After em resposta 503")
	}
	for _, c := range recAPI.Result().Cookies() {
		if c.Name == "session_user" && c.MaxAge < 0 {
			t.Errorf("BUG-7: Cookie de sessão da loja foi limpo durante falha de infraestrutura!")
		}
	}

	// (b) Requisição HTML quando banco está fora
	reqHTML := httptest.NewRequest("GET", "/", nil)
	reqHTML.AddCookie(&http.Cookie{Name: "session_user", Value: token})
	recHTML := httptest.NewRecorder()
	server.handleServeIndexPage(recHTML, reqHTML)

	if recHTML.Code != http.StatusServiceUnavailable {
		t.Errorf("Esperava 503 para falha de banco na navegação HTML, obteve %d", recHTML.Code)
	}
	if !strings.Contains(recHTML.Body.String(), "Serviço Temporariamente Indisponível") {
		t.Errorf("Esperava página amigável de 503 no HTML, obteve %s", recHTML.Body.String())
	}
	for _, c := range recHTML.Result().Cookies() {
		if c.Name == "session_user" && c.MaxAge < 0 {
			t.Errorf("BUG-7: Cookie de sessão foi limpo na navegação HTML durante falha de infraestrutura!")
		}
	}
}


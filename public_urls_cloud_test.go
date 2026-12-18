package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCloudPublicURLs_ShopAndAdmin(t *testing.T) {
	// Configura variáveis de ambiente públicas simulando o servidor de nuvem
	t.Setenv("PUBLIC_DASHBOARD_URL", "https://44.194.45.233.sslip.io")
	t.Setenv("PUBLIC_SHOP_URL", "https://shop.44.194.45.233.sslip.io")
	t.Setenv("PUBLIC_GRAFANA_URL", "https://grafana.44.194.45.233.sslip.io")
	t.Setenv("PUBLIC_AUTH_URL", "https://auth.44.194.45.233.sslip.io")

	db, server := setupTestDB(t)
	defer db.Close()

	// 1. GET /api/v1/public-config na loja
	recConfig := httptest.NewRecorder()
	reqConfig := httptest.NewRequest(http.MethodGet, "/api/v1/public-config", nil)
	server.handleGetPublicConfig(recConfig, reqConfig)
	if recConfig.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/public-config retornou %d: %s", recConfig.Code, recConfig.Body.String())
	}
	var cfg map[string]string
	if err := json.Unmarshal(recConfig.Body.Bytes(), &cfg); err != nil {
		t.Fatalf("erro ao deserializar config: %v", err)
	}
	if cfg["dashboard_url"] != "https://44.194.45.233.sslip.io" {
		t.Errorf("dashboard_url incorreto: %s", cfg["dashboard_url"])
	}
	if cfg["grafana_url"] != "https://grafana.44.194.45.233.sslip.io" {
		t.Errorf("grafana_url incorreto: %s", cfg["grafana_url"])
	}
	if cfg["shop_url"] != "https://shop.44.194.45.233.sslip.io" {
		t.Errorf("shop_url incorreto: %s", cfg["shop_url"])
	}
	if cfg["auth_url"] != "https://auth.44.194.45.233.sslip.io" {
		t.Errorf("auth_url incorreto: %s", cfg["auth_url"])
	}

	// 2. GET /admin.html não deve conter nenhum link para 127.0.0.1:3000 nem localhost
	recAdmin := httptest.NewRecorder()
	reqAdmin := httptest.NewRequest(http.MethodGet, "/admin.html", nil)
	adminToken := storeSessions.issue("admin")
	defer storeSessions.revoke(adminToken)
	reqAdmin.AddCookie(&http.Cookie{Name: "session_user", Value: adminToken})
	reqAdmin.Header.Set("X-Lab-Simulation", "1")

	server.handleServeAdminPage(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("GET /admin.html retornou %d", recAdmin.Code)
	}
	adminHTML := recAdmin.Body.String()
	if strings.Contains(adminHTML, "127.0.0.1:3000") {
		t.Errorf("admin.html contém link hardcoded 127.0.0.1:3000")
	}
	if strings.Contains(adminHTML, `href="/dashboard.html"`) {
		t.Errorf("admin.html contém href relativo para /dashboard.html em vez da URL pública do dashboard")
	}
	if !strings.Contains(adminHTML, `href="https://44.194.45.233.sslip.io/dashboard.html"`) {
		t.Errorf("admin.html não contém link para https://44.194.45.233.sslip.io/dashboard.html")
	}
	if !strings.Contains(adminHTML, `href="https://grafana.44.194.45.233.sslip.io"`) {
		t.Errorf("admin.html não contém link para https://grafana.44.194.45.233.sslip.io")
	}

	// 3. GET /login.html não deve conter nenhum link para localhost:8081 nem 127.0.0.1
	recLogin := httptest.NewRecorder()
	reqLogin := httptest.NewRequest(http.MethodGet, "/login.html", nil)
	server.handleServeLoginPage(recLogin, reqLogin)
	if recLogin.Code != http.StatusOK {
		t.Fatalf("GET /login.html retornou %d", recLogin.Code)
	}
	loginHTML := recLogin.Body.String()
	if strings.Contains(loginHTML, "localhost:8081") || strings.Contains(loginHTML, "127.0.0.1:8081") {
		t.Errorf("login.html contém link hardcoded para porta 8081")
	}
	if !strings.Contains(loginHTML, `href="https://44.194.45.233.sslip.io/dashboard.html"`) {
		t.Errorf("login.html não contém link para https://44.194.45.233.sslip.io/dashboard.html")
	}

	// 4. GET /dashboard.html na loja redireciona para a URL pública do dashboard
	recRedirect := httptest.NewRecorder()
	reqRedirect := httptest.NewRequest(http.MethodGet, "/dashboard.html", nil)
	server.handleServeDashboardPage(recRedirect, reqRedirect)
	if recRedirect.Code != http.StatusSeeOther {
		t.Errorf("esperado 303 SeeOther, obtido %d", recRedirect.Code)
	}
	loc := recRedirect.Header().Get("Location")
	if loc != "https://44.194.45.233.sslip.io/dashboard.html" {
		t.Errorf("Location de redirecionamento incorreto: %s", loc)
	}
}

func TestCloudPublicURLs_ShopDevFallback(t *testing.T) {
	// Sem variáveis de ambiente, deve manter fallback local para dev
	t.Setenv("PUBLIC_DASHBOARD_URL", "")
	t.Setenv("DASHBOARD_PUBLIC_URL", "")
	t.Setenv("PUBLIC_SHOP_URL", "")
	t.Setenv("SHOP_PUBLIC_URL", "")
	t.Setenv("PUBLIC_GRAFANA_URL", "")
	t.Setenv("PUBLIC_AUTH_URL", "")
	t.Setenv("KEYCLOAK_PUBLIC_URL", "")

	server := &Server{}

	recRedirect := httptest.NewRecorder()
	reqRedirect := httptest.NewRequest(http.MethodGet, "/dashboard.html", nil)
	server.handleServeDashboardPage(recRedirect, reqRedirect)
	loc := recRedirect.Header().Get("Location")
	if loc != "http://127.0.0.1:8081/dashboard.html" {
		t.Errorf("fallback de redirecionamento incorreto: %s", loc)
	}
}

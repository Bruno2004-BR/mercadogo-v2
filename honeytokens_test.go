package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v3 feature 8: as três iscas registram o uso na hora, respondem igual a um valor errado comum
// e aparecem na rota interna para o painel. Sem configuração, nada muda.

func setIscas(t *testing.T) {
	t.Helper()
	t.Setenv("ISCA_CONTA", "qa.legado")
	t.Setenv("ISCA_CUPOM", "STAFF-7Q2K")
	t.Setenv("ISCA_CHAVE", "mgk_isca_0123456789abcdef")
	t.Setenv("INTERNAL_API_KEY", "chave-interna-de-verdade-123")
}

func iscaCount(t *testing.T, s *Server, typ string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event_type = ?", typ).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIscaConta_LoginRespondeIgualEAbreEvento(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	setIscas(t)
	mux := server.honeyKeyMiddleware(server.BuildMux())

	login := func(user string) (int, string) {
		req := httptest.NewRequest("POST", "/login", strings.NewReader(`{"username":"`+user+`","password":"qualquer"}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code, strings.TrimSpace(w.Body.String())
	}
	codeIsca, bodyIsca := login("QA.Legado")
	codeComum, bodyComum := login("ninguem-existe")
	if codeIsca != http.StatusUnauthorized || bodyIsca != bodyComum || codeIsca != codeComum {
		t.Fatalf("a isca deve responder igual a usuário inexistente: isca=%d %s comum=%d %s", codeIsca, bodyIsca, codeComum, bodyComum)
	}
	if n := iscaCount(t, server, "isca_conta"); n != 1 {
		t.Fatalf("esperava 1 evento isca_conta, veio %d", n)
	}
	var sev, details string
	_ = db.QueryRow("SELECT severity, details FROM security_events WHERE event_type='isca_conta'").Scan(&sev, &details)
	if sev != "CRITICAL" || strings.Contains(details, "qualquer") {
		t.Fatalf("severidade %q ou senha vazou no detalhe: %s", sev, details)
	}
}

func TestIscaCupom_AplicarECheckout(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	setIscas(t)

	req := httptest.NewRequest("POST", "/coupons/apply", strings.NewReader(`{"code":"staff-7q2k"}`))
	w := httptest.NewRecorder()
	server.handleApplyCoupon(w, req)
	if w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "Cupom inválido") {
		t.Fatalf("cupom isca deve parecer inválido: %d %s", w.Code, w.Body.String())
	}
	if n := iscaCount(t, server, "isca_cupom"); n != 1 {
		t.Fatalf("esperava 1 isca_cupom, veio %d", n)
	}
	if n := iscaCount(t, server, "coupon_invalid"); n != 0 {
		t.Fatalf("a isca não deve virar coupon_invalid comum: %d", n)
	}

	// Controle: cupom errado qualquer não aciona a isca.
	req = httptest.NewRequest("POST", "/coupons/apply", strings.NewReader(`{"code":"NAOEXISTE"}`))
	server.handleApplyCoupon(httptest.NewRecorder(), req)
	if n := iscaCount(t, server, "isca_cupom"); n != 1 {
		t.Fatalf("cupom comum acionou a isca: %d", n)
	}
}

func TestIscaChave_QualquerRotaECabecalho(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	setIscas(t)
	mux := server.honeyKeyMiddleware(server.BuildMux())

	for _, h := range []struct{ name, value string }{
		{"X-Internal-Token", "mgk_isca_0123456789abcdef"},
		{"X-API-Key", "mgk_isca_0123456789abcdef"},
		{"Authorization", "Bearer mgk_isca_0123456789abcdef"},
	} {
		req := httptest.NewRequest("GET", "/api/v1/internal/metrics", nil)
		req.Header.Set(h.name, h.value)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: a chave isca nunca autentica, veio %d", h.name, w.Code)
		}
	}
	if n := iscaCount(t, server, "isca_chave"); n != 3 {
		t.Fatalf("esperava 3 isca_chave, veio %d", n)
	}

	// Controle: a chave interna verdadeira funciona e não aciona isca.
	req := httptest.NewRequest("GET", "/api/v1/internal/honeytoken-hits?after=0", nil)
	req.Header.Set("X-Internal-Token", "chave-interna-de-verdade-123")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("rota interna com token certo: %d %s", w.Code, w.Body.String())
	}
	var out struct{ Hits []HoneytokenHit }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Hits) != 3 || out.Hits[0].Kind != "chave" || out.Hits[0].Where != "X-Internal-Token" || out.Hits[0].At == "" || out.Hits[0].Route != "/api/v1/internal/metrics" {
		t.Fatalf("hits: %+v", out.Hits)
	}
	// Cursor: depois do último id, nada.
	req = httptest.NewRequest("GET", "/api/v1/internal/honeytoken-hits?after="+jsonInt(out.Hits[2].ID), nil)
	req.Header.Set("X-Internal-Token", "chave-interna-de-verdade-123")
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), `"hits":[]`) {
		t.Fatalf("cursor não avançou: %s", w.Body.String())
	}
	// Sem token, a rota interna recusa.
	req = httptest.NewRequest("GET", "/api/v1/internal/honeytoken-hits", nil)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("sem token: %d", w.Code)
	}
}

func TestIscaDesligadaSemConfiguracao(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	t.Setenv("ISCA_CONTA", "")
	t.Setenv("ISCA_CUPOM", "")
	t.Setenv("ISCA_CHAVE", "")
	mux := server.honeyKeyMiddleware(server.BuildMux())
	req := httptest.NewRequest("GET", "/config.legacy.js", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Fatalf("sem isca o arquivo não existe: %d", w.Code)
	}
	req = httptest.NewRequest("GET", "/products", nil)
	req.Header.Set("X-API-Key", "")
	mux.ServeHTTP(httptest.NewRecorder(), req)
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event_type LIKE 'isca_%'").Scan(&n)
	if n != 0 {
		t.Fatalf("isca desligada registrou %d eventos", n)
	}
}

func TestIscaArquivoLegadoNaoAbreCaso(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	setIscas(t)
	mux := server.honeyKeyMiddleware(server.BuildMux())
	req := httptest.NewRequest("GET", "/config.legacy.js", nil)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "mgk_isca_0123456789abcdef") || !strings.Contains(w.Body.String(), "STAFF-7Q2K") {
		t.Fatalf("arquivo isca: %d %s", w.Code, w.Body.String())
	}
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event_type LIKE 'isca_%'").Scan(&n)
	if n != 0 {
		t.Fatalf("ler o arquivo não deve abrir caso: %d", n)
	}
}

func jsonInt(v int64) string { b, _ := json.Marshal(v); return string(b) }

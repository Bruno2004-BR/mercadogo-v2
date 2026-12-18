package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// v3 feature 1: a página de pagamento sai com a política que só deixa rodar script da loja, e só o vigia
// (token interno + marca) lê a página sem sessão.
func TestPaymentPageHeadersAndWatcherAccess(t *testing.T) {
	t.Setenv("INTERNAL_API_KEY", "chave-interna-teste")
	db, server := setupTestDB(t)
	defer db.Close()

	get := func(token, mark string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/", nil)
		if token != "" {
			req.Header.Set("X-Internal-Token", token)
		}
		if mark != "" {
			req.Header.Set(CheckoutWatcherHeader, mark)
		}
		rec := httptest.NewRecorder()
		server.handleServeIndexPage(rec, req)
		return rec
	}

	ok := get("chave-interna-teste", "1")
	if ok.Code != http.StatusOK || !strings.Contains(ok.Body.String(), `id="cardNumber"`) {
		t.Fatalf("vigia deveria receber a página de pagamento: %d", ok.Code)
	}
	csp := ok.Header().Get("Content-Security-Policy")
	for _, want := range []string{"script-src 'self'", "frame-ancestors 'none'", "form-action 'self'", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP sem %q: %s", want, csp)
		}
	}
	for _, d := range strings.Split(csp, ";") {
		if d = strings.TrimSpace(d); strings.HasPrefix(d, "script-src") && d != "script-src 'self'" {
			t.Errorf("script-src deve ser só 'self': %q", d)
		}
	}
	for h, v := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "same-origin"} {
		if got := ok.Header().Get(h); got != v {
			t.Errorf("%s = %q, esperado %q", h, got, v)
		}
	}

	// Sem token certo, ou sem a marca, é visitante comum: vai para o login (e a política vem junto).
	for name, rec := range map[string]*httptest.ResponseRecorder{
		"token errado": get("outra", "1"),
		"sem marca":    get("chave-interna-teste", ""),
		"sem nada":     get("", ""),
	} {
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login.html" {
			t.Errorf("%s: esperava redirecionar ao login, veio %d %q", name, rec.Code, rec.Header().Get("Location"))
		}
		if strings.Contains(rec.Body.String(), "cardNumber") {
			t.Errorf("%s: página de pagamento vazou sem sessão", name)
		}
	}
}

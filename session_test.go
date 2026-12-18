package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// F1-BUG-01: o cookie com o nome de um cliente não pode mais abrir a conta dele.
func TestForgedSessionCookieIsRejected(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	mux := server.BuildMux()

	req := httptest.NewRequest("GET", "/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: "session_user", Value: "cliente"})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code == http.StatusOK {
		t.Fatalf("cookie forjado com o username deu acesso à conta (status %d)", w.Code)
	}

	token := storeSessions.issue("cliente")
	req = httptest.NewRequest("GET", "/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: "session_user", Value: token})
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("sessão emitida pelo servidor deveria funcionar, status %d", w.Code)
	}

	storeSessions.revoke(token)
	if storeSessions.lookup(token) != "" {
		t.Fatal("sessão revogada no logout não pode continuar válida")
	}
}

func TestSessionExpiresAndTokensAreUnique(t *testing.T) {
	a, b := storeSessions.issue("cliente"), storeSessions.issue("cliente")
	if a == b || len(a) < 40 {
		t.Fatalf("tokens devem ser aleatórios e longos: %q %q", a, b)
	}
	storeSessions.mu.Lock()
	entry := storeSessions.byToken[a]
	entry.expires = time.Now().Add(-time.Second)
	storeSessions.byToken[a] = entry
	storeSessions.mu.Unlock()
	if storeSessions.lookup(a) != "" {
		t.Fatal("sessão expirada não pode ser aceita")
	}
}

func TestLoginIssuesHttpOnlyOpaqueCookie(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	storeLimiter = &routeLimiter{hits: map[string][]time.Time{}}
	mux := server.BuildMux()
	req := httptest.NewRequest("POST", "/login", strings.NewReader(`{"username":"cliente","password":"123456"}`))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("login do cliente falhou: %d %s", w.Code, w.Body.String())
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "session_user" {
			if c.Value == "cliente" || !c.HttpOnly {
				t.Fatalf("cookie de sessão deve ser opaco e HttpOnly: value=%q httpOnly=%v", c.Value, c.HttpOnly)
			}
			if storeSessions.lookup(c.Value) != "cliente" {
				t.Fatal("token emitido no login deve resolver para o cliente")
			}
			return
		}
	}
	t.Fatal("login não emitiu cookie de sessão")
}

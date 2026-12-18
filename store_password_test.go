package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cyberghost/mercadogo/internal/storeauth"
)

func spPost(mux http.Handler, path, body string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Origin", "http://example.com")
	r.RemoteAddr = "10.99.0.1:1"
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func spCookie(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name && c.MaxAge >= 0 && c.Value != "" {
			return c
		}
	}
	return nil
}

func TestTempPasswordFlow(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	mux := server.BuildMux()
	if _, err := db.Exec("UPDATE users SET password = 'texto-puro' WHERE id = 'cliente'"); err != nil {
		t.Fatal(err)
	}
	if w := spPost(mux, "/login", `{"username":"cliente","password":"texto-puro"}`); w.Code != 401 || spCookie(w, "session_user") != nil {
		t.Fatalf("legado deve dar 401 sem sessão: %d", w.Code)
	}
	if err := storeauth.ResetTemporary(db, "adm", "cliente", "Temporaria-1", time.Now()); err != nil {
		t.Fatal(err)
	}
	w := spPost(mux, "/login", `{"username":"cliente","password":"Temporaria-1"}`)
	ch := spCookie(w, "pwd_change")
	if w.Code != 403 || ch == nil || spCookie(w, "session_user") != nil || !strings.Contains(w.Body.String(), "password_change_required") {
		t.Fatalf("esperava 403 + desafio sem sessão: %d %s", w.Code, w.Body)
	}
	if w := spPost(mux, "/login/change-password", `{"new_password":"Temporaria-1"}`, ch); w.Code != 400 || spCookie(w, "session_user") != nil {
		t.Fatalf("igual à temporária: %d", w.Code)
	}
	if w := spPost(mux, "/login/change-password", `{"new_password":"curta"}`, ch); w.Code != 400 {
		t.Fatalf("política: %d", w.Code)
	}
	if w := spPost(mux, "/login/change-password", `{"new_password":"Outra-Senha-9"}`); w.Code != 401 {
		t.Fatalf("sem desafio: %d", w.Code)
	}
	w = spPost(mux, "/login/change-password", `{"new_password":"Outra-Senha-9"}`, ch)
	if w.Code != 200 || spCookie(w, "session_user") == nil {
		t.Fatalf("troca válida: %d %s", w.Code, w.Body)
	}
	if w := spPost(mux, "/login/change-password", `{"new_password":"Terceira-Senha-9"}`, ch); w.Code != 401 {
		t.Fatalf("replay do desafio: %d", w.Code)
	}
	if w := spPost(mux, "/login", `{"username":"cliente","password":"Temporaria-1"}`); w.Code != 401 {
		t.Fatalf("temporária reutilizada: %d", w.Code)
	}
	if w := spPost(mux, "/login", `{"username":"cliente","password":"Outra-Senha-9"}`); w.Code != 200 {
		t.Fatalf("login com a nova senha: %d", w.Code)
	}
}

func TestTempPasswordExpiredAndAdminAndCrossSite(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	mux := server.BuildMux()
	if err := storeauth.ResetTemporary(db, "adm", "cliente", "Temporaria-1", time.Now().Add(-25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if w := spPost(mux, "/login", `{"username":"cliente","password":"Temporaria-1"}`); w.Code != 401 || spCookie(w, "pwd_change") != nil {
		t.Fatalf("temporária vencida: %d", w.Code)
	}
	if err := storeauth.ResetTemporary(db, "adm", "admin", "Temporaria-1", time.Now()); err == nil {
		t.Fatal("reset não pode atingir conta admin")
	}
	_ = storeauth.ResetTemporary(db, "adm", "cliente", "Temporaria-2", time.Now())
	ch := spCookie(spPost(mux, "/login", `{"username":"cliente","password":"Temporaria-2"}`), "pwd_change")
	r := httptest.NewRequest("POST", "/login/change-password", strings.NewReader(`{"new_password":"Outra-Senha-9"}`))
	r.Header.Set("Origin", "http://evil.test")
	r.AddCookie(ch)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("origem cruzada: %d", w.Code)
	}
	// novo reset invalida o desafio anterior
	_ = storeauth.ResetTemporary(db, "adm", "cliente", "Temporaria-3", time.Now())
	if w := spPost(mux, "/login/change-password", `{"new_password":"Outra-Senha-9"}`, ch); w.Code != 401 {
		t.Fatalf("desafio após novo reset: %d", w.Code)
	}
}

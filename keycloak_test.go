package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestKeycloakURLBuilders(t *testing.T) {
	kc := NewKeycloakClient()
	kc.cfg.PublicURL = "http://127.0.0.1:8085"
	kc.cfg.Realm = "mercadogo-internal"
	kc.cfg.ClientID = "mercadogo-admin"
	kc.cfg.RedirectURI = "http://127.0.0.1:8080/auth/admin/callback"

	authURL := kc.BuildAuthURL("test-state-123")
	expectedPrefix := "http://127.0.0.1:8085/realms/mercadogo-internal/protocol/openid-connect/auth?"
	if len(authURL) < len(expectedPrefix) || authURL[:len(expectedPrefix)] != expectedPrefix {
		t.Errorf("URL de autorização inválida: %s", authURL)
	}
	pkceURL := kc.BuildAuthURLWithPKCE("test-state-123", "test-challenge")
	parsedPKCE, err := url.Parse(pkceURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsedPKCE.Query().Get("code_challenge") != "test-challenge" || parsedPKCE.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("URL OIDC sem PKCE S256: %s", pkceURL)
	}

	logoutURL := kc.BuildLogoutURL("http://127.0.0.1:8080/login.html")
	expectedLogoutPrefix := "http://127.0.0.1:8085/realms/mercadogo-internal/protocol/openid-connect/logout?"
	if len(logoutURL) < len(expectedLogoutPrefix) || logoutURL[:len(expectedLogoutPrefix)] != expectedLogoutPrefix {
		t.Errorf("URL de logout inválida: %s", logoutURL)
	}
}

func TestKeycloakClaimsHasRole(t *testing.T) {
	claims := &KeycloakClaims{
		PreferredUsername: "admin",
		RealmAccess: struct {
			Roles []string `json:"roles"`
		}{
			Roles: []string{"admin", "default-roles-mercadogo-internal", "offline_access"},
		},
	}

	if !claims.HasRole("admin") {
		t.Errorf("Esperava que o usuário tivesse a role 'admin'")
	}
	if !claims.HasRole("ADMIN") {
		t.Errorf("A verificação de role deve ser case-insensitive")
	}
	if claims.HasRole("superuser") {
		t.Errorf("Não esperava que o usuário tivesse a role 'superuser'")
	}
}

func TestKeycloakValidateTokenWithRSA(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Erro ao gerar chave RSA de teste: %v", err)
	}

	kc := NewKeycloakClient()
	kc.jwksCache["test-key-id"] = &privKey.PublicKey
	kc.jwksExpiry = time.Now().Add(1 * time.Hour)

	// Gera token válido assinado pela chave
	claims := &KeycloakClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			Issuer:    "http://127.0.0.1:8085/realms/mercadogo-internal",
		},
		AuthorizedParty:   "mercadogo-admin",
		PreferredUsername: "admin",
		RealmAccess: struct {
			Roles []string `json:"roles"`
		}{
			Roles: []string{"admin"},
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "test-key-id"
	tokenString, err := token.SignedString(privKey)
	if err != nil {
		t.Fatalf("Erro ao assinar token de teste: %v", err)
	}

	parsedClaims, err := kc.ValidateToken(tokenString)
	if err != nil {
		t.Fatalf("Erro ao validar token assinado: %v", err)
	}

	if parsedClaims.PreferredUsername != "admin" {
		t.Errorf("Username esperado 'admin', obteve '%s'", parsedClaims.PreferredUsername)
	}
	if !parsedClaims.HasRole("admin") {
		t.Errorf("Role 'admin' não encontrada nas claims validadas")
	}
}

func TestKeycloakValidateTokenRejectsWrongClient(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("Erro ao gerar chave RSA de teste: %v", err)
	}

	kc := NewKeycloakClient()
	kc.jwksCache["test-key-id"] = &privKey.PublicKey
	kc.jwksExpiry = time.Now().Add(time.Hour)
	claims := &KeycloakClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			Issuer:    "http://127.0.0.1:8085/realms/mercadogo-internal",
			Audience:  jwt.ClaimStrings{"outro-cliente"},
		},
		AuthorizedParty: "outro-cliente",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = "test-key-id"
	tokenString, _ := token.SignedString(privKey)

	if _, err := kc.ValidateToken(tokenString); err == nil {
		t.Fatal("Token emitido para outro cliente deveria ser rejeitado")
	}
}

func TestSafeRedirectURI(t *testing.T) {
	tests := map[string]bool{
		"/admin.html":             true,
		"/admin.html?tab=orders":  true,
		"//evil.example/path":     false,
		"/\\evil.example/path":    false,
		"https://evil.example":    false,
		"/admin.html\r\nInjected": false,
		"":                        false,
	}
	for target, expected := range tests {
		if got := isSafeRedirectURI(target); got != expected {
			t.Errorf("isSafeRedirectURI(%q) = %v, esperado %v", target, got, expected)
		}
	}
}

func TestAdminSSOCallbackRejectsUnknownState(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	req := httptest.NewRequest("GET", "/auth/admin/callback?code=test-code&state=test-state", nil)
	rec := httptest.NewRecorder()

	server.handleAdminSSOCallback(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("Callback com estado desconhecido deveria retornar 403, obteve %d", rec.Code)
	}
}

func TestAdminSSOLoginStoresStateServerSideWithPKCE(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	req := httptest.NewRequest("GET", "/auth/admin/login?redirect_to=/admin.html", nil)
	req.RemoteAddr = "127.0.0.1:45678"
	req.Header.Set("User-Agent", "MercadoGO-Test-Browser")
	rec := httptest.NewRecorder()

	server.handleAdminSSOLogin(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login SSO deveria redirecionar, obteve %d", rec.Code)
	}
	location, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := location.Query().Get("state")
	if state == "" || location.Query().Get("code_challenge") == "" || location.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("redirecionamento SSO sem state/PKCE: %s", location.String())
	}
	attempt, ok := server.consumeAdminOAuthAttempt(state, req)
	if !ok {
		t.Fatal("estado SSO deveria ser recuperado no servidor sem depender de cookie do navegador")
	}
	if attempt.Target != "/admin.html" || attempt.CodeVerifier == "" {
		t.Fatalf("tentativa SSO incompleta: %+v", attempt)
	}
}

func TestAdminDirectLoginBlocked(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	// Insere admin no banco com senha conhecida
	hashed, _ := hashPassword("lab-admin")
	_, _ = db.Exec("INSERT OR REPLACE INTO users (id, password, name, email, role) VALUES ('admin', ?, 'Admin', 'admin@test.com', 'admin')", hashed)

	// Tentativa de login direto como admin com a senha correta
	body := []byte(`{"username":"admin","password":"lab-admin"}`)
	req := httptest.NewRequest("POST", "/login", bytes.NewReader(body))
	w := httptest.NewRecorder()

	server.handleLogin(w, req)

	// Deve retornar 401 genérico para não permitir enumeração de usuário (OWASP)
	if w.Code != http.StatusUnauthorized {
		t.Errorf("Esperava status 401 Unauthorized para login direto de admin, obteve %d", w.Code)
	}

	// Não deve ter emitido cookie de sessão
	for _, c := range w.Result().Cookies() {
		if c.Name == "session_user" && c.Value != "" {
			t.Errorf("Não deveria ter emitido cookie session_user para admin no login direto")
		}
	}
}

func TestRootRedirectionToLoginOrStore(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	// 1. Acesso à raiz sem sessão -> Deve redirecionar para /login.html
	req1 := httptest.NewRequest("GET", "/", nil)
	w1 := httptest.NewRecorder()
	server.handleServeIndexPage(w1, req1)

	if w1.Code != http.StatusSeeOther || w1.Header().Get("Location") != "/login.html" {
		t.Errorf("Esperava redirecionamento 303 para /login.html sem sessão, obteve code %d e Location '%s'",
			w1.Code, w1.Header().Get("Location"))
	}

	// 2. Acesso à raiz com sessão de cliente normal -> Deve servir index.html (200 OK)
	req2 := httptest.NewRequest("GET", "/", nil)
	req2.AddCookie(&http.Cookie{Name: "session_user", Value: storeSessions.issue("cliente")})
	w2 := httptest.NewRecorder()
	server.handleServeIndexPage(w2, req2)

	if w2.Code != http.StatusOK {
		t.Errorf("Esperava 200 OK para cliente logado na loja, obteve %d", w2.Code)
	}

	// 3. Acesso à raiz com cookie 'admin' sem token SSO -> Deve redirecionar para /login.html
	req3 := httptest.NewRequest("GET", "/", nil)
	req3.AddCookie(&http.Cookie{Name: "session_user", Value: storeSessions.issue("admin")})
	w3 := httptest.NewRecorder()
	server.handleServeIndexPage(w3, req3)

	if w3.Code != http.StatusSeeOther || w3.Header().Get("Location") != "/login.html" {
		t.Errorf("Esperava redirecionamento 303 para /login.html para admin sem token SSO, obteve code %d e Location '%s'",
			w3.Code, w3.Header().Get("Location"))
	}
}

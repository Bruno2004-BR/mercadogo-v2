package main

// Testes de ataque permanentes da fatia 12 — remover login com senha sem hash e recuperar conta legada.
// Contrato: docs/contratos/estab-12-senha-sem-hash.md (autor: Bigorna). QA: Caos. Cobre AC1, AC3, AC4 e AC5 pela rota real.
// O AC2 (comando do operador) está em cmd/store-reset-senha/estab12_reset_attack_test.go.
//
// Superfície: server.BuildMux() com POST /login e POST /login/change-password. O estado de temporária é criado
// por storeauth.ResetTemporary, a mesma função que o comando usa. A expiração é testada passando um "now" no
// passado para o reset, sem relógio global.
//
// PENDÊNCIA: a expiração de 10 min do desafio de troca vive em store_password.go e não tem relógio injetado;
// esse caso fica como Skip explícito até a Bigorna expor o relógio.

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cyberghost/mercadogo/internal/storeauth"
)

const (
	est12Origin      = "http://example.com"
	est12LegacyPlain = "senha-legada-2019"
	est12Temp        = "Temp-Qa-7731-abc"
	est12NewPass     = "Nova-Senha-Qa-2026-xyz"
	est12Message     = "Usuário ou senha incorretos."
)

var est12Seq atomic.Int64

// est12Remote devolve um IP exclusivo por chamada, para o limite de tentativas de um teste não vazar para outro.
func est12Remote() string {
	n := est12Seq.Add(1)
	return fmt.Sprintf("10.12.%d.%d:4000", n/250, n%250+1)
}

// est12Users cria a conta legada (texto puro) e uma conta com bcrypt válido.
func est12Users(t *testing.T, db *sql.DB) {
	t.Helper()
	bc, err := hashPassword("senha-bcrypt-2026")
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []struct {
		q    string
		args []any
	}{
		{`INSERT OR REPLACE INTO users (id, password, name, email, role) VALUES ('legado', ?, 'Cliente Legado', 'legado@test.com', 'customer')`, []any{est12LegacyPlain}},
		{`INSERT OR REPLACE INTO users (id, password, name, email, role) VALUES ('moderno', ?, 'Cliente Moderno', 'moderno@test.com', 'customer')`, []any{bc}},
	} {
		if _, err := db.Exec(stmt.q, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
}

// est12Temp aplica o reset de senha temporária com o relógio informado (o mesmo caminho do comando).
func est12SetTemp(t *testing.T, db *sql.DB, user, temp string, now time.Time) {
	t.Helper()
	if err := storeauth.EnsureSchema(db); err != nil {
		t.Fatal(err)
	}
	if err := storeauth.ResetTemporary(db, "qa-operador", user, temp, now); err != nil {
		t.Fatalf("preparo: reset de %s falhou: %v", user, err)
	}
}

func est12Post(mux http.Handler, path, body, remote string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", est12Origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.RemoteAddr = remote
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func est12Get(mux http.Handler, path, remote string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = remote
	for _, c := range cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w
}

func est12LoginBody(user, pass string) string {
	b, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	return string(b)
}

func est12ChangeBody(pass string) string {
	b, _ := json.Marshal(map[string]string{"new_password": pass})
	return string(b)
}

// est12SessionCookie devolve o cookie de sessão normal (session_user) com valor não vazio, se houver.
func est12SessionCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == "session_user" && c.Value != "" && c.MaxAge >= 0 {
			return c
		}
	}
	return nil
}

// est12ChallengeCookie devolve o desafio de troca: cookie HttpOnly que não é a sessão normal.
func est12ChallengeCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name != "session_user" && c.Value != "" && c.HttpOnly {
			return c
		}
	}
	return nil
}

func est12Pass(t *testing.T, db *sql.DB, user string) string {
	t.Helper()
	var p string
	if err := db.QueryRow(`SELECT password FROM users WHERE id = ?`, user).Scan(&p); err != nil {
		t.Fatal(err)
	}
	return p
}

// est12Challenge faz login com a temporária e devolve o desafio de uso único para a troca.
func est12Challenge(t *testing.T, mux http.Handler, user, temp string) *http.Cookie {
	t.Helper()
	w := est12Post(mux, "/login", est12LoginBody(user, temp), est12Remote())
	if w.Code != http.StatusForbidden {
		t.Fatalf("temporária válida deve dar 403 password_change_required, veio %d: %s", w.Code, w.Body.String())
	}
	c := est12ChallengeCookie(w)
	if c == nil {
		t.Fatal("temporária não entregou desafio HttpOnly de troca")
	}
	return c
}

// ---- AC1 [SEG]: registro legado sem hash não autentica; bcrypt válido continua; hash inválido e admin são genéricos ----

func TestEstab12AC1LegacyPlaintextRejectedWithoutSessionOrUpdate(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	// Mesmo com a senha coincidente com o texto puro armazenado, o login deve falhar.
	w := est12Post(server.BuildMux(), "/login", est12LoginBody("legado", est12LegacyPlain), est12Remote())
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("registro legado literal deve receber 401, veio %d", w.Code)
	}
	if est12SessionCookie(w) != nil {
		t.Fatal("registro legado literal criou sessão")
	}
	if !strings.Contains(w.Body.String(), est12Message) {
		t.Fatalf("mensagem genérica ausente: %s", w.Body.String())
	}
	if p := est12Pass(t, db, "legado"); p != est12LegacyPlain {
		t.Fatalf("login legado reescreveu a senha armazenada (migração automática): %q", p)
	}
}

func TestEstab12AC1BcryptValidKeepsSession(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	w := est12Post(server.BuildMux(), "/login", est12LoginBody("moderno", "senha-bcrypt-2026"), est12Remote())
	if w.Code != http.StatusOK {
		t.Fatalf("bcrypt válido deve autenticar, veio %d: %s", w.Code, w.Body.String())
	}
	if est12SessionCookie(w) == nil {
		t.Fatal("bcrypt válido não criou sessão normal")
	}
}

func TestEstab12AC1InvalidHashGenericFailure(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	if _, err := db.Exec(`UPDATE users SET password = '$2a$10$naoehumhashvalido' WHERE id = 'legado'`); err != nil {
		t.Fatal(err)
	}
	w := est12Post(server.BuildMux(), "/login", est12LoginBody("legado", "qualquer-coisa"), est12Remote())
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), est12Message) {
		t.Fatalf("hash inválido deve dar 401 genérico, veio %d: %s", w.Code, w.Body.String())
	}
	if est12SessionCookie(w) != nil {
		t.Fatal("hash inválido criou sessão")
	}
}

func TestEstab12AC1AdminNeverEntersStoreLogin(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	w := est12Post(server.BuildMux(), "/login", est12LoginBody("admin", "admin123"), est12Remote())
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), est12Message) {
		t.Fatalf("admin pelo formulário da loja deve receber 401 genérico, veio %d", w.Code)
	}
	if est12SessionCookie(w) != nil {
		t.Fatal("admin obteve sessão pelo formulário da loja")
	}
}

// ---- AC3 [SEG]: temporária válida não cria sessão nem acessa rota protegida; só desafio curto ----

func TestEstab12AC3TempLoginGivesOnlyChallenge(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	est12SetTemp(t, db, "legado", est12Temp, time.Now())
	mux := server.BuildMux()
	remote := est12Remote()

	w := est12Post(mux, "/login", est12LoginBody("legado", est12Temp), remote)
	if w.Code != http.StatusForbidden {
		t.Fatalf("temporária válida deve receber 403, veio %d: %s", w.Code, w.Body.String())
	}
	var body struct {
		Code      string `json:"code"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Code != "password_change_required" {
		t.Fatalf("corpo sem code password_change_required: %s", w.Body.String())
	}
	exp, err := time.Parse(time.RFC3339, body.ExpiresAt)
	if err != nil {
		t.Fatalf("expires_at não é RFC3339: %q", body.ExpiresAt)
	}
	if d := time.Until(exp); d < 23*time.Hour || d > 24*time.Hour+time.Minute {
		t.Fatalf("expires_at deve ficar ~24 h à frente, veio %s", exp)
	}
	if est12SessionCookie(w) != nil {
		t.Fatal("temporária criou sessão normal")
	}
	challenge := est12ChallengeCookie(w)
	if challenge == nil {
		t.Fatal("temporária não entregou desafio HttpOnly de troca")
	}
	// O desafio sozinho não autoriza nenhuma rota protegida.
	for _, p := range []string{"/profile", "/orders"} {
		if r := est12Get(mux, p, remote, challenge); r.Code == http.StatusOK {
			t.Fatalf("desafio de troca acessou %s", p)
		}
	}
}

func TestEstab12AC3ExpiredTempFailsWithoutSessionOrChallenge(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	// Reset feito há 25 h: a temporária de 24 h já venceu.
	est12SetTemp(t, db, "legado", est12Temp, time.Now().Add(-25*time.Hour))
	w := est12Post(server.BuildMux(), "/login", est12LoginBody("legado", est12Temp), est12Remote())
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), est12Message) {
		t.Fatalf("temporária vencida deve dar 401 genérico, veio %d: %s", w.Code, w.Body.String())
	}
	if est12SessionCookie(w) != nil || est12ChallengeCookie(w) != nil {
		t.Fatal("temporária vencida criou sessão ou desafio")
	}
}

func TestEstab12AC3ChallengeExpiryTenMinutes(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	base := time.Now()
	defer func(old func() time.Time) { storeNow = old }(storeNow)
	storeNow = func() time.Time { return base }
	est12SetTemp(t, db, "legado", est12Temp, base)
	mux := server.BuildMux()
	remote := est12Remote()
	ch := est12ChallengeCookie(est12Post(mux, "/login", est12LoginBody("legado", est12Temp), remote))
	if ch == nil {
		t.Fatal("temporária válida não gerou desafio")
	}
	storeNow = func() time.Time { return base.Add(10*time.Minute + time.Second) }
	w := est12Post(mux, "/login/change-password", `{"new_password":"`+est12NewPass+`"}`, remote, ch)
	if w.Code != http.StatusUnauthorized || est12SessionCookie(w) != nil {
		t.Fatalf("desafio vencido deve dar 401 sem sessão, veio %d", w.Code)
	}
}

func TestEstab12AC3TempExpiryTwentyFourHoursInjectedClock(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	base := time.Now()
	defer func(old func() time.Time) { storeNow = old }(storeNow)
	est12SetTemp(t, db, "legado", est12Temp, base)
	mux := server.BuildMux()
	storeNow = func() time.Time { return base.Add(24*time.Hour - time.Minute) }
	if w := est12Post(mux, "/login", est12LoginBody("legado", est12Temp), est12Remote()); w.Code != http.StatusForbidden {
		t.Fatalf("antes de 24 h a temporária vale, veio %d", w.Code)
	}
	storeNow = func() time.Time { return base.Add(24*time.Hour + time.Second) }
	w := est12Post(mux, "/login", est12LoginBody("legado", est12Temp), est12Remote())
	if w.Code != http.StatusUnauthorized || est12SessionCookie(w) != nil || est12ChallengeCookie(w) != nil {
		t.Fatalf("depois de 24 h deve dar 401 sem sessão/desafio, veio %d", w.Code)
	}
}

func TestEstab12AC3ConcurrentResetsOnlyLastValid(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	est12SetTemp(t, db, "legado", est12Temp, time.Now())
	mux := server.BuildMux()
	remote := est12Remote()
	old := est12ChallengeCookie(est12Post(mux, "/login", est12LoginBody("legado", est12Temp), remote))
	if old == nil {
		t.Fatal("sem desafio")
	}
	const second = "Segunda-Temp-9988"
	est12SetTemp(t, db, "legado", second, time.Now())
	if w := est12Post(mux, "/login", est12LoginBody("legado", est12Temp), remote); w.Code != http.StatusUnauthorized {
		t.Fatalf("temporária antiga deve morrer no novo reset, veio %d", w.Code)
	}
	w := est12Post(mux, "/login/change-password", `{"new_password":"`+est12NewPass+`"}`, remote, old)
	if w.Code != http.StatusUnauthorized || est12SessionCookie(w) != nil {
		t.Fatalf("desafio antigo deve morrer no novo reset, veio %d", w.Code)
	}
	if w := est12Post(mux, "/login", est12LoginBody("legado", second), remote); w.Code != http.StatusForbidden {
		t.Fatalf("a última temporária deve valer, veio %d", w.Code)
	}
}

// ---- AC4 [SEG]: troca única; senha igual à temporária recusada; sessão só após troca válida ----

func TestEstab12AC4NewPasswordEqualToTempRefused(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	est12SetTemp(t, db, "legado", est12Temp, time.Now())
	mux := server.BuildMux()
	remote := est12Remote()
	challenge := est12Challenge(t, mux, "legado", est12Temp)

	w := est12Post(mux, "/login/change-password", est12ChangeBody(est12Temp), remote, challenge)
	if w.Code < 400 || w.Code >= 500 {
		t.Fatalf("senha nova igual à temporária deve ser recusada com 4xx, veio %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "password_same_as_temporary") {
		t.Fatalf("recusa sem código password_same_as_temporary: %s", w.Body.String())
	}
	if est12SessionCookie(w) != nil {
		t.Fatal("senha igual à temporária criou sessão")
	}
}

func TestEstab12AC4WeakNewPasswordRefused(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	est12SetTemp(t, db, "legado", est12Temp, time.Now())
	mux := server.BuildMux()
	challenge := est12Challenge(t, mux, "legado", est12Temp)
	w := est12Post(mux, "/login/change-password", est12ChangeBody("curta"), est12Remote(), challenge)
	if w.Code < 400 || w.Code >= 500 || est12SessionCookie(w) != nil {
		t.Fatalf("senha fraca deve ser recusada sem sessão, veio %d", w.Code)
	}
}

func TestEstab12AC4ValidChangeCreatesSessionAndConsumesChallenge(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	est12SetTemp(t, db, "legado", est12Temp, time.Now())
	mux := server.BuildMux()
	remote := est12Remote()
	challenge := est12Challenge(t, mux, "legado", est12Temp)

	w := est12Post(mux, "/login/change-password", est12ChangeBody(est12NewPass), remote, challenge)
	if w.Code != http.StatusOK {
		t.Fatalf("troca válida deve responder 200, veio %d: %s", w.Code, w.Body.String())
	}
	if est12SessionCookie(w) == nil {
		t.Fatal("troca válida não criou a sessão normal")
	}
	if p := est12Pass(t, db, "legado"); !strings.HasPrefix(p, "$2") {
		t.Fatalf("troca válida não gravou bcrypt: %q", p)
	}
	var mustChange int
	var expires string
	if err := db.QueryRow(`SELECT must_change_password, temp_password_expires_at FROM users WHERE id = 'legado'`).Scan(&mustChange, &expires); err != nil {
		t.Fatal(err)
	}
	if mustChange != 0 || expires != "" {
		t.Fatalf("troca válida deve limpar marca e expiração: must_change=%d expires=%q", mustChange, expires)
	}

	// Nova senha entra; temporária não entra mais (401 genérico, não 403).
	if r := est12Post(mux, "/login", est12LoginBody("legado", est12NewPass), est12Remote()); r.Code != http.StatusOK {
		t.Fatalf("nova senha deve autenticar, veio %d", r.Code)
	}
	if r := est12Post(mux, "/login", est12LoginBody("legado", est12Temp), est12Remote()); r.Code != http.StatusUnauthorized {
		t.Fatalf("temporária após a troca deve dar 401 genérico, veio %d", r.Code)
	}

	// Replay do mesmo desafio: não pode criar nova sessão.
	r := est12Post(mux, "/login/change-password", est12ChangeBody("Outra-Senha-Qa-2026-abc"), remote, challenge)
	if r.Code == http.StatusOK || est12SessionCookie(r) != nil {
		t.Fatalf("desafio reutilizado aceito (status %d)", r.Code)
	}
}

// ---- AC5 [SEG]: limite de tentativas nas duas etapas; falhas indistinguíveis; admin fora do login da loja ----

func TestEstab12AC5RateLimitOnLoginStep(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	mux := server.BuildMux()
	remote := est12Remote()
	limited := false
	for i := 0; i < 15; i++ {
		if w := est12Post(mux, "/login", est12LoginBody("legado", "errada"), remote); w.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("15 tentativas erradas no login sem limite de tentativas")
	}
}

func TestEstab12AC5RateLimitOnChangeStep(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	mux := server.BuildMux()
	remote := est12Remote()
	fake := &http.Cookie{Name: "desafio-invalido", Value: "00000000000000000000000000000000", HttpOnly: true}
	limited := false
	for i := 0; i < 15; i++ {
		if w := est12Post(mux, "/login/change-password", est12ChangeBody("Qualquer-Senha-Qa-2026"), remote, fake); w.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("15 tentativas de troca com desafio inválido sem limite de tentativas")
	}
}

func TestEstab12AC5FailuresIndistinguishable(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	est12SetTemp(t, db, "legado", est12Temp, time.Now().Add(-25*time.Hour))
	mux := server.BuildMux()
	unknown := est12Post(mux, "/login", est12LoginBody("ninguem-qa", "x"), est12Remote())
	legacy := est12Post(mux, "/login", est12LoginBody("moderno", "senha-errada"), est12Remote())
	legacyLiteral := est12Post(mux, "/login", est12LoginBody("legado", est12LegacyPlain), est12Remote())
	expired := est12Post(mux, "/login", est12LoginBody("legado", est12Temp), est12Remote())
	for name, w := range map[string]*httptest.ResponseRecorder{"senha errada": legacy, "legado sem hash": legacyLiteral, "temporária vencida": expired} {
		if w.Code != unknown.Code || w.Body.String() != unknown.Body.String() {
			t.Fatalf("conta inexistente e %s são distinguíveis: %d %q vs %d %q",
				name, unknown.Code, unknown.Body.String(), w.Code, w.Body.String())
		}
		if est12SessionCookie(w) != nil || est12ChallengeCookie(w) != nil {
			t.Fatalf("%s entregou cookie de sessão ou desafio", name)
		}
	}
}

func TestEstab12AC5AdminStaysOutOfStoreLogin(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	w := est12Post(server.BuildMux(), "/login", est12LoginBody("admin", "admin123"), est12Remote())
	if w.Code != http.StatusUnauthorized || est12SessionCookie(w) != nil || est12ChallengeCookie(w) != nil {
		t.Fatalf("admin entrou ou recebeu desafio pelo formulário da loja (status %d)", w.Code)
	}
}

// ---- AC3/AC4: um novo reset invalida o desafio emitido antes dele ----

func TestEstab12AC3NewResetInvalidatesOldChallenge(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est12Users(t, db)
	est12SetTemp(t, db, "legado", est12Temp, time.Now())
	mux := server.BuildMux()
	remote := est12Remote()
	oldChallenge := est12Challenge(t, mux, "legado", est12Temp)

	// Operador faz um novo reset enquanto o cliente ainda tem o desafio antigo.
	const second = "Segunda-Temp-Qa-5522"
	est12SetTemp(t, db, "legado", second, time.Now())

	w := est12Post(mux, "/login/change-password", est12ChangeBody(est12NewPass), remote, oldChallenge)
	if w.Code == http.StatusOK || est12SessionCookie(w) != nil {
		t.Fatalf("desafio emitido antes do novo reset foi aceito (status %d)", w.Code)
	}
}

// ---- AC5 / seed: a conta admin do seed.sql (senha literal 'lab-admin') nunca entra pelo formulário da loja ----

func TestEstab12AC5SeedAdminLiteralPasswordRejected(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	// Mesma linha que seed.sql grava para o admin do laboratório.
	if _, err := db.Exec(`INSERT OR REPLACE INTO users (id, password, name, email, role) VALUES ('admin', 'lab-admin', 'Administrador do Laboratório', 'admin@example.test', 'admin')`); err != nil {
		t.Fatal(err)
	}
	w := est12Post(server.BuildMux(), "/login", est12LoginBody("admin", "lab-admin"), est12Remote())
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), est12Message) {
		t.Fatalf("admin do seed com senha literal deve receber 401 genérico, veio %d: %s", w.Code, w.Body.String())
	}
	if est12SessionCookie(w) != nil || est12ChallengeCookie(w) != nil {
		t.Fatal("admin do seed obteve sessão ou desafio pelo formulário da loja")
	}
}

package main

import (
	cryptorand "crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cyberghost/mercadogo/internal/storeauth"
	"golang.org/x/crypto/bcrypt"
)

// Troca obrigatória de senha temporária (estab-12): a senha temporária só gera um desafio curto
// e de uso único; sessão normal só nasce depois da troca.

const (
	challengeCookie      = "pwd_change"
	challengePath        = "/login/change-password"
	challengeTTL         = 10 * time.Minute
	challengeMaxFailures = 5
)

type challengeEntry struct {
	user         string
	resetVersion int
	expires      time.Time
	failures     int
}

type challengeStore struct {
	mu      sync.Mutex
	byToken map[string]*challengeEntry
}

// storeNow é o relógio da troca de senha (desafio de 10 min e temporária de 24 h); testes o substituem.
var storeNow = time.Now

var passwordChallenges = &challengeStore{byToken: map[string]*challengeEntry{}}

// dummyBcryptHash equaliza o custo de login para contas inexistentes.
var dummyBcryptHash = func() string {
	h, _ := bcrypt.GenerateFromPassword([]byte("dummy-password-not-used"), bcrypt.DefaultCost)
	return string(h)
}()

func (cs *challengeStore) issue(user string, version int) string {
	buf := make([]byte, 32)
	if _, err := cryptorand.Read(buf); err != nil {
		panic("crypto/rand indisponível: " + err.Error())
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	now := storeNow()
	for k, e := range cs.byToken { // expurgo oportunista
		if now.After(e.expires) {
			delete(cs.byToken, k)
		}
	}
	// Novo desafio invalida o anterior da mesma conta.
	for k, e := range cs.byToken {
		if e.user == user {
			delete(cs.byToken, k)
		}
	}
	cs.byToken[token] = &challengeEntry{user: user, resetVersion: version, expires: now.Add(challengeTTL)}
	return token
}

func (cs *challengeStore) peek(token string) (challengeEntry, bool) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	e, ok := cs.byToken[token]
	if !ok || storeNow().After(e.expires) {
		delete(cs.byToken, token)
		return challengeEntry{}, false
	}
	return *e, true
}

func (cs *challengeStore) fail(token string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if e, ok := cs.byToken[token]; ok {
		e.failures++
		if e.failures >= challengeMaxFailures {
			delete(cs.byToken, token)
		}
	}
}

// consume remove o desafio e informa se ele ainda existia (replay e corrida falham aqui).
func (cs *challengeStore) consume(token string) bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	e, ok := cs.byToken[token]
	delete(cs.byToken, token)
	return ok && !storeNow().After(e.expires)
}

func challengeCookieFor(r *http.Request, token string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: challengeCookie, Value: token, Path: challengePath, HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: maxAge}
}

func (s *Server) issuePasswordChangeChallenge(w http.ResponseWriter, r *http.Request, username, expiresAt string) {
	var version int
	if err := s.db.QueryRow("SELECT reset_version FROM users WHERE id = ?", username).Scan(&version); err != nil {
		http.Error(w, "Erro no banco", http.StatusInternalServerError)
		return
	}
	s.logSecurityEvent("login_password_change_required", username, getClientIP(r), "Senha temporária aceita; troca obrigatória pendente", "INFO")
	http.SetCookie(w, challengeCookieFor(r, passwordChallenges.issue(username, version), int(challengeTTL.Seconds())))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": "password_change_required", "expires_at": expiresAt})
}

// sameOrigin rejeita POST entre sites: Origin presente precisa bater com o Host; sem Origin, Fetch Metadata não pode ser cross-site.
func sameOrigin(r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		return err == nil && strings.EqualFold(u.Host, r.Host)
	}
	return r.Header.Get("Sec-Fetch-Site") != "cross-site"
}

func writeChallengeInvalid(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, challengeCookieFor(r, "", -1))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": "challenge_invalid", "error": "Não foi possível concluir a troca. Faça login novamente."})
}

// POST /login/change-password {"new_password":"..."}
func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if !sameOrigin(r) {
		writeChallengeInvalid(w, r)
		return
	}
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}
	ck, err := r.Cookie(challengeCookie)
	if err != nil || ck.Value == "" {
		writeChallengeInvalid(w, r)
		return
	}
	ch, ok := passwordChallenges.peek(ck.Value)
	if !ok {
		s.logSecurityEvent("login_failed", "", getClientIP(r), "Troca de senha com desafio inválido ou vencido", "WARNING")
		writeChallengeInvalid(w, r)
		return
	}
	var hash, expiresAt, role string
	var mustChange, version int
	err = s.db.QueryRow("SELECT password, must_change_password, temp_password_expires_at, reset_version, role FROM users WHERE id = ?", ch.user).
		Scan(&hash, &mustChange, &expiresAt, &version, &role)
	if err != nil || mustChange != 1 || version != ch.resetVersion || role == "admin" || storeauth.TempExpired(expiresAt, storeNow()) {
		if err != nil && err != sql.ErrNoRows {
			http.Error(w, "Erro no banco", http.StatusInternalServerError)
			return
		}
		passwordChallenges.consume(ck.Value)
		writeChallengeInvalid(w, r)
		return
	}

	newPass := strings.TrimSpace(req.NewPassword)
	if storeauth.ValidatePolicy(newPass) != nil {
		passwordChallenges.fail(ck.Value)
		s.logSecurityEvent("login_failed", ch.user, getClientIP(r), "Troca de senha recusada pela política", "WARNING")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": "password_policy", "error": "A nova senha precisa ter ao menos 8 caracteres, sem espaços nas pontas."})
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(newPass)) == nil {
		passwordChallenges.fail(ck.Value)
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": "password_same_as_temporary", "error": "A nova senha precisa ser diferente da senha temporária."})
		return
	}
	newHash, err := hashPassword(newPass)
	if err != nil {
		http.Error(w, "Erro ao processar senha", http.StatusInternalServerError)
		return
	}
	// Consumir antes de gravar fecha a corrida de dois envios; o UPDATE condicional fecha a corrida com novo reset.
	if !passwordChallenges.consume(ck.Value) {
		writeChallengeInvalid(w, r)
		return
	}
	res, err := s.db.Exec(`UPDATE users SET password = ?, must_change_password = 0, temp_password_expires_at = ''
		WHERE id = ? AND must_change_password = 1 AND reset_version = ?`, newHash, ch.user, ch.resetVersion)
	if err != nil {
		http.Error(w, "Erro no banco", http.StatusInternalServerError)
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		writeChallengeInvalid(w, r)
		return
	}
	var user UserProfile
	if err := s.db.QueryRow("SELECT id, name, email, role FROM users WHERE id = ?", ch.user).Scan(&user.ID, &user.Name, &user.Email, &user.Role); err != nil {
		http.Error(w, "Erro no banco", http.StatusInternalServerError)
		return
	}
	s.logSecurityEvent("password_changed", ch.user, getClientIP(r), "Senha temporária substituída pelo cliente", "INFO")
	s.logSecurityEvent("login_success", ch.user, getClientIP(r), "Autenticação concluída após troca obrigatória", "INFO")
	http.SetCookie(w, challengeCookieFor(r, "", -1))
	http.SetCookie(w, sessionCookie(r, storeSessions.issue(ch.user), int(sessionTTL.Seconds())))
	_ = json.NewEncoder(w).Encode(map[string]any{"message": "Senha alterada com sucesso", "user": user})
}

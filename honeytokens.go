package main

// Iscas (honeytokens), v3 feature 8 (25/11/2026).
//
// Três valores plantados que nenhum cliente legítimo conhece: uma conta, um cupom e uma chave de API.
// Qualquer uso de um deles é registrado na hora (síncrono, não pela goroutine do logSecurityEvent) como
// evento isca_<tipo> CRITICAL, e o painel abre o caso. A resposta ao atacante é idêntica à de um valor
// errado qualquer, para a isca não ser reconhecida.
//
// Configuração por ambiente; sem a variável a isca fica desligada:
//   ISCA_CONTA  usuário da conta isca (comparado em minúsculas)
//   ISCA_CUPOM  código do cupom isca (comparado em maiúsculas)
//   ISCA_CHAVE  chave de API isca (aceita em X-Internal-Token, X-API-Key ou Authorization: Bearer)

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	iscaConta = "conta"
	iscaCupom = "cupom"
	iscaChave = "chave"
)

func iscaValue(kind string) string {
	switch kind {
	case iscaConta:
		return strings.ToLower(strings.TrimSpace(getEnvOrDefault("ISCA_CONTA", "")))
	case iscaCupom:
		return strings.ToUpper(strings.TrimSpace(getEnvOrDefault("ISCA_CUPOM", "")))
	case iscaChave:
		return strings.TrimSpace(getEnvOrDefault("ISCA_CHAVE", ""))
	}
	return ""
}

// iscaMatch compara em tempo constante; isca não configurada nunca casa.
func iscaMatch(kind, got string) bool {
	want := iscaValue(kind)
	if want == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func (s *Server) isHoneyAccount(username string) bool {
	return iscaMatch(iscaConta, strings.ToLower(strings.TrimSpace(username)))
}

func (s *Server) isHoneyCoupon(code string) bool {
	return iscaMatch(iscaCupom, strings.ToUpper(strings.TrimSpace(code)))
}

// honeyKeyPresented devolve o cabeçalho onde a chave isca apareceu ("" se não apareceu).
func honeyKeyPresented(r *http.Request) string {
	if iscaValue(iscaChave) == "" {
		return ""
	}
	if iscaMatch(iscaChave, strings.TrimSpace(r.Header.Get("X-Internal-Token"))) {
		return "X-Internal-Token"
	}
	if iscaMatch(iscaChave, strings.TrimSpace(r.Header.Get("X-API-Key"))) {
		return "X-API-Key"
	}
	if a := strings.TrimSpace(r.Header.Get("Authorization")); len(a) > 7 && strings.EqualFold(a[:7], "bearer ") {
		if iscaMatch(iscaChave, strings.TrimSpace(a[7:])) {
			return "Authorization"
		}
	}
	return ""
}

// iscaDetail é o que vai em security_events.details: JSON pequeno, sem o valor da isca nem senha.
type iscaDetail struct {
	Kind   string `json:"kind"`
	Method string `json:"method"`
	Route  string `json:"route"`
	Where  string `json:"where,omitempty"`
	UA     string `json:"ua,omitempty"`
}

// honeytokenHit grava o uso da isca de forma síncrona: o evento não pode se perder.
func (s *Server) honeytokenHit(kind string, r *http.Request, where string) {
	ua := r.UserAgent()
	if len(ua) > 200 {
		ua = ua[:200]
	}
	d, _ := json.Marshal(iscaDetail{Kind: kind, Method: r.Method, Route: r.URL.Path, Where: where, UA: ua})
	user := ""
	if kind == iscaConta {
		user = iscaValue(iscaConta)
	}
	if _, err := s.db.Exec(
		"INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
		"isca_"+kind, user, getClientIP(r), string(d), "CRITICAL", time.Now().UTC(),
	); err != nil {
		log.Printf("ERRO: isca %s acionada, mas o registro falhou: %v", kind, err)
		return
	}
	log.Printf("ALERTA: isca %s acionada em %s %s", kind, r.Method, r.URL.Path)
}

// honeyKeyMiddleware observa todas as rotas: a chave isca usada em qualquer lugar é sinal.
func (s *Server) honeyKeyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if where := honeyKeyPresented(r); where != "" {
			s.honeytokenHit(iscaChave, r, where)
		}
		next.ServeHTTP(w, r)
	})
}

// HoneytokenHit é o item lido pelo painel em /api/v1/internal/honeytoken-hits.
type HoneytokenHit struct {
	ID     int64  `json:"id"`
	Kind   string `json:"kind"`
	At     string `json:"at"`
	Client string `json:"client"`
	Method string `json:"method"`
	Route  string `json:"route"`
	Where  string `json:"where,omitempty"`
}

const honeytokenHitsPage = 50

// handleInternalHoneytokenHits devolve os usos de isca com id > after, em ordem crescente (cursor do painel).
func (s *Server) handleInternalHoneytokenHits(w http.ResponseWriter, r *http.Request) {
	expectedKey := getEnvOrDefault("INTERNAL_API_KEY", "")
	providedKey := r.Header.Get("X-Internal-Token")
	if expectedKey == "" || subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Unauthorized", "message": "Token de serviço interno inválido ou não fornecido"})
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	rows, err := s.db.Query(`SELECT id, event_type, ip_address, details, created_at FROM security_events
		WHERE id > ? AND event_type IN ('isca_conta','isca_cupom','isca_chave') ORDER BY id LIMIT ?`, after, honeytokenHitsPage)
	if err != nil {
		http.Error(w, "Erro no banco", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	hits := []HoneytokenHit{}
	for rows.Next() {
		var h HoneytokenHit
		var typ, details string
		var at time.Time
		if err := rows.Scan(&h.ID, &typ, &h.Client, &details, &at); err != nil {
			continue
		}
		h.Kind = strings.TrimPrefix(typ, "isca_")
		h.At = at.UTC().Format(time.RFC3339Nano)
		var d iscaDetail
		if json.Unmarshal([]byte(details), &d) == nil {
			h.Method, h.Route, h.Where = d.Method, d.Route, d.Where
		}
		hits = append(hits, h)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"hits": hits})
}

// handleLegacyConfig é a isca de leitura: um "arquivo de configuração esquecido" com a chave e o cupom.
// Ler o arquivo não abre caso (robôs leem tudo); usar o que está nele, sim.
func (s *Server) handleLegacyConfig(w http.ResponseWriter, r *http.Request) {
	key, coupon, acct := iscaValue(iscaChave), iscaValue(iscaCupom), iscaValue(iscaConta)
	if key == "" && coupon == "" && acct == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprintf(w, "// config antiga do backoffice (migrar para o cofre e apagar)\nwindow.__MG_LEGACY = {\n")
	if key != "" {
		fmt.Fprintf(w, "  internalApiKey: %q, // header X-Internal-Token\n", key)
	}
	if coupon != "" {
		fmt.Fprintf(w, "  staffCoupon: %q,\n", coupon)
	}
	if acct != "" {
		fmt.Fprintf(w, "  qaAccount: %q,\n", acct)
	}
	fmt.Fprintf(w, "};\n")
}

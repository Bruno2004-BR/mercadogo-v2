package main

// Conta invadida que vira pedido (v3 feature 2, 25/11/2026).
//
// O antifraude do pagamento olha o pedido; o SOC olha o ataque. Aqui os dois viram uma história só:
// no fim de cada checkout a loja confere se o pedido fecha uma cadeia de tomada de conta e, se fecha,
// grava a cadeia (uma por pedido) para o painel abrir um caso único com os passos em ordem.
//
// Regra (tudo na janela de 60 min antes do pedido):
//   1. Obrigatório: entrada com sucesso nesta conta a partir de um IP que ela não usou nos 30 dias
//      anteriores a essa entrada. Conta sem nenhuma entrada anterior não conta (é cliente novo).
//   2. Pelo menos um sinal de ataque:
//      - 3 ou mais falhas de login nesta conta nos 60 min antes da entrada nova;
//      - troca de e-mail, telefone ou endereço depois da entrada nova;
//      - o antifraude do pagamento marcou o pedido para revisão ou bloqueio.
//   3. O pedido (aprovado → CRITICAL; barrado ou recusado → HIGH).

import (
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	fraudChainWindow      = 60 * time.Minute
	fraudChainNewIPLookup = 30 * 24 * time.Hour
	fraudChainMinFailures = 3
)

// FraudChainStep é um passo da história, na ordem em que aconteceu.
type FraudChainStep struct {
	At     string `json:"at"`
	Kind   string `json:"kind"` // falhas_login | entrada_ip_novo | dados_trocados | pedido
	Detail string `json:"detail"`
	Client string `json:"client,omitempty"`
	Count  int    `json:"count,omitempty"`
}

// FraudChain é o item lido pelo painel em /api/v1/internal/fraud-chains.
type FraudChain struct {
	ID          int64            `json:"id"`
	UserID      string           `json:"user_id"`
	OrderID     int              `json:"order_id"`
	OrderTotal  float64          `json:"order_total"`
	OrderStatus string           `json:"order_status"`
	Severity    string           `json:"severity"`
	Signals     []string         `json:"signals"`
	Steps       []FraudChainStep `json:"steps"`
	CreatedAt   string           `json:"created_at"`
}

func setupFraudChains(db *sql.DB) error {
	_, err := db.Exec(`CREATE TABLE IF NOT EXISTS fraud_chains (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		order_id INTEGER NOT NULL UNIQUE,
		user_id TEXT NOT NULL,
		payload TEXT NOT NULL,
		created_at DATETIME NOT NULL
	)`)
	return err
}

// chainTime: horário sempre em UTC. O driver grava time.Time como texto do Go ("... +0000 UTC"), e a
// comparação no SQLite é de texto; com tudo em UTC (o contêiner roda em UTC) a ordem bate.
func chainTime(t time.Time) time.Time { return t.UTC() }

// recordProfileChange grava, de forma síncrona, quais dados de contato mudaram (sem os valores).
func (s *Server) recordProfileChange(r *http.Request, userID string, fields []string) {
	if len(fields) == 0 {
		return
	}
	if _, err := s.db.Exec(
		"INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
		"profile_changed", userID, getClientIP(r), "Dados trocados: "+strings.Join(fields, ", "), "INFO", chainTime(time.Now()),
	); err != nil {
		log.Printf("Aviso: troca de dados não registrada: %v", err)
	}
}

// checkFraudChain roda depois do commit do pedido. Erro aqui nunca derruba o checkout.
func (s *Server) checkFraudChain(userID, clientIP string, orderID int, total float64, status string, fraudDecision string, now time.Time) {
	chain, ok := s.buildFraudChain(userID, clientIP, orderID, total, status, fraudDecision, now)
	if !ok {
		return
	}
	payload, _ := json.Marshal(chain)
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO fraud_chains (order_id, user_id, payload, created_at) VALUES (?, ?, ?, ?)`,
		orderID, userID, string(payload), chainTime(now)); err != nil {
		log.Printf("ERRO: cadeia de conta invadida no pedido #%d não registrada: %v", orderID, err)
		return
	}
	log.Printf("ALERTA: conta invadida com pedido #%d (%s)", orderID, strings.Join(chain.Signals, ", "))
}

func (s *Server) buildFraudChain(userID, clientIP string, orderID int, total float64, status, fraudDecision string, now time.Time) (FraudChain, bool) {
	if userID == "" || clientIP == "" {
		return FraudChain{}, false
	}
	since := now.Add(-fraudChainWindow)
	// 1. Entrada nova: a entrada com sucesso mais recente deste IP na janela.
	var loginAt time.Time
	err := s.db.QueryRow(`SELECT created_at FROM security_events WHERE event_type='login_success' AND user_id=? AND ip_address=?
		AND created_at >= ? AND created_at <= ? ORDER BY created_at DESC LIMIT 1`, userID, clientIP, chainTime(since), chainTime(now)).Scan(&loginAt)
	if err != nil {
		return FraudChain{}, false
	}
	loginAt = loginAt.UTC()
	if loginAt.IsZero() {
		return FraudChain{}, false
	}
	var priorAny, priorSameIP int
	_ = s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN ip_address=? THEN 1 ELSE 0 END),0) FROM security_events
		WHERE event_type='login_success' AND user_id=? AND created_at >= ? AND created_at < ?`,
		clientIP, userID, chainTime(loginAt.Add(-fraudChainNewIPLookup)), chainTime(loginAt)).Scan(&priorAny, &priorSameIP)
	if priorAny == 0 || priorSameIP > 0 {
		return FraudChain{}, false
	}

	chain := FraudChain{UserID: userID, OrderID: orderID, OrderTotal: total, OrderStatus: status, CreatedAt: now.UTC().Format(time.RFC3339Nano)}

	// 2a. Falhas antes da entrada.
	var fails int
	from, to := chainTime(loginAt.Add(-fraudChainWindow)), chainTime(loginAt)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM security_events WHERE event_type='login_failed' AND user_id=?
		AND created_at >= ? AND created_at <= ?`, userID, from, to).Scan(&fails)
	if fails >= fraudChainMinFailures {
		var firstFail time.Time
		_ = s.db.QueryRow(`SELECT created_at FROM security_events WHERE event_type='login_failed' AND user_id=?
		AND created_at >= ? AND created_at <= ? ORDER BY created_at LIMIT 1`, userID, from, to).Scan(&firstFail)
		chain.Signals = append(chain.Signals, "falhas_login")
		chain.Steps = append(chain.Steps, FraudChainStep{At: firstFail.UTC().Format(time.RFC3339Nano), Kind: "falhas_login",
			Detail: fmt.Sprintf("%d tentativas de senha erradas nesta conta", fails), Count: fails})
	}
	chain.Steps = append(chain.Steps, FraudChainStep{At: loginAt.Format(time.RFC3339Nano), Kind: "entrada_ip_novo",
		Detail: fmt.Sprintf("entrada com sucesso de um endereço que a conta não usava (%s em 30 dias, nenhuma dele)", plural(priorAny, "entrada anterior", "entradas anteriores")), Client: clientIP})

	// 2b. Dados trocados depois da entrada.
	rows, err := s.db.Query(`SELECT created_at, details, ip_address FROM security_events WHERE event_type='profile_changed' AND user_id=?
		AND created_at >= ? AND created_at <= ? ORDER BY created_at`, userID, chainTime(loginAt), chainTime(now))
	if err == nil {
		changed := false
		for rows.Next() {
			var at time.Time
			var details, ip string
			if rows.Scan(&at, &details, &ip) == nil {
				changed = true
				chain.Steps = append(chain.Steps, FraudChainStep{At: at.UTC().Format(time.RFC3339Nano), Kind: "dados_trocados", Detail: details, Client: ip})
			}
		}
		rows.Close()
		if changed {
			chain.Signals = append(chain.Signals, "dados_trocados")
		}
	}

	// 2c. Antifraude do pagamento.
	if fraudDecision == "review" || fraudDecision == "block" {
		chain.Signals = append(chain.Signals, "antifraude_"+fraudDecision)
	}
	if len(chain.Signals) == 0 {
		return FraudChain{}, false
	}

	// 3. O pedido.
	detail := fmt.Sprintf("pedido #%d de R$ %.2f · %s", orderID, total, orderStatusLabel(status))
	if fraudDecision == "review" || fraudDecision == "block" {
		detail += " · antifraude: " + map[string]string{"review": "revisão", "block": "bloqueado"}[fraudDecision]
	}
	chain.Steps = append(chain.Steps, FraudChainStep{At: now.UTC().Format(time.RFC3339Nano), Kind: "pedido", Detail: detail, Client: clientIP})
	chain.Severity = "HIGH"
	if status == "completed" {
		chain.Severity = "CRITICAL"
	}
	return chain, true
}

// handleInternalFraudChains devolve as cadeias com id > after, em ordem crescente (cursor do painel).
func (s *Server) handleInternalFraudChains(w http.ResponseWriter, r *http.Request) {
	expectedKey := getEnvOrDefault("INTERNAL_API_KEY", "")
	providedKey := r.Header.Get("X-Internal-Token")
	if expectedKey == "" || subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Unauthorized", "message": "Token de serviço interno inválido ou não fornecido"})
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	rows, err := s.db.Query(`SELECT id, payload FROM fraud_chains WHERE id > ? ORDER BY id LIMIT 50`, after)
	if err != nil {
		http.Error(w, "Erro no banco", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	out := []FraudChain{}
	for rows.Next() {
		var id int64
		var payload string
		if rows.Scan(&id, &payload) != nil {
			continue
		}
		var c FraudChain
		if json.Unmarshal([]byte(payload), &c) != nil {
			continue
		}
		c.ID = id
		out = append(out, c)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"chains": out})
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// orderStatusLabel: o passo do pedido é lido por gente no caso; status em português.
func orderStatusLabel(status string) string {
	switch status {
	case "completed":
		return "aprovado"
	case "failed":
		return "pagamento recusado"
	case "fraud_blocked":
		return "barrado pelo antifraude"
	}
	return "erro no pagamento"
}

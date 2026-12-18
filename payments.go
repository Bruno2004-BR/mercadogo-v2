package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Pagamento e antifraude do laboratório.
//
// Regra de ouro (KRI PAY-02): o número completo do cartão (PAN) e o CVV nunca são gravados,
// logados nem devolvidos. Fica só a bandeira, os 4 últimos dígitos e uma impressão HMAC do
// número, que reconhece o mesmo cartão entre tentativas sem guardá-lo.
//
// Cada tentativa termina em uma de quatro saídas (PAY-01 separa recusa, fraude e falha
// técnica): approved, declined (recusa do emissor), fraud_blocked (antifraude) e error
// (falha técnica do processador).

const (
	PaymentPix    = "pix"
	PaymentCard   = "card"
	PaymentLegacy = "legacy" // clientes antigos sem forma de pagamento: sorteio de 80%

	ResultApproved     = "approved"
	ResultDeclined     = "declined"
	ResultFraudBlocked = "fraud_blocked"
	ResultError        = "error"
)

type CardInput struct {
	Number   string `json:"number"`
	Holder   string `json:"holder"`
	ExpMonth int    `json:"exp_month"`
	ExpYear  int    `json:"exp_year"`
	CVV      string `json:"cvv"`
}

type PaymentInput struct {
	Method string     `json:"method"`
	Card   *CardInput `json:"card,omitempty"`
}

// validatedCard é o que sobra do cartão depois da validação: nada sensível.
type validatedCard struct {
	pan         string // só em memória, durante a requisição
	Brand       string
	Last4       string
	Fingerprint string
	Holder      string
}

func onlyDigits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else if r != ' ' && r != '-' {
			return "" // qualquer outro caractere invalida
		}
	}
	return b.String()
}

func luhnValid(pan string) bool {
	if len(pan) < 13 || len(pan) > 19 {
		return false
	}
	sum, double := 0, false
	for i := len(pan) - 1; i >= 0; i-- {
		d := int(pan[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

func cardBrand(pan string) string {
	p := func(prefixes ...string) bool {
		for _, x := range prefixes {
			if strings.HasPrefix(pan, x) {
				return true
			}
		}
		return false
	}
	switch {
	case p("4011", "4312", "4389", "4514", "4576", "5041", "5066", "5067", "509", "6277", "6362", "6363", "650", "6516", "6550"):
		return "elo"
	case p("34", "37"):
		return "amex"
	case p("51", "52", "53", "54", "55") || (len(pan) >= 4 && pan[:4] >= "2221" && pan[:4] <= "2720"):
		return "mastercard"
	case p("4"):
		return "visa"
	}
	return "outra"
}

var (
	fingerprintKeyOnce sync.Once
	fingerprintKey     []byte
)

// cardFingerprint: HMAC do PAN com chave do servidor. Sem a chave, a impressão não revela
// o número; com a mesma chave, o mesmo cartão gera a mesma impressão.
func cardFingerprint(pan string) string {
	fingerprintKeyOnce.Do(func() {
		k := firstNonEmpty(os.Getenv("PAYMENT_FINGERPRINT_KEY"), os.Getenv("INTERNAL_API_KEY"))
		if k == "" {
			b := make([]byte, 32)
			_, _ = rand.Read(b)
			k = hex.EncodeToString(b)
			log.Println("Aviso: PAYMENT_FINGERPRINT_KEY ausente; impressões de cartão valem só até o restart.")
		}
		fingerprintKey = []byte("mercadogo-card-fp:" + k)
	})
	m := hmac.New(sha256.New, fingerprintKey)
	m.Write([]byte(pan))
	return hex.EncodeToString(m.Sum(nil))[:24]
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// validateCard confere formato, Luhn, validade e CVV. As mensagens nunca ecoam o número.
func validateCard(c *CardInput, now time.Time) (validatedCard, string) {
	if c == nil {
		return validatedCard{}, "Informe os dados do cartão."
	}
	pan := onlyDigits(c.Number)
	if !luhnValid(pan) {
		return validatedCard{}, "Número de cartão inválido."
	}
	holder := strings.Join(strings.Fields(c.Holder), " ")
	if len([]rune(holder)) < 3 || len([]rune(holder)) > 80 {
		return validatedCard{}, "Informe o nome impresso no cartão."
	}
	for _, r := range holder {
		if !unicode.IsLetter(r) && r != ' ' && r != '.' && r != '\'' && r != '-' {
			return validatedCard{}, "Nome do titular contém caracteres inválidos."
		}
	}
	if c.ExpMonth < 1 || c.ExpMonth > 12 || c.ExpYear < now.Year() || c.ExpYear > now.Year()+20 {
		return validatedCard{}, "Validade do cartão inválida."
	}
	// Vale até o último dia do mês de validade.
	if !now.Before(time.Date(c.ExpYear, time.Month(c.ExpMonth)+1, 1, 0, 0, 0, 0, time.UTC)) {
		return validatedCard{}, "Cartão vencido."
	}
	cvv := onlyDigits(c.CVV)
	want := 3
	if cardBrand(pan) == "amex" {
		want = 4
	}
	if len(cvv) != want || len(c.CVV) != want {
		return validatedCard{}, "Código de segurança inválido."
	}
	return validatedCard{pan: pan, Brand: cardBrand(pan), Last4: pan[len(pan)-4:], Fingerprint: cardFingerprint(pan), Holder: holder}, ""
}

// labAcquirer simula o emissor: no laboratório o FINAL do cartão decide o resultado (no
// estilo dos cartões de teste dos processadores reais). Pelo final, cada cliente simulado
// tem o próprio cartão, e o antifraude não confunde clientes comuns com contas laranja.
//
//	...0002 recusa · ...9995 sem saldo · ...0069 vencido · ...0019 roubado · ...0119 falha técnica
//	qualquer outro número válido é aprovado (ex.: 4111 1111 1111 1111)
func labAcquirer(pan string) (result, code string) {
	switch {
	case strings.HasSuffix(pan, "0119"):
		return ResultError, "processing_error"
	case strings.HasSuffix(pan, "0019"):
		return ResultDeclined, "stolen_card"
	case strings.HasSuffix(pan, "0069"):
		return ResultDeclined, "expired_card"
	case strings.HasSuffix(pan, "9995"):
		return ResultDeclined, "insufficient_funds"
	case strings.HasSuffix(pan, "0002"):
		return ResultDeclined, "generic_decline"
	}
	return ResultApproved, "approved"
}

// mensagens seguras ao cliente: dizem o próximo passo, não a regra que barrou.
var declineMessages = map[string]string{
	"generic_decline":    "Pagamento recusado pelo emissor do cartão. Tente outro cartão ou Pix.",
	"insufficient_funds": "Pagamento recusado pelo emissor do cartão. Tente outro cartão ou Pix.",
	"expired_card":       "Cartão recusado: verifique a validade ou use outro cartão.",
	"stolen_card":        "Pagamento recusado pelo emissor do cartão. Tente outro cartão ou Pix.",
	"fraud_suspected":    "Não foi possível autorizar este pagamento. Use outro meio de pagamento ou fale com o atendimento.",
	"processing_error":   "Falha temporária no processamento do pagamento. Nenhum valor foi cobrado; tente novamente em instantes.",
}

// ---------------------------------------------------------------- antifraude

type FraudRuleHit struct {
	Rule   string `json:"rule"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

type FraudDecision struct {
	Score    int            `json:"score"`
	Decision string         `json:"decision"` // approve | review | block
	Hits     []FraudRuleHit `json:"hits"`
}

const (
	FraudBlockAt  = 70
	FraudReviewAt = 40
)

// fraudSignals é o que a análise precisa saber do histórico, já consultado no banco.
type fraudSignals struct {
	RecentCardDeclines  int  // recusas de cartão da conta nos últimos 10 min (antes desta)
	DistinctCardsUser   int  // cartões diferentes usados pela conta em 24 h (incluindo este)
	DistinctUsersCard   int  // contas diferentes que usaram este cartão em 24 h (incluindo esta)
	CardReportedStolen  bool // este cartão já voltou como roubado
	CompletedOrders     int  // compras aprovadas da conta
	Total               float64
	HolderMatchesClient bool
	Method              string
}

// evaluateFraud aplica as regras e devolve score e decisão. Determinística e testável.
func evaluateFraud(s fraudSignals) FraudDecision {
	d := FraudDecision{Hits: []FraudRuleHit{}}
	add := func(rule string, pts int, detail string) {
		d.Hits = append(d.Hits, FraudRuleHit{rule, pts, detail})
		d.Score += pts
	}
	if s.Method == PaymentCard {
		if s.RecentCardDeclines >= 3 {
			add("card_testing", 100, fmt.Sprintf("%d recusas de cartão da conta em 10 min: padrão de teste de cartões", s.RecentCardDeclines))
		}
		if s.CardReportedStolen {
			add("stolen_card_reuse", 100, "cartão já devolvido como roubado pelo emissor")
		}
		if s.DistinctUsersCard >= 3 {
			add("shared_card", 50, fmt.Sprintf("mesmo cartão em %d contas em 24 h", s.DistinctUsersCard))
		}
		if s.DistinctCardsUser >= 3 {
			add("many_cards", 45, fmt.Sprintf("%d cartões diferentes na conta em 24 h", s.DistinctCardsUser))
		}
		if !s.HolderMatchesClient {
			add("holder_mismatch", 25, "titular do cartão diferente do cliente")
		}
	}
	if s.CompletedOrders == 0 && s.Total >= 1500 {
		add("first_order_high_value", 30, fmt.Sprintf("primeira compra de R$ %.2f", s.Total))
	}
	if d.Score > 100 {
		d.Score = 100
	}
	switch {
	case d.Score >= FraudBlockAt:
		d.Decision = "block"
	case d.Score >= FraudReviewAt:
		d.Decision = "review"
	default:
		d.Decision = "approve"
	}
	return d
}

func normalizeName(s string) []string {
	out := []string{}
	for _, f := range strings.Fields(strings.ToLower(s)) {
		f = strings.Trim(f, ".'-")
		if len([]rune(f)) >= 2 {
			out = append(out, f)
		}
	}
	return out
}

// holderMatches: basta o primeiro nome e um sobrenome do cliente aparecerem no cartão.
func holderMatches(holder, client string) bool {
	h, c := normalizeName(holder), normalizeName(client)
	if len(h) == 0 || len(c) == 0 {
		return false
	}
	set := map[string]bool{}
	for _, x := range h {
		set[x] = true
	}
	if !set[c[0]] {
		return false
	}
	if len(c) == 1 {
		return true
	}
	for _, x := range c[1:] {
		if set[x] {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- persistência

func setupPayments(db *sql.DB) error {
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS payment_attempts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		order_id INTEGER,
		user_id TEXT NOT NULL,
		method TEXT NOT NULL,
		brand TEXT NOT NULL DEFAULT '',
		last4 TEXT NOT NULL DEFAULT '',
		card_fp TEXT NOT NULL DEFAULT '',
		amount REAL NOT NULL,
		result TEXT NOT NULL,
		code TEXT NOT NULL DEFAULT '',
		fraud_score INTEGER NOT NULL DEFAULT 0,
		fraud_decision TEXT NOT NULL DEFAULT 'approve',
		fraud_rules TEXT NOT NULL DEFAULT '[]',
		source TEXT NOT NULL DEFAULT 'live',
		created_at DATETIME NOT NULL
	);
	CREATE INDEX IF NOT EXISTS payment_attempts_user_idx ON payment_attempts(user_id, created_at);
	CREATE INDEX IF NOT EXISTS payment_attempts_fp_idx ON payment_attempts(card_fp, created_at);`); err != nil {
		return err
	}
	for _, col := range []struct{ name, ddl string }{
		{"payment_method", "ALTER TABLE orders ADD COLUMN payment_method TEXT NOT NULL DEFAULT 'legacy'"},
		{"payment_code", "ALTER TABLE orders ADD COLUMN payment_code TEXT NOT NULL DEFAULT ''"},
	} {
		var n int
		if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('orders') WHERE name = ?", col.name).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.Exec(col.ddl); err != nil {
				return err
			}
		}
	}
	return nil
}

func sqliteTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") }

func (s *Server) loadFraudSignals(userID string, card *validatedCard, method string, total float64, now time.Time) fraudSignals {
	sig := fraudSignals{Method: method, Total: total, HolderMatchesClient: true}
	_ = s.db.QueryRow("SELECT COUNT(*) FROM orders WHERE user_id = ? AND status = 'completed'", userID).Scan(&sig.CompletedOrders)
	if card == nil {
		return sig
	}
	since10m, since24h := sqliteTime(now.Add(-10*time.Minute)), sqliteTime(now.Add(-24*time.Hour))
	_ = s.db.QueryRow("SELECT COUNT(*) FROM payment_attempts WHERE user_id = ? AND method = 'card' AND result IN ('declined','fraud_blocked') AND created_at >= ?", userID, since10m).Scan(&sig.RecentCardDeclines)
	_ = s.db.QueryRow("SELECT COUNT(DISTINCT card_fp) FROM (SELECT card_fp FROM payment_attempts WHERE user_id = ? AND method = 'card' AND created_at >= ? UNION SELECT ?)", userID, since24h, card.Fingerprint).Scan(&sig.DistinctCardsUser)
	_ = s.db.QueryRow("SELECT COUNT(DISTINCT user_id) FROM (SELECT user_id FROM payment_attempts WHERE card_fp = ? AND created_at >= ? UNION SELECT ?)", card.Fingerprint, since24h, userID).Scan(&sig.DistinctUsersCard)
	var stolen int
	_ = s.db.QueryRow("SELECT COUNT(*) FROM payment_attempts WHERE card_fp = ? AND code = 'stolen_card'", card.Fingerprint).Scan(&stolen)
	sig.CardReportedStolen = stolen > 0
	var name string
	if err := s.db.QueryRow("SELECT name FROM users WHERE id = ?", userID).Scan(&name); err == nil {
		sig.HolderMatchesClient = holderMatches(card.Holder, name)
	}
	return sig
}

func (s *Server) recordPaymentAttempt(orderID int, userID, method string, card *validatedCard, amount float64, result, code string, fraud FraudDecision, source string, now time.Time) {
	brand, last4, fp := "", "", ""
	if card != nil {
		brand, last4, fp = card.Brand, card.Last4, card.Fingerprint
	}
	rules, _ := json.Marshal(fraud.Hits)
	var order any
	if orderID > 0 {
		order = orderID
	}
	if _, err := s.db.Exec(`INSERT INTO payment_attempts(order_id,user_id,method,brand,last4,card_fp,amount,result,code,fraud_score,fraud_decision,fraud_rules,source,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		order, userID, method, brand, last4, fp, amount, result, code, fraud.Score, fraud.Decision, string(rules), source, sqliteTime(now)); err != nil {
		log.Printf("Falha ao registrar tentativa de pagamento: %v", err)
	}
	recordPaymentMetric(method, result, source)
	for _, h := range fraud.Hits {
		if fraud.Decision == "block" {
			recordFraudRuleMetric(h.Rule, source)
		}
	}
}

// ---------------------------------------------------------------- métricas

type paymentKey struct{ method, result, origin string }
type fraudKey struct{ rule, origin string }

var paymentMetrics = struct {
	mu       sync.Mutex
	attempts map[paymentKey]int64
	rules    map[fraudKey]int64
}{attempts: map[paymentKey]int64{}, rules: map[fraudKey]int64{}}

var fraudRules = []string{"card_testing", "stolen_card_reuse", "shared_card", "many_cards", "holder_mismatch", "first_order_high_value"}

func init() {
	// Séries pré-criadas em 0: increase() não enxerga uma série que já nasce com valor.
	for _, origin := range []string{originReal, originSimulation} {
		for _, m := range []string{PaymentPix, PaymentCard} {
			for _, r := range []string{ResultApproved, ResultDeclined, ResultFraudBlocked, ResultError} {
				paymentMetrics.attempts[paymentKey{m, r, origin}] = 0
			}
		}
		for _, rule := range fraudRules {
			paymentMetrics.rules[fraudKey{rule, origin}] = 0
		}
	}
}

func originOf(source string) string {
	if source == "simulation" {
		return originSimulation
	}
	return originReal
}

func recordPaymentMetric(method, result, source string) {
	paymentMetrics.mu.Lock()
	paymentMetrics.attempts[paymentKey{method, result, originOf(source)}]++
	paymentMetrics.mu.Unlock()
}

func recordFraudRuleMetric(rule, source string) {
	paymentMetrics.mu.Lock()
	paymentMetrics.rules[fraudKey{rule, originOf(source)}]++
	paymentMetrics.mu.Unlock()
}

func writePaymentMetrics(w interface{ Write([]byte) (int, error) }) {
	paymentMetrics.mu.Lock()
	defer paymentMetrics.mu.Unlock()
	fmt.Fprintln(w, "# HELP mercadogo_payment_attempts_total Payment attempts by method and outcome (approved, declined, fraud_blocked, error).")
	fmt.Fprintln(w, "# TYPE mercadogo_payment_attempts_total counter")
	keys := make([]paymentKey, 0, len(paymentMetrics.attempts))
	for k := range paymentMetrics.attempts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].method+keys[i].result+keys[i].origin < keys[j].method+keys[j].result+keys[j].origin
	})
	for _, k := range keys {
		fmt.Fprintf(w, "mercadogo_payment_attempts_total{method=%q,result=%q,origin=%q} %d\n", k.method, k.result, k.origin, paymentMetrics.attempts[k])
	}
	fmt.Fprintln(w, "# HELP mercadogo_fraud_blocks_total Payments blocked by the anti-fraud engine, per rule that fired.")
	fmt.Fprintln(w, "# TYPE mercadogo_fraud_blocks_total counter")
	rkeys := make([]fraudKey, 0, len(paymentMetrics.rules))
	for k := range paymentMetrics.rules {
		rkeys = append(rkeys, k)
	}
	sort.Slice(rkeys, func(i, j int) bool { return rkeys[i].rule+rkeys[i].origin < rkeys[j].rule+rkeys[j].origin })
	for _, k := range rkeys {
		fmt.Fprintf(w, "mercadogo_fraud_blocks_total{rule=%q,origin=%q} %d\n", k.rule, k.origin, paymentMetrics.rules[k])
	}
}

// resolvePayment interpreta a forma de pagamento pedida. Sem forma (cliente antigo), segue
// o comportamento legado para não quebrar integrações existentes.
func resolvePayment(in *PaymentInput, now time.Time) (string, *validatedCard, string) {
	if in == nil || strings.TrimSpace(in.Method) == "" {
		return PaymentLegacy, nil, ""
	}
	switch strings.ToLower(strings.TrimSpace(in.Method)) {
	case PaymentPix:
		if in.Card != nil {
			return "", nil, "Pix não usa dados de cartão."
		}
		return PaymentPix, nil, ""
	case PaymentCard:
		card, msg := validateCard(in.Card, now)
		if msg != "" {
			return "", nil, msg
		}
		return PaymentCard, &card, ""
	}
	return "", nil, "Forma de pagamento inválida: use pix ou card."
}

func orderStatusFor(result string) string {
	switch result {
	case ResultApproved:
		return "completed"
	case ResultDeclined:
		return "failed"
	case ResultFraudBlocked:
		return "fraud_blocked"
	}
	return "error"
}

func ruleNames(hits []FraudRuleHit) string {
	names := make([]string, 0, len(hits))
	for _, h := range hits {
		names = append(names, h.Rule)
	}
	return strings.Join(names, ",")
}

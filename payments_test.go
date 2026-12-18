package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// luhnFrom completa um prefixo com dígito verificador válido.
func luhnFrom(prefix string) string {
	for d := 0; d <= 9; d++ {
		if c := prefix + fmt.Sprint(d); luhnValid(c) {
			return c
		}
	}
	return ""
}

func payTestUser(t *testing.T, db *sql.DB, id, name string) {
	t.Helper()
	if _, err := db.Exec("INSERT INTO users (id, password, name, email) VALUES (?, 'x', ?, ?)", id, name, id+"@lab.test"); err != nil {
		t.Fatal(err)
	}
}

func payProduct(t *testing.T, db *sql.DB, price float64) int {
	t.Helper()
	res, err := db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Item pago', ?, 'Teste', 1000)", price)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return int(id)
}

type payResult struct {
	Code   int
	Body   map[string]any
	Status string
}

func payAs(s *Server, user string, productID int, price float64, payment string) payResult {
	s.mu.Lock()
	s.userCarts[user] = []Product{{ID: productID, Name: "Item pago", Price: price}}
	s.mu.Unlock()
	req := httptest.NewRequest("POST", "/checkout", strings.NewReader(`{"payment":`+payment+`}`))
	req.Header.Set("X-User-ID", user)
	w := httptest.NewRecorder()
	s.handleCheckout(w, req)
	out := payResult{Code: w.Code, Body: map[string]any{}}
	_ = json.Unmarshal(w.Body.Bytes(), &out.Body)
	out.Status, _ = out.Body["status"].(string)
	return out
}

func cardJSON(number, holder string) string {
	return fmt.Sprintf(`{"method":"card","card":{"number":%q,"holder":%q,"exp_month":12,"exp_year":%d,"cvv":"123"}}`, number, holder, time.Now().Year()+2)
}

func TestLuhnBrandAndValidationNeverEchoPAN(t *testing.T) {
	if !luhnValid("4111111111111111") || luhnValid("4111111111111112") || cardBrand("5500000000000004") != "mastercard" || cardBrand("378282246310005") != "amex" || cardBrand("6362970000457013") != "elo" {
		t.Fatal("Luhn ou bandeira incorretos")
	}
	now := time.Date(2026, 10, 9, 12, 0, 0, 0, time.UTC)
	cases := []CardInput{
		{Number: "4111111111111112", Holder: "Ana Souza", ExpMonth: 12, ExpYear: 2028, CVV: "123"},
		{Number: "4111111111111111", Holder: "Ana Souza", ExpMonth: 9, ExpYear: 2026, CVV: "123"}, // venceu no fim de setembro
		{Number: "378282246310005", Holder: "Ana Souza", ExpMonth: 12, ExpYear: 2028, CVV: "123"}, // amex exige 4 dígitos
		{Number: "4111111111111111", Holder: "<script>", ExpMonth: 12, ExpYear: 2028, CVV: "123"},
		{Number: "4111 1111 1111 111a", Holder: "Ana Souza", ExpMonth: 12, ExpYear: 2028, CVV: "123"},
	}
	for i, c := range cases {
		_, msg := validateCard(&c, now)
		if msg == "" || strings.ContainsAny(msg, "0123456789") {
			t.Errorf("caso %d: deveria recusar sem ecoar dígitos do cartão: %q", i, msg)
		}
	}
	ok, msg := validateCard(&CardInput{Number: "4111 1111 1111 1111", Holder: "Ana  Souza", ExpMonth: 10, ExpYear: 2026, CVV: "123"}, now)
	if msg != "" || ok.Last4 != "1111" || ok.Brand != "visa" || len(ok.Fingerprint) != 24 || strings.Contains(ok.Fingerprint, "4111") {
		t.Fatalf("cartão válido até o fim do mês corrente: %+v %q", ok, msg)
	}
	if _, _, msg := resolvePayment(&PaymentInput{Method: "pix", Card: &CardInput{Number: "4111111111111111"}}, now); msg == "" {
		t.Fatal("Pix não aceita dados de cartão")
	}
	if m, _, msg := resolvePayment(nil, now); m != PaymentLegacy || msg != "" {
		t.Fatal("sem forma de pagamento segue o legado")
	}
}

func TestEvaluateFraudThresholds(t *testing.T) {
	cases := []struct {
		name string
		s    fraudSignals
		want string
	}{
		{"cliente comum", fraudSignals{Method: PaymentCard, DistinctCardsUser: 1, DistinctUsersCard: 1, HolderMatchesClient: true, CompletedOrders: 2, Total: 200}, "approve"},
		{"titular diferente sozinho", fraudSignals{Method: PaymentCard, DistinctCardsUser: 1, DistinctUsersCard: 1, CompletedOrders: 2, Total: 200}, "approve"},
		{"teste de cartões", fraudSignals{Method: PaymentCard, RecentCardDeclines: 3, HolderMatchesClient: true, CompletedOrders: 5}, "block"},
		{"cartão roubado reaproveitado", fraudSignals{Method: PaymentCard, CardReportedStolen: true, HolderMatchesClient: true, CompletedOrders: 5}, "block"},
		{"conta laranja", fraudSignals{Method: PaymentCard, DistinctUsersCard: 3, CompletedOrders: 1}, "block"},
		{"muitos cartões, mesmo titular", fraudSignals{Method: PaymentCard, DistinctCardsUser: 3, HolderMatchesClient: true, CompletedOrders: 1}, "review"},
		{"primeira compra alta no Pix", fraudSignals{Method: PaymentPix, Total: 3000}, "approve"},
		{"primeira compra alta, muitos cartões", fraudSignals{Method: PaymentCard, DistinctCardsUser: 3, HolderMatchesClient: true, Total: 3000}, "block"},
	}
	for _, c := range cases {
		if got := evaluateFraud(c.s); got.Decision != c.want {
			t.Errorf("%s: %s (score %d, %+v), esperado %s", c.name, got.Decision, got.Score, got.Hits, c.want)
		}
	}
}

func TestHolderMatches(t *testing.T) {
	cases := map[[2]string]bool{
		{"ANA M SOUZA", "Ana Maria Souza"}: true,
		{"Ana Souza", "Ana"}:               true,
		{"Bruno Souza", "Ana Maria Souza"}: false,
		{"Ana Pereira", "Ana Maria Souza"}: false,
		{"", "Ana"}:                        false,
		{"Lucas Mobile", "lucas mobile"}:   true,
	}
	for in, want := range cases {
		if got := holderMatches(in[0], in[1]); got != want {
			t.Errorf("holderMatches(%q, %q) = %v", in[0], in[1], got)
		}
	}
}

func TestCheckoutOutcomesAndPANNeverPersisted(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	payTestUser(t, db, "ana", "Ana Souza")
	pid := payProduct(t, db, 120)

	ok := payAs(server, "ana", pid, 120, cardJSON("4111 1111 1111 1111", "ANA SOUZA"))
	if ok.Code != http.StatusCreated || ok.Status != "completed" {
		t.Fatalf("cartão de teste aprovado: %+v", ok)
	}
	if p, _ := ok.Body["payment"].(map[string]any); p["last4"] != "1111" || p["brand"] != "visa" {
		t.Fatalf("resposta mostra só bandeira e final: %+v", ok.Body)
	}
	dec := payAs(server, "ana", pid, 120, cardJSON("4000000000000002", "Ana Souza"))
	if dec.Code != http.StatusPaymentRequired || dec.Status != "failed" || dec.Body["code"] != "generic_decline" {
		t.Fatalf("recusa do emissor: %+v", dec)
	}
	stolen := payAs(server, "ana", pid, 120, cardJSON("4100000000000019", "Ana Souza"))
	if stolen.Body["code"] != "card_declined" {
		t.Fatalf("roubo não é revelado ao cliente: %+v", stolen.Body)
	}
	tech := payAs(server, "ana", pid, 120, cardJSON("4000000000000119", "Ana Souza"))
	if tech.Code != http.StatusBadGateway || tech.Status != "error" {
		t.Fatalf("falha técnica separada de recusa (PAY-01): %+v", tech)
	}
	pix := payAs(server, "ana", pid, 120, `{"method":"pix"}`)
	if pix.Code != http.StatusCreated {
		t.Fatalf("Pix aprovado: %+v", pix)
	}
	bad := payAs(server, "ana", pid, 120, `{"method":"boleto"}`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("forma de pagamento desconhecida: %+v", bad)
	}

	// PAY-02: nenhum número completo nem CVV em nenhuma tabela. Espera os eventos de segurança
	// (gravados de forma assíncrona) assentarem antes de varrer.
	for i, last := 0, -1; i < 50; i++ {
		var n int
		_ = db.QueryRow("SELECT COUNT(*) FROM security_events").Scan(&n)
		if n == last && n > 0 {
			break
		}
		last = n
		time.Sleep(30 * time.Millisecond)
	}
	for _, table := range []string{"payment_attempts", "orders", "security_events"} {
		rows, err := db.Query("SELECT * FROM " + table)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			_ = rows.Scan(ptrs...)
			for i, v := range vals {
				text := strings.ReplaceAll(fmt.Sprint(v), " ", "")
				if b, ok := v.([]byte); ok {
					text = string(b)
				}
				for _, pan := range []string{"4111111111111111", "4000000000000002", "4100000000000019", "4000000000000119"} {
					if strings.Contains(text, pan) {
						t.Fatalf("PAN completo persistido em %s.%s", table, cols[i])
					}
				}
			}
		}
		rows.Close()
	}
	var attempts, withLast4 int
	_ = db.QueryRow("SELECT COUNT(*), SUM(CASE WHEN last4<>'' THEN 1 ELSE 0 END) FROM payment_attempts").Scan(&attempts, &withLast4)
	if attempts != 5 || withLast4 != 4 {
		t.Fatalf("5 tentativas (4 de cartão com final), obteve %d / %d", attempts, withLast4)
	}
	// O cartão devolvido como roubado não passa mais, mesmo que o emissor aprovasse.
	reuse := payAs(server, "ana", pid, 120, cardJSON("4100000000000019", "Ana Souza"))
	if reuse.Status != "fraud_blocked" || reuse.Body["code"] != "fraud_suspected" {
		t.Fatalf("cartão roubado reaproveitado deve ser bloqueado pelo antifraude: %+v", reuse)
	}
}

func TestCardTestingAndSharedCardAreBlocked(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	pid := payProduct(t, db, 50)
	payTestUser(t, db, "bot", "Carlos Lima")
	before := func(rule string) int64 {
		paymentMetrics.mu.Lock()
		defer paymentMetrics.mu.Unlock()
		return paymentMetrics.rules[fraudKey{rule, originReal}]
	}
	startTesting := before("card_testing")
	for i := 0; i < 3; i++ {
		_ = payAs(server, "bot", pid, 50, cardJSON("4000000000000002", "Carlos Lima"))
	}
	hit := payAs(server, "bot", pid, 50, cardJSON(luhnFrom("411111111111123"), "Carlos Lima"))
	if hit.Status != "fraud_blocked" {
		t.Fatalf("depois de 3 recusas em 10 min o próximo cartão é bloqueado: %+v", hit)
	}
	var sev string
	for i := 0; i < 50 && sev == ""; i++ { // eventos de segurança são gravados de forma assíncrona
		_ = db.QueryRow("SELECT severity FROM security_events WHERE event_type='card_testing' ORDER BY id DESC LIMIT 1").Scan(&sev)
		if sev == "" {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if sev != "CRITICAL" || before("card_testing") != startTesting+1 {
		t.Fatalf("teste de cartões vira evento crítico e métrica: sev=%q", sev)
	}
	// Mesmo cartão em contas diferentes (contas laranja).
	shared := luhnFrom("455555555555123")
	for i, u := range []string{"l1", "l2", "l3"} {
		payTestUser(t, db, u, fmt.Sprintf("Pessoa %d Teste", i))
	}
	payTestUser(t, db, "dono", "Dono Do Cartao")
	_ = payAs(server, "dono", pid, 50, cardJSON(shared, "Dono Do Cartao"))
	_ = payAs(server, "l1", pid, 50, cardJSON(shared, "Dono Do Cartao"))
	third := payAs(server, "l2", pid, 50, cardJSON(shared, "Dono Do Cartao"))
	if third.Status != "fraud_blocked" {
		t.Fatalf("terceira conta com o mesmo cartão e titular diferente é bloqueada: %+v", third)
	}
	var rules string
	_ = db.QueryRow("SELECT fraud_rules FROM payment_attempts WHERE user_id='l2' ORDER BY id DESC LIMIT 1").Scan(&rules)
	if !strings.Contains(rules, "shared_card") || !strings.Contains(rules, "holder_mismatch") {
		t.Fatalf("regras registradas para auditoria: %s", rules)
	}
}

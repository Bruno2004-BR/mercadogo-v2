package main

// Testes de ataque permanentes da fatia 3 (Estab 03) — checkout, aprovação, ticket, GMV e receita em risco.
// Contrato: docs/contratos/estab-03-checkout-ticket-gmv.md (autor: Bigorna). QA: Caos.
//
// Escritos ANTES da implementação: ficam vermelhos até a Bigorna implementar.
// Conversam com GET /api/admin/metrics (handleGetAdminMetrics) pelo JSON público.
// Formato observado no handler em andamento (a Bigorna confirma ou ajusta; os ACs não mudam):
//   - indicadores contratuais em "indicators.<nome>": value, numerator, denominator,
//     sample_count, status, origin, goal_status, simulated.{count,completed_total,failed_total}.
//   - série diária em "daily[]": date (dia civil BRT), real_gmv, real_total, ticket, approval_rate,
//     checkout_failure_rate, real_revenue_at_risk, simulated.{...}.
//   - campos legados em "kpi.*" (gmv, average_order, order_approval_rate): não são o contrato;
//     os testes deles ficam separados (TestEstab03Legacy*), porque a UI ainda os usa de fallback.
//   - created_at é gravado em UTC (SQLite DATETIME sem fuso); simulados têm source != "live".

import (
	"database/sql"
	"encoding/json"
	"math"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type est03Leaf struct {
	path string
	val  any
}

// est03Leaves achata o JSON em pares (caminho em minúsculas, valor) para busca por nome de campo.
func est03Leaves(v any, prefix string, out *[]est03Leaf) {
	switch x := v.(type) {
	case map[string]any:
		for k, child := range x {
			p := strings.ToLower(k)
			if prefix != "" {
				p = prefix + "." + p
			}
			est03Leaves(child, p, out)
		}
	case []any:
		for _, child := range x {
			est03Leaves(child, prefix+"[]", out)
		}
	default:
		*out = append(*out, est03Leaf{path: prefix, val: v})
	}
}

// est03Metrics chama o handler administrativo como o dashboard faz e devolve código, corpo bruto e folhas.
func est03Metrics(t *testing.T, server *Server, period string) (int, string, []est03Leaf) {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/admin/metrics?period="+period, nil)
	req.Header.Set("X-User-ID", "admin")
	w := httptest.NewRecorder()
	server.handleGetAdminMetrics(w, req)
	raw := w.Body.String()
	if w.Code != 200 {
		return w.Code, raw, nil
	}
	var body any
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatalf("corpo de métricas não é JSON: %v", err)
	}
	var leaves []est03Leaf
	est03Leaves(body, "", &leaves)
	return w.Code, raw, leaves
}

// est03Num devolve os valores numéricos cujo caminho contém algum dos trechos (qualquer raiz).
func est03Num(leaves []est03Leaf, parts ...string) []float64 {
	var out []float64
	for _, l := range leaves {
		for _, p := range parts {
			if strings.Contains(l.path, p) {
				if f, ok := l.val.(float64); ok {
					out = append(out, f)
				}
				break
			}
		}
	}
	return out
}

// est03Ind devolve os valores numéricos dos indicadores contratuais ("indicators.*") cujo caminho contém algum trecho.
func est03Ind(leaves []est03Leaf, parts ...string) []float64 {
	var sub []est03Leaf
	for _, l := range leaves {
		if strings.HasPrefix(l.path, "indicators.") {
			sub = append(sub, l)
		}
	}
	return est03Num(sub, parts...)
}

// est03FindSeries procura a série diária ("daily" ou "timeline") em qualquer nível do JSON.
func est03FindSeries(v any) []any {
	switch x := v.(type) {
	case map[string]any:
		for _, key := range []string{"daily", "timeline"} {
			if arr, ok := x[key].([]any); ok {
				return arr
			}
		}
		for _, child := range x {
			if found := est03FindSeries(child); found != nil {
				return found
			}
		}
	case []any:
		for _, child := range x {
			if found := est03FindSeries(child); found != nil {
				return found
			}
		}
	}
	return nil
}

// est03Goal devolve o goal_status (texto) do primeiro indicador cujo caminho contém a parte.
func est03Goal(leaves []est03Leaf, part string) []string {
	var out []string
	for _, l := range leaves {
		if strings.HasPrefix(l.path, "indicators.") && strings.Contains(l.path, part) && strings.HasSuffix(l.path, ".goal_status") {
			if v, ok := l.val.(string); ok {
				out = append(out, v)
			}
		}
	}
	return out
}

func est03HasStr(vals []string, want string) bool {
	for _, v := range vals {
		if v == want {
			return true
		}
	}
	return false
}

func est03Has(vals []float64, want float64) bool {
	for _, v := range vals {
		if math.Abs(v-want) < 0.005 {
			return true
		}
	}
	return false
}

func est03Reset(t *testing.T, db *sql.DB) {
	t.Helper()
	if _, err := db.Exec(`DELETE FROM order_items`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM orders`); err != nil {
		t.Fatal(err)
	}
}

func est03Order(t *testing.T, db *sql.DB, user, status, source string, total float64, created string) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO orders (user_id, subtotal, discount, total, coupon_applied, status, source, created_at) VALUES (?, ?, 0, ?, '', ?, ?, ?)`, user, total, total, status, source, created)
	if err != nil {
		t.Fatal(err)
	}
}

// ---- AC1: janela sem pedidos é null/no_data; erro de leitura é unavailable ----

func TestEstab03AC1EmptyWindowIsNoDataNotZero(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est03Reset(t, db)

	code, raw, leaves := est03Metrics(t, server, "all")
	if code != 200 {
		t.Fatalf("janela vazia deve responder 200 com indicadores nulos, veio %d", code)
	}
	if !strings.Contains(raw, "no_data") {
		t.Fatal("janela sem pedidos sem status no_data")
	}
	for _, l := range leaves {
		if !strings.HasPrefix(l.path, "indicators.") || !strings.HasSuffix(l.path, ".value") {
			continue
		}
		if strings.Contains(l.path, "approval") || strings.Contains(l.path, "failure") || strings.Contains(l.path, "ticket") {
			if l.val != nil {
				t.Fatalf("janela sem pedidos retornou %s=%v; deve ser null (sem 0 de fallback)", l.path, l.val)
			}
		}
	}
}

func TestEstab03AC1ReadErrorIsUnavailable(t *testing.T) {
	db, server := setupTestDB(t)
	est03Reset(t, db)
	db.Close()
	code, raw, _ := est03Metrics(t, server, "all")
	if code == 200 && !strings.Contains(raw, "unavailable") {
		t.Fatalf("erro de leitura respondeu 200 sem indisponível: %s", raw)
	}
}

// ---- AC2: 20 pedidos reais provam numerador/denominador e limiar; 19 não julgam; ticket só com concluídos ----

func TestEstab03AC2ApprovalRateNumeratorDenominatorAndThreshold(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est03Reset(t, db)
	for i := 0; i < 19; i++ {
		est03Order(t, db, "cliente", "completed", "live", 10, "2026-10-19 12:00:00")
	}
	// Com 19 pedidos reais o denominador precisa ser 19 (a taxa não pode ser julgada: amostra < 20).
	_, _, leaves := est03Metrics(t, server, "all")
	if den := est03Ind(leaves, "approval", "denominator"); !est03Has(den, 19) {
		t.Fatalf("denominador da aprovação com 19 pedidos reais deve ser 19, veio %v", den)
	}
	if g := est03Goal(leaves, "approval"); !est03HasStr(g, "insufficient_sample") {
		t.Fatalf("com 19 pedidos reais a meta de aprovação não pode julgar (insufficient_sample), veio %v", g)
	}

	// 20 reais: 19 concluídos + 1 falho => aprovação 95%, falha 5%, denominador 20.
	est03Order(t, db, "cliente", "failed", "live", 10, "2026-10-19 12:00:00")
	_, _, leaves = est03Metrics(t, server, "all")
	if appr := est03Ind(leaves, "approval"); !est03Has(appr, 95) {
		t.Fatalf("aprovação com 19/20 deve ser 95, veio %v", appr)
	}
	if fail := est03Ind(leaves, "failure"); !est03Has(fail, 5) {
		t.Fatalf("falha com 1/20 deve ser 5, veio %v", fail)
	}
	if den := est03Ind(leaves, "denominator", "sample_count"); !est03Has(den, 20) {
		t.Fatalf("denominador com 20 pedidos reais deve ser 20, veio %v", den)
	}
	if g := est03Goal(leaves, "approval"); !est03HasStr(g, "met") {
		t.Fatalf("aprovação de exatos 95%% deve atingir a meta (met), veio %v", g)
	}
	if g := est03Goal(leaves, "failure"); !est03HasStr(g, "not_met") {
		t.Fatalf("falha de exatos 5%% não cumpre a meta estrita de <5%% (not_met), veio %v", g)
	}
}

func TestEstab03AC2TicketUsesOnlyRealCompletedOrders(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est03Reset(t, db)
	est03Order(t, db, "cliente", "completed", "live", 100, "2026-10-19 12:00:00")
	est03Order(t, db, "cliente", "completed", "live", 50, "2026-10-19 13:00:00")
	est03Order(t, db, "cliente", "failed", "live", 999, "2026-10-19 14:00:00")
	est03Order(t, db, "cliente", "completed", "simulation", 500, "2026-10-19 15:00:00")

	_, _, leaves := est03Metrics(t, server, "all")
	if ticket := est03Ind(leaves, "ticket"); !est03Has(ticket, 75) {
		t.Fatalf("ticket deve ser 150/2 = 75 (só concluídos reais), veio %v", ticket)
	}
	if g := est03Goal(leaves, "ticket"); !est03HasStr(g, "no_reference") {
		t.Fatalf("ticket sem baseline elegível deve ser sem referência, veio %v", g)
	}
}

// ---- AC3: simulados separados; GMV real e receita em risco sem simulação; failed não é perda ----

func TestEstab03AC3RealAndSimulatedSeparatedSameDay(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est03Reset(t, db)
	today := time.Now().Format("2006-01-02")
	est03Order(t, db, "cliente", "completed", "live", 100, today+" 12:00:00")
	est03Order(t, db, "cliente", "completed", "live", 50, today+" 13:00:00")
	est03Order(t, db, "cliente", "completed", "simulation", 500, today+" 14:00:00")
	est03Order(t, db, "cliente", "failed", "live", 999, today+" 15:00:00")
	est03Order(t, db, "cliente", "failed", "simulation", 300, today+" 16:00:00")

	_, _, leaves := est03Metrics(t, server, "all")
	gmv := est03Ind(leaves, "gmv")
	if !est03Has(gmv, 150) {
		t.Fatalf("GMV real deve ser 150 (sem simulado), veio %v", gmv)
	}
	if est03Has(gmv, 650) || est03Has(gmv, 800) {
		t.Fatal("GMV somou pedido simulado ao valor real")
	}
	if simul := est03Ind(leaves, "simulated"); !est03Has(simul, 500) {
		t.Fatalf("simulados devem aparecer separados com valor 500, veio %v", simul)
	}
	risk := est03Ind(leaves, "risk", "impact", "potential", "payment_failed")
	if !est03Has(risk, 999) {
		t.Fatalf("receita potencialmente em risco real deve ser 999, veio %v", risk)
	}
	if est03Has(risk, 1299) {
		t.Fatal("receita em risco somou falha simulada (1299)")
	}
	if loss := est03Ind(leaves, "loss", "perda", "realized", "contab"); est03Has(loss, 999) {
		t.Fatal("pedido failed virou perda contábil/realizada")
	}
}

// ---- AC4: série diária em dia BRT e reconciliada com o agregado ----

func TestEstab03AC4DailySeriesUsesBRTAndReconciles(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est03Reset(t, db)
	// 02:30 UTC de 19/10 = 23:30 BRT de 18/10: entra no dia 18.
	est03Order(t, db, "cliente", "completed", "live", 100, "2026-10-19 02:30:00")
	est03Order(t, db, "cliente", "completed", "live", 40, "2026-10-18 15:00:00")

	_, raw, leaves := est03Metrics(t, server, "all")
	var body any
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatal(err)
	}
	series := est03FindSeries(body)
	if series == nil {
		t.Fatal("sem série diária (daily/timeline) em nenhum nível do JSON")
	}
	var onBRTDay18, onBRTDay19, sum float64
	for _, item := range series {
		m, _ := item.(map[string]any)
		date, _ := m["date"].(string)
		total, _ := m["real_gmv"].(float64)
		sum += total
		switch date {
		case "2026-10-18":
			onBRTDay18 = total
		case "2026-10-19":
			onBRTDay19 = total
		}
	}
	if onBRTDay18 != 140 || onBRTDay19 != 0 {
		t.Fatalf("série em BRT deve ter real_gmv 140 em 18/10 e 0 em 19/10; veio 18=%v 19=%v", onBRTDay18, onBRTDay19)
	}
	if gmv := est03Ind(leaves, "gmv"); !est03Has(gmv, sum) {
		t.Fatalf("soma da série diária (%v) não reconcilia com o GMV real do indicador %v", sum, gmv)
	}
}

// ---- Legados: campos kpi.* usados pela UI como fallback não podem carregar 0 falso nem mistura simulada ----

func TestEstab03LegacyKPIEmptyWindowNoZeroFallback(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est03Reset(t, db)
	_, _, leaves := est03Metrics(t, server, "all")
	for _, l := range leaves {
		if strings.HasPrefix(l.path, "kpi.") && (strings.Contains(l.path, "approval") || strings.Contains(l.path, "average_order")) && l.val != nil {
			if f, ok := l.val.(float64); ok && f == 0 {
				t.Fatalf("janela vazia: %s=0 vira fallback visível na UI (public/dashboard-views.js:762-766)", l.path)
			}
		}
	}
}

func TestEstab03LegacyKPIGMVNotMixedWithSimulation(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est03Reset(t, db)
	est03Order(t, db, "cliente", "completed", "live", 100, "2026-10-19 12:00:00")
	est03Order(t, db, "cliente", "completed", "simulation", 500, "2026-10-19 13:00:00")
	_, _, leaves := est03Metrics(t, server, "all")
	if gmv := est03Num(leaves, "kpi.gmv"); est03Has(gmv, 600) {
		t.Fatal("kpi.gmv (usado como fallback pela UI) soma simulado ao real")
	}
}

// ---- RBAC: agregados apenas, sem dados pessoais de pedido ----

func TestEstab03NoPersonalOrderDataInMetrics(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est03Reset(t, db)
	est03Order(t, db, "cliente-pessoal-zz9", "completed", "live", 100, "2026-10-19 12:00:00")
	_, raw, _ := est03Metrics(t, server, "all")
	if strings.Contains(raw, "cliente-pessoal-zz9") {
		t.Fatal("métricas expuseram user_id de pedido (dado pessoal)")
	}
}

// ---- Correção MÉDIA da fatia 3: pedido com data ilegível não some em silêncio; aparece em orders_unreadable_date ----

func TestEstab03UnreadableOrderDateIsVisibleNotSilent(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	est03Reset(t, db)
	est03Order(t, db, "cliente", "completed", "live", 100, "2026-10-19 12:00:00")
	est03Order(t, db, "cliente", "completed", "live", 100, "data-ilegivel")
	_, raw, _ := est03Metrics(t, server, "all")
	var body struct {
		OrdersUnreadableDate int `json:"orders_unreadable_date"`
	}
	if err := json.Unmarshal([]byte(raw), &body); err != nil {
		t.Fatal(err)
	}
	if body.OrdersUnreadableDate != 1 {
		t.Fatalf("pedido com data ilegível deve ser contado em orders_unreadable_date=1, veio %d", body.OrdersUnreadableDate)
	}
}

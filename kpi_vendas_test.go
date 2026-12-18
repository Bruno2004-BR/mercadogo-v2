package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func fetchMetricsPeriod(t *testing.T, server *Server, period string) (ExecutiveMetricsResponse, []byte) {
	t.Helper()
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/admin/metrics?period="+period, nil)
	server.handleGetAdminMetrics(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	body := w.Body.Bytes()
	var resp ExecutiveMetricsResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	return resp, body
}

func insertTestOrder(t *testing.T, server *Server, status, source string, total, discount float64, at time.Time) {
	t.Helper()
	_, err := server.db.Exec("INSERT INTO orders (user_id, subtotal, discount, total, coupon_applied, status, source, created_at) VALUES ('c', ?, ?, ?, '', ?, ?, ?)",
		total+discount, discount, total, status, source, at.UTC().Format("2006-01-02 15:04:05"))
	if err != nil {
		t.Fatal(err)
	}
}

// TestKPIVendasComparison7days valida período de 7 dias com dados em ambas as janelas.
// Janela atual: dias [-6..0] BRT; Janela anterior: dias [-13..-7] BRT.
func TestKPIVendasComparison7days(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	loc := brtLocation()
	today := brtDayStart(time.Now(), loc)

	// Janela anterior (ex: há 10 dias civis atrás)
	// 2 pedidos concluídos (R$ 100 com desc 10, R$ 200 com desc 20 = GMV 300, Ticket 150, Descontos 30)
	// 1 pedido falho (R$ 50 = AtRisk 50)
	// Total: 3 pedidos. Aprovação: 2/3 (66.67%), Falha: 1/3 (33.33%)
	prevTime := today.AddDate(0, 0, -10).Add(12 * time.Hour)
	insertTestOrder(t, server, "completed", "live", 100, 10, prevTime)
	insertTestOrder(t, server, "completed", "live", 200, 20, prevTime)
	insertTestOrder(t, server, "failed", "live", 50, 0, prevTime)

	// Janela atual (ex: há 2 dias civis atrás)
	// 3 pedidos concluídos (R$ 150 com desc 15, R$ 150 com desc 15, R$ 300 com desc 30 = GMV 600, Ticket 200, Descontos 60)
	// 1 pedido falho (R$ 100 = AtRisk 100)
	// Total: 4 pedidos. Aprovação: 3/4 (75.0%), Falha: 1/4 (25.0%)
	curTime := today.AddDate(0, 0, -2).Add(12 * time.Hour)
	insertTestOrder(t, server, "completed", "live", 150, 15, curTime)
	insertTestOrder(t, server, "completed", "live", 150, 15, curTime)
	insertTestOrder(t, server, "completed", "live", 300, 30, curTime)
	insertTestOrder(t, server, "failed", "live", 100, 0, curTime)

	resp, _ := fetchMetricsPeriod(t, server, "7days")
	ind := resp.Indicators

	// 1. GMV: Atual 600, Anterior 300 -> Delta = +100.0%
	gmv := ind["gmv"]
	if gmv.Value == nil || *gmv.Value != 600 {
		t.Fatalf("gmv atual esperado 600, obteve %+v", gmv)
	}
	if gmv.Previous == nil || gmv.Previous.Value == nil || *gmv.Previous.Value != 300 || gmv.Previous.Status != "available" {
		t.Fatalf("gmv anterior esperado 300, obteve %+v", gmv.Previous)
	}
	if gmv.DeltaPct == nil || *gmv.DeltaPct != 100.0 {
		t.Fatalf("gmv delta esperado +100.0%%, obteve %v", gmv.DeltaPct)
	}
	if gmv.Previous.WindowStart == "" || gmv.Previous.WindowEnd == "" {
		t.Fatalf("janela anterior com timestamps vazios: %+v", gmv.Previous)
	}

	// 2. Ticket: Atual 200, Anterior 150 -> Delta = +33.33%
	ticket := ind["ticket"]
	if ticket.Value == nil || *ticket.Value != 200 {
		t.Fatalf("ticket atual esperado 200, obteve %+v", ticket)
	}
	if ticket.Previous == nil || ticket.Previous.Value == nil || *ticket.Previous.Value != 150 {
		t.Fatalf("ticket anterior esperado 150, obteve %+v", ticket.Previous)
	}
	if ticket.DeltaPct == nil || *ticket.DeltaPct != 33.33 {
		t.Fatalf("ticket delta esperado +33.33%%, obteve %v", ticket.DeltaPct)
	}

	// 3. Taxa de aprovação: Atual 75.0%, Anterior 66.67% (2/3) -> Delta = ((75 - 66.6666)/66.6666)*100 = 12.5%
	app := ind["order_approval"]
	if app.Value == nil || *app.Value != 75.0 {
		t.Fatalf("approval atual esperado 75.0, obteve %+v", app)
	}
	if app.Previous == nil || app.Previous.Value == nil || *app.Previous.Value < 66.6 || *app.Previous.Value > 66.7 {
		t.Fatalf("approval anterior esperado ~66.67, obteve %+v", app.Previous)
	}
	if app.DeltaPct == nil || *app.DeltaPct != 12.5 {
		t.Fatalf("approval delta esperado +12.5%%, obteve %v", app.DeltaPct)
	}

	// 4. Falha de checkout: Atual 25.0%, Anterior 33.33% (1/3) -> Delta = ((25 - 33.3333)/33.3333)*100 = -25.0%
	fail := ind["checkout_failure"]
	if fail.Value == nil || *fail.Value != 25.0 {
		t.Fatalf("failure atual esperado 25.0, obteve %+v", fail)
	}
	if fail.Previous == nil || fail.Previous.Value == nil || *fail.Previous.Value < 33.3 || *fail.Previous.Value > 33.4 {
		t.Fatalf("failure anterior esperado ~33.33, obteve %+v", fail.Previous)
	}
	if fail.DeltaPct == nil || *fail.DeltaPct != -25.0 {
		t.Fatalf("failure delta esperado -25.0%%, obteve %v", fail.DeltaPct)
	}

	// 5. Receita em risco: Atual 100, Anterior 50 -> Delta = +100.0%
	risk := ind["revenue_at_risk"]
	if risk.Value == nil || *risk.Value != 100 {
		t.Fatalf("risk atual esperado 100, obteve %+v", risk)
	}
	if risk.Previous == nil || risk.Previous.Value == nil || *risk.Previous.Value != 50 {
		t.Fatalf("risk anterior esperado 50, obteve %+v", risk.Previous)
	}
	if risk.DeltaPct == nil || *risk.DeltaPct != 100.0 {
		t.Fatalf("risk delta esperado +100.0%%, obteve %v", risk.DeltaPct)
	}

	// 6. Descontos: Atual 60, Anterior 30 -> Delta = +100.0%
	disc := ind["total_discounts"]
	if disc.Value == nil || *disc.Value != 60 {
		t.Fatalf("discounts atual esperado 60, obteve %+v", disc)
	}
	if disc.Previous == nil || disc.Previous.Value == nil || *disc.Previous.Value != 30 {
		t.Fatalf("discounts anterior esperado 30, obteve %+v", disc.Previous)
	}
	if disc.DeltaPct == nil || *disc.DeltaPct != 100.0 {
		t.Fatalf("discounts delta esperado +100.0%%, obteve %v", disc.DeltaPct)
	}
}

// TestKPIVendasPreviousZeroDeltaNull valida que previous.value == 0 resulta em delta_pct == null (nunca vira 0).
func TestKPIVendasPreviousZeroDeltaNull(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	loc := brtLocation()
	today := brtDayStart(time.Now(), loc)

	// Janela anterior: 1 pedido concluído sem falha (revenue_at_risk = 0)
	prevTime := today.AddDate(0, 0, -10).Add(12 * time.Hour)
	insertTestOrder(t, server, "completed", "live", 100, 0, prevTime)

	// Janela atual: 1 pedido falho de R$ 80 (revenue_at_risk = 80)
	curTime := today.AddDate(0, 0, -2).Add(12 * time.Hour)
	insertTestOrder(t, server, "failed", "live", 80, 0, curTime)

	resp, rawBody := fetchMetricsPeriod(t, server, "7days")
	risk := resp.Indicators["revenue_at_risk"]

	if risk.Value == nil || *risk.Value != 80 {
		t.Fatalf("risk atual esperado 80, obteve %+v", risk)
	}
	if risk.Previous == nil || risk.Previous.Value == nil || *risk.Previous.Value != 0 {
		t.Fatalf("risk anterior esperado 0, obteve %+v", risk.Previous)
	}
	if risk.DeltaPct != nil {
		t.Fatalf("delta_pct esperado null quando previous.value=0, obteve %v", *risk.DeltaPct)
	}

	// Confirma que no JSON bruto o campo delta_pct é literalmente null
	var raw map[string]any
	if err := json.Unmarshal(rawBody, &raw); err != nil {
		t.Fatal(err)
	}
	rawInd := raw["indicators"].(map[string]any)
	rawRisk := rawInd["revenue_at_risk"].(map[string]any)
	if val, ok := rawRisk["delta_pct"]; !ok || val != nil {
		t.Fatalf("esperava 'delta_pct': null no JSON, obteve %v", val)
	}
}

// TestKPIVendasNoSampleDeltaNull valida que sem amostra em qualquer um dos lados o delta_pct é null.
func TestKPIVendasNoSampleDeltaNull(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	loc := brtLocation()
	today := brtDayStart(time.Now(), loc)

	// Apenas dados na janela atual, nenhum dado na janela anterior
	curTime := today.AddDate(0, 0, -2).Add(12 * time.Hour)
	insertTestOrder(t, server, "completed", "live", 200, 0, curTime)

	resp, _ := fetchMetricsPeriod(t, server, "7days")
	gmv := resp.Indicators["gmv"]

	if gmv.Status != "available" || *gmv.Value != 200 {
		t.Fatalf("gmv atual esperado available/200, obteve %+v", gmv)
	}
	if gmv.Previous == nil || gmv.Previous.Status != "no_data" || gmv.Previous.Value != nil {
		t.Fatalf("gmv previous esperado no_data/null, obteve %+v", gmv.Previous)
	}
	if gmv.DeltaPct != nil {
		t.Fatalf("delta_pct esperado null quando sem amostra no anterior, obteve %v", *gmv.DeltaPct)
	}
}

// TestKPIVendasPeriodAllNoPrevious valida que em period=all os campos previous e delta_pct são ausentes.
func TestKPIVendasPeriodAllNoPrevious(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	insertTestOrder(t, server, "completed", "live", 100, 0, time.Now().Add(-2*time.Hour))

	resp, rawBody := fetchMetricsPeriod(t, server, "all")
	if resp.Indicators["gmv"].Previous != nil {
		t.Fatalf("esperava previous nil em period=all, obteve %+v", resp.Indicators["gmv"].Previous)
	}

	// Inspeciona JSON bruto para garantir ausência dos campos
	var raw map[string]any
	if err := json.Unmarshal(rawBody, &raw); err != nil {
		t.Fatal(err)
	}
	rawInd := raw["indicators"].(map[string]any)
	for _, k := range []string{"gmv", "ticket", "order_approval", "checkout_failure", "revenue_at_risk", "total_discounts"} {
		m := rawInd[k].(map[string]any)
		if _, ok := m["previous"]; ok {
			t.Errorf("campo 'previous' deve estar ausente em period=all para %s: %+v", k, m)
		}
		if _, ok := m["delta_pct"]; ok {
			t.Errorf("campo 'delta_pct' deve estar ausente em period=all para %s: %+v", k, m)
		}
	}
}

// TestKPIVendasRevenueAtRiskFollowsPeriod (Objetivo B) valida que revenue_at_risk no bloco indicators
// respeita o período selecionado e ignora pedidos simulados no valor real.
func TestKPIVendasRevenueAtRiskFollowsPeriod(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	loc := brtLocation()
	today := brtDayStart(time.Now(), loc)

	// Falha hoje (R$ 10)
	insertTestOrder(t, server, "failed", "live", 10, 0, today.Add(2*time.Hour))
	// Falha hoje simulada (R$ 999) - não deve entrar no valor real!
	insertTestOrder(t, server, "failed", "simulation", 999, 0, today.Add(3*time.Hour))

	// Falha há 5 dias (R$ 20)
	insertTestOrder(t, server, "failed", "live", 20, 0, today.AddDate(0, 0, -5).Add(2*time.Hour))

	// Falha há 20 dias (R$ 40)
	insertTestOrder(t, server, "failed", "live", 40, 0, today.AddDate(0, 0, -20).Add(2*time.Hour))

	// 1. period=today: deve somar apenas hoje real (10)
	rToday, _ := fetchMetricsPeriod(t, server, "today")
	if val := rToday.Indicators["revenue_at_risk"].Value; val == nil || *val != 10 {
		t.Fatalf("today: esperado revenue_at_risk=10, obteve %v", val)
	}
	if sim := rToday.Indicators["revenue_at_risk"].Simulated; sim == nil || sim.FailedTotal != 999 {
		t.Fatalf("today: simulado esperado 999, obteve %+v", sim)
	}

	// 2. period=7days: deve somar hoje + 5 dias (10 + 20 = 30)
	r7d, _ := fetchMetricsPeriod(t, server, "7days")
	if val := r7d.Indicators["revenue_at_risk"].Value; val == nil || *val != 30 {
		t.Fatalf("7days: esperado revenue_at_risk=30, obteve %v", val)
	}

	// 3. period=30days: deve somar hoje + 5 dias + 20 dias (10 + 20 + 40 = 70)
	r30d, _ := fetchMetricsPeriod(t, server, "30days")
	if val := r30d.Indicators["revenue_at_risk"].Value; val == nil || *val != 70 {
		t.Fatalf("30days: esperado revenue_at_risk=70, obteve %v", val)
	}

	// 4. period=all: deve somar tudo real (70) e sem previous
	rAll, _ := fetchMetricsPeriod(t, server, "all")
	if val := rAll.Indicators["revenue_at_risk"].Value; val == nil || *val != 70 {
		t.Fatalf("all: esperado revenue_at_risk=70, obteve %v", val)
	}
	if rAll.Indicators["revenue_at_risk"].Previous != nil {
		t.Fatalf("all: previous deve ser nil, obteve %+v", rAll.Indicators["revenue_at_risk"].Previous)
	}
}

// TestKPIVendasBaseline30days valida que o baseline de GMV e Ticket em period=30days
// reflete exatamente as bordas da janela anterior de 30 dias (mesmas de previous.window_start/window_end).
func TestKPIVendasBaseline30days(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()

	loc := brtLocation()
	today := brtDayStart(time.Now(), loc)
	curStart := today.AddDate(0, 0, -29)
	prevStart := curStart.AddDate(0, 0, -30)
	prevEnd := curStart

	expectedFrom := prevStart.Format("2006-01-02")
	expectedTo := prevEnd.AddDate(0, 0, -1).Format("2006-01-02")

	// Insere 20 pedidos na janela anterior para tornar o baseline elegível (minSampleForGoal = 20)
	for i := 0; i < 20; i++ {
		sampleTime := prevStart.Add(time.Duration(i+1) * 24 * time.Hour)
		insertTestOrder(t, server, "completed", "live", 100, 0, sampleTime)
	}

	// Insere pedidos na janela atual
	insertTestOrder(t, server, "completed", "live", 150, 0, today.Add(-2*time.Hour))

	resp, _ := fetchMetricsPeriod(t, server, "30days")
	gmv := resp.Indicators["gmv"]

	if gmv.Baseline == nil {
		t.Fatalf("gmv.baseline não deve ser nil")
	}
	if gmv.Baseline.From != expectedFrom {
		t.Errorf("baseline.From esperado %s, obteve %s", expectedFrom, gmv.Baseline.From)
	}
	if gmv.Baseline.To != expectedTo {
		t.Errorf("baseline.To esperado %s, obteve %s", expectedTo, gmv.Baseline.To)
	}
	if !gmv.Baseline.Eligible || gmv.Baseline.SampleCount != 20 {
		t.Errorf("baseline elegibilidade/sample_count inválidos: %+v", gmv.Baseline)
	}

	// Confirma que as bordas de baseline batem com previous.window_start e window_end
	if gmv.Previous == nil {
		t.Fatalf("gmv.previous não deve ser nil em 30days")
	}
	if gmv.Previous.WindowStart != prevStart.UTC().Format(time.RFC3339) {
		t.Errorf("previous.window_start esperado %s, obteve %s", prevStart.UTC().Format(time.RFC3339), gmv.Previous.WindowStart)
	}
	if gmv.Previous.WindowEnd != prevEnd.UTC().Format(time.RFC3339) {
		t.Errorf("previous.window_end esperado %s, obteve %s", prevEnd.UTC().Format(time.RFC3339), gmv.Previous.WindowEnd)
	}
}

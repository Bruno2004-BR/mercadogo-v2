package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func fetchMetrics(t *testing.T, server *Server) ExecutiveMetricsResponse {
	t.Helper()
	w := httptest.NewRecorder()
	server.handleGetAdminMetrics(w, httptest.NewRequest("GET", "/api/admin/metrics?period=7days", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	var resp ExecutiveMetricsResponse
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func insertOrder(t *testing.T, server *Server, status, source string, total float64, at time.Time) {
	t.Helper()
	_, err := server.db.Exec("INSERT INTO orders (user_id, subtotal, discount, total, coupon_applied, status, source, created_at) VALUES ('c', ?, 0, ?, '', ?, ?, ?)",
		total, total, status, source, at.UTC().Format("2006-01-02 15:04:05"))
	if err != nil {
		t.Fatal(err)
	}
}

func TestCheckoutIndicatorsNoData(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	ind := fetchMetrics(t, server).Indicators
	for _, k := range []string{"order_approval", "checkout_failure", "ticket", "gmv"} {
		if ind[k].Value != nil || ind[k].Status != "no_data" || ind[k].SampleCount != 0 || ind[k].Goal != "no_data" {
			t.Errorf("%s: esperava null/no_data, obteve %+v", k, ind[k])
		}
	}
}

func TestCheckoutIndicatorsThresholds(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	now := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < 19; i++ {
		insertOrder(t, server, "completed", "live", 100, now)
	}
	ind := fetchMetrics(t, server).Indicators
	if g := ind["order_approval"].Goal; g != "insufficient_sample" {
		t.Errorf("19 pedidos não julgam taxa, goal=%s", g)
	}
	insertOrder(t, server, "failed", "live", 50, now) // 20: 19 concluídos + 1 falho = 95% / 5%
	ind = fetchMetrics(t, server).Indicators
	a, f := ind["order_approval"], ind["checkout_failure"]
	if a.Denominator != 20 || a.Numerator != 19 || *a.Value != 95 || a.Goal != "met" {
		t.Errorf("aprovação: %+v", a)
	}
	if f.Numerator != 1 || *f.Value != 5 || f.Goal != "not_met" { // meta é <5%
		t.Errorf("falha: %+v", f)
	}
	if tk := ind["ticket"]; *tk.Value != 100 || tk.SampleCount != 19 || tk.Goal != "no_reference" {
		t.Errorf("ticket só de concluídos: %+v", tk)
	}
}

func TestCheckoutIndicatorsSimulatedSeparate(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	now := time.Now().UTC().Add(-time.Minute)
	insertOrder(t, server, "completed", "live", 100, now)
	insertOrder(t, server, "failed", "live", 40, now)
	insertOrder(t, server, "completed", "simulation", 900, now)
	insertOrder(t, server, "failed", "simulation", 700, now)
	ind := fetchMetrics(t, server).Indicators
	if g := ind["gmv"]; *g.Value != 100 || g.Origin != "mixed" || g.Simulated.CompletedTotal != 900 {
		t.Errorf("gmv: %+v", g)
	}
	if r := ind["revenue_at_risk"]; *r.Value != 40 || r.Simulated.FailedTotal != 700 {
		t.Errorf("receita em risco: %+v", r)
	}
}

func TestDailySeriesBRTBoundary(t *testing.T) {
	loc := brtLocation()
	// 02:59:59Z = 23:59:59 BRT do dia anterior; 03:00:00Z = 00:00:00 BRT.
	d := time.Now().In(loc).AddDate(0, 0, -1)
	before := time.Date(d.Year(), d.Month(), d.Day(), 23, 59, 59, 0, loc)
	after := before.Add(time.Second)
	pts := buildDaily([]orderSample{
		{Status: "completed", Total: 10, Real: true, At: before.UTC()},
		{Status: "failed", Total: 5, Real: true, At: after.UTC()},
		{Status: "completed", Total: 99, Real: false, At: after.UTC()},
	}, loc)
	if len(pts) != 2 || pts[0].RealCompleted != 1 || pts[1].RealFailed != 1 || pts[1].RealGMV != 0 || pts[1].Simulated.CompletedTotal != 99 {
		t.Fatalf("série: %+v", pts)
	}
	if pts[1].Ticket != nil || pts[0].Ticket == nil || *pts[0].Ticket != 10 {
		t.Errorf("ticket diário: %+v", pts)
	}
}

func TestDailyReconcilesWithAggregates(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	now := time.Now().UTC().Add(-time.Minute)
	for i := 0; i < 3; i++ {
		insertOrder(t, server, "completed", "live", 10, now.AddDate(0, 0, -i))
	}
	insertOrder(t, server, "failed", "live", 7, now)
	resp := fetchMetrics(t, server)
	var gmv float64
	var done int
	for _, p := range resp.Daily {
		gmv += p.RealGMV
		done += p.RealCompleted
	}
	if gmv != *resp.Indicators["gmv"].Value || done != resp.Indicators["gmv"].SampleCount {
		t.Errorf("série %v/%d != agregado %+v", gmv, done, resp.Indicators["gmv"])
	}
}

func TestCheckoutIndicatorsUnavailableOnReadError(t *testing.T) {
	db, server := setupTestDB(t)
	db.Close()
	if _, _, ok := server.loadOrderSamples(time.Now()); ok {
		t.Fatal("erro de leitura deveria sinalizar ok=false")
	}
	if u := unavailableIndicators(time.Now())["gmv"]; u.Status != "unavailable" || u.Value != nil {
		t.Errorf("%+v", u)
	}
}

func TestUnreadableCreatedAtIsCountedNotSilent(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	insertOrder(t, server, "completed", "live", 100, time.Now().Add(-time.Minute))
	if _, err := db.Exec("INSERT INTO orders (user_id, subtotal, discount, total, coupon_applied, status, source, created_at) VALUES ('c', 9, 0, 9, '', 'completed', 'live', 'ontem-à-tarde')"); err != nil {
		t.Fatal(err)
	}
	resp := fetchMetrics(t, server)
	if resp.OrdersUnreadableDate != 1 || resp.Indicators["gmv"].DiscardedCount != 1 || *resp.Indicators["gmv"].Value != 100 {
		t.Errorf("descartado deve ser contado: %d %+v", resp.OrdersUnreadableDate, resp.Indicators["gmv"])
	}
}

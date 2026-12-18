package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

var recoveryTestDBSeq atomic.Uint64

func setupIsolatedStoreDB(t *testing.T) (*sql.DB, *Server) {
	t.Helper()
	dsn := fmt.Sprintf("file:recovery-test-%d?mode=memory&cache=shared", recoveryTestDBSeq.Add(1))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if err := setupDatabase(db); err != nil {
		db.Close()
		t.Fatal(err)
	}
	return db, NewServer(db)
}

func insertRecoveryOrder(t *testing.T, s *Server, user, status, source string, at time.Time, products ...int) {
	t.Helper()
	res, err := s.db.Exec(`INSERT INTO orders (user_id, subtotal, discount, total, coupon_applied, status, source, created_at)
		VALUES (?, 20, 0, 20, '', ?, ?, ?)`, user, status, source, at.UTC().Format("2006-01-02 15:04:05"))
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}
	for _, product := range products {
		if _, err := s.db.Exec(`INSERT INTO order_items (order_id, product_id, product_name, unit_price) VALUES (?, ?, 'item', 10)`, id, product); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKRIFailedRecoveredMatchesLiveUserProductsAndWindow(t *testing.T) {
	for _, tc := range []struct {
		name      string
		user      string
		products  []int
		delay     time.Duration
		source    string
		recovered int
	}{
		{"mesmo produto em 10 min", "cliente", []int{11, 12}, 10 * time.Minute, "live", 1},
		{"produto diferente", "cliente", []int{11, 13}, 10 * time.Minute, "live", 0},
		{"quantidade diferente", "cliente", []int{11}, 10 * time.Minute, "live", 0},
		{"depois de 30 min", "cliente", []int{11, 12}, 31 * time.Minute, "live", 0},
		{"outro usuário", "outro", []int{11, 12}, 10 * time.Minute, "live", 0},
		{"anônimo", "", []int{11, 12}, 10 * time.Minute, "live", 0},
		{"compra simulada", "cliente", []int{11, 12}, 10 * time.Minute, "simulation", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, server := setupIsolatedStoreDB(t)
			defer db.Close()
			base := time.Now().UTC().Add(-time.Hour)
			failedUser := "cliente"
			if tc.name == "anônimo" {
				failedUser = ""
			}
			insertRecoveryOrder(t, server, failedUser, "failed", "live", base, 11, 12)
			insertRecoveryOrder(t, server, tc.user, "completed", tc.source, base.Add(tc.delay), tc.products...)
			resp := fetchMetrics(t, server)
			if resp.KRI.FailedRecovered != tc.recovered || resp.KRI.FailedUnrecovered != 1-tc.recovered || resp.KRI.RecoveryWindowMin != 30 {
				t.Fatalf("KRI recuperação: recuperada=%d não recuperada=%d janela=%d", resp.KRI.FailedRecovered, resp.KRI.FailedUnrecovered, resp.KRI.RecoveryWindowMin)
			}
			liveTotal := 2
			if tc.source != "live" {
				liveTotal = 1
			}
			wantRate := float64(1-tc.recovered) / float64(liveTotal) * 100
			if math.Abs(resp.KRI.PaymentFailureRateNet-wantRate) > 0.001 {
				t.Fatalf("taxa líquida: %v, esperado %v", resp.KRI.PaymentFailureRateNet, wantRate)
			}
			if resp.KPI.FailedOrders != 1 || resp.KRI.PaymentFailedValue != 20 {
				t.Fatalf("campos legados mudaram: failed_orders=%d failed_value=%v", resp.KPI.FailedOrders, resp.KRI.PaymentFailedValue)
			}
		})
	}
}

func TestKRIFailedRecoveredWindowBoundaryAndSimulationIsolation(t *testing.T) {
	db, server := setupIsolatedStoreDB(t)
	defer db.Close()
	base := time.Now().UTC().Add(-time.Hour)
	insertRecoveryOrder(t, server, "cliente", "failed", "live", base, 11)
	insertRecoveryOrder(t, server, "cliente", "completed", "live", base.Add(30*time.Minute), 11)
	insertRecoveryOrder(t, server, "cliente", "failed", "simulation", base, 11)
	resp := fetchMetrics(t, server)
	if resp.KRI.FailedRecovered != 1 || resp.KRI.FailedUnrecovered != 0 || resp.KRI.PaymentFailureRateNet != 0 || resp.KPI.FailedOrders != 2 || resp.KRI.PaymentFailedValue != 40 {
		t.Fatalf("janela inclusiva/live isolado/legado: recovered=%d unrecovered=%d net=%v legacy_failed=%d legacy_value=%v", resp.KRI.FailedRecovered, resp.KRI.FailedUnrecovered, resp.KRI.PaymentFailureRateNet, resp.KPI.FailedOrders, resp.KRI.PaymentFailedValue)
	}
}

func TestInternalMetricsRecoveryFieldsAreAdditivePercent(t *testing.T) {
	db, server := setupIsolatedStoreDB(t)
	defer db.Close()
	t.Setenv("INTERNAL_API_KEY", "qa-recovery-key")
	base := time.Now().UTC().Add(-time.Hour)
	insertRecoveryOrder(t, server, "cliente", "failed", "live", base, 11)
	insertRecoveryOrder(t, server, "cliente", "completed", "live", base.Add(10*time.Minute), 11)
	insertRecoveryOrder(t, server, "cliente", "failed", "live", base.Add(20*time.Minute), 12)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/internal/metrics", nil)
	req.Header.Set("X-Internal-Token", "qa-recovery-key")
	w := httptest.NewRecorder()
	server.handleInternalMetrics(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("métricas internas: %d %s", w.Code, w.Body.String())
	}
	var body struct {
		KPI map[string]any `json:"kpi"`
		KRI map[string]any `json:"kri"`
	}
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]float64{
		"failed_recovered": 1, "failed_unrecovered": 1, "recovery_window_min": 30,
		"payment_failure_rate_net": 100.0 / 3.0,
		"payment_failure_rate":     200.0 / 3.0, "payment_failed_value": 40,
	} {
		got, ok := body.KRI[key].(float64)
		if !ok || math.Abs(got-want) > 0.001 {
			t.Fatalf("kri.%s = %v; esperado %.3f", key, body.KRI[key], want)
		}
	}
	if body.KPI["failed_orders"] != float64(2) {
		t.Fatalf("failed_orders legado: %v", body.KPI["failed_orders"])
	}
}

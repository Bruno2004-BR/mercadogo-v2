package main

import (
	"database/sql"
	"math"
	"path/filepath"
	"testing"
	"time"
)

// Retenção: só linhas mais velhas que o corte saem (em vários lotes), as novas ficam, e os totais
// do período "all" continuam batendo com a tabela.
func TestPurgeHTTPMetricsKeepsRecentRowsAndTotals(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "ret.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := setupDatabase(db); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	old, recent := 2*httpMetricsRetentionBatch+123, 400
	tx, _ := db.Begin()
	st, _ := tx.Prepare(`INSERT INTO http_metrics (route, method, status_code, duration_ms, ip_address, created_at) VALUES ('/p','GET',?,?,'10.0.0.1',?)`)
	for i := 0; i < old; i++ {
		st.Exec(200+(i%10)/9*300, float64(i%50), now.AddDate(0, 0, -91).Add(-time.Duration(i)*time.Second).Format("2006-01-02 15:04:05"))
	}
	for i := 0; i < recent; i++ {
		st.Exec(200, float64(10+i%7), now.AddDate(0, 0, -89).Add(time.Duration(i)*time.Second).Format("2006-01-02 15:04:05"))
	}
	st.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	removed, err := purgeHTTPMetrics(db, now.AddDate(0, 0, -90), 0)
	if err != nil {
		t.Fatal(err)
	}
	if removed != int64(old) {
		t.Fatalf("removidas = %d, quer %d", removed, old)
	}
	var left, total, c5, wantC5 int
	var sum, wantSum float64
	db.QueryRow("SELECT COUNT(*), COALESCE(SUM(duration_ms),0), COALESCE(SUM(CASE WHEN status_code >= 500 THEN 1 ELSE 0 END),0) FROM http_metrics").Scan(&left, &wantSum, &wantC5)
	db.QueryRow("SELECT total, sum_ms, count_5xx FROM http_metrics_totals WHERE id = 1").Scan(&total, &sum, &c5)
	if left != recent || total != left || c5 != wantC5 || math.Abs(sum-wantSum) > 1e-6 {
		t.Fatalf("depois da retenção: restam %d (quer %d); totais=(%d, %.3f, %d) tabela=(%d, %.3f, %d)", left, recent, total, sum, c5, left, wantSum, wantC5)
	}
	if again, err := purgeHTTPMetrics(db, now.AddDate(0, 0, -90), 0); err != nil || again != 0 {
		t.Fatalf("segunda passada removeu %d (%v), quer 0", again, err)
	}
}

func TestHTTPMetricsRetentionDaysBounds(t *testing.T) {
	for env, want := range map[string]int{"": 90, "abc": 90, "29": 90, "30": 30, "365": 365, "3651": 90} {
		t.Setenv("HTTP_METRICS_RETENTION_DAYS", env)
		if got := httpMetricsRetentionDays(); got != want {
			t.Fatalf("HTTP_METRICS_RETENTION_DAYS=%q → %d, quer %d", env, got, want)
		}
	}
}

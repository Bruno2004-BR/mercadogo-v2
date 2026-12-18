package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// PERF-LOJA: os totais por gatilho batem com a agregação sobre a tabela inteira, inclusive num banco
// que já tinha linhas antes da migração (produção), depois de novas inserções e de remoções.
func TestHTTPMetricsTotalsMatchFullScan(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "totals.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// Banco "antigo": só a tabela, com linhas, sem totais nem gatilhos.
	if _, err := db.Exec(`CREATE TABLE http_metrics (id INTEGER PRIMARY KEY AUTOINCREMENT, route TEXT NOT NULL, method TEXT NOT NULL,
		status_code INTEGER NOT NULL, duration_ms REAL NOT NULL, ip_address TEXT NOT NULL, created_at DATETIME NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	insert := func(n, offset int) {
		for i := 0; i < n; i++ {
			code := 200
			if (i+offset)%9 == 0 {
				code = 502
			}
			if _, err := db.Exec(`INSERT INTO http_metrics (route, method, status_code, duration_ms, ip_address, created_at) VALUES ('/p','GET',?,?,'10.0.0.1',?)`,
				code, float64(i%97)+0.125*float64(i%8), time.Now().UTC().Add(-time.Duration(i)*time.Minute).Format("2006-01-02 15:04:05")); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(stage string) {
		t.Helper()
		var total, c5 int
		var sum float64
		if err := db.QueryRow("SELECT total, sum_ms, count_5xx FROM http_metrics_totals WHERE id = 1").Scan(&total, &sum, &c5); err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
		var wantTotal, wantC5 int
		var wantSum float64
		if err := db.QueryRow("SELECT COUNT(*), COALESCE(SUM(duration_ms), 0), COALESCE(SUM(CASE WHEN status_code >= 500 THEN 1 ELSE 0 END), 0) FROM http_metrics").Scan(&wantTotal, &wantSum, &wantC5); err != nil {
			t.Fatal(err)
		}
		if total != wantTotal || c5 != wantC5 || math.Abs(sum-wantSum) > 1e-6 {
			t.Fatalf("%s: totais=(%d, %.6f, %d) agregação=(%d, %.6f, %d)", stage, total, sum, c5, wantTotal, wantSum, wantC5)
		}
	}
	insert(500, 0)
	if err := setupDatabase(db); err != nil {
		t.Fatal(err)
	}
	check("semeadura de banco existente")
	if err := setupDatabase(db); err != nil { // reinício da loja: não semeia de novo nem duplica gatilho
		t.Fatal(err)
	}
	check("segunda subida")
	insert(300, 1)
	check("depois de inserir")
	if _, err := db.Exec("DELETE FROM http_metrics WHERE id % 5 = 0"); err != nil {
		t.Fatal(err)
	}
	check("depois de remover")

	// A latência média do período "all" na leitura da loja é a mesma do AVG sobre a tabela.
	var wantAvg float64
	_ = db.QueryRow("SELECT AVG(duration_ms) FROM http_metrics").Scan(&wantAvg)
	srv := NewServer(db)
	rec := httptest.NewRecorder()
	srv.handleGetAdminMetrics(rec, httptest.NewRequest(http.MethodGet, "/api/v1/admin/metrics?period=all", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var body struct {
		KRI struct {
			AvgLatencyMs float64 `json:"avg_latency_ms"`
			Error5xxRate float64 `json:"error_5xx_rate"`
		} `json:"kri"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if math.Abs(body.KRI.AvgLatencyMs-wantAvg) > 1e-9 {
		t.Fatalf("avg_latency_ms = %v, AVG da tabela = %v", body.KRI.AvgLatencyMs, wantAvg)
	}
	if body.KRI.Error5xxRate <= 0 {
		t.Fatalf("taxa de 5xx deveria refletir as linhas 502: %s", fmt.Sprint(body.KRI.Error5xxRate))
	}
}

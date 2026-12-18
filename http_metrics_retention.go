package main

import (
	"database/sql"
	"log"
	"os"
	"strconv"
	"time"
)

// Retenção de http_metrics (24/11). A tabela recebe uma linha por requisição e só crescia
// (milhões de linhas). Linhas mais velhas que HTTP_METRICS_RETENTION_DAYS (padrão 90; aceito de
// 30 a 3650) saem em lotes pequenos, para não segurar o banco. Os totais do período "all"
// (http_metrics_totals) acompanham pelo gatilho de DELETE: "all" passa a ser a janela retida.
const (
	httpMetricsRetentionDefaultDays = 90
	httpMetricsRetentionBatch       = 5000
)

func httpMetricsRetentionDays() int {
	if n, err := strconv.Atoi(os.Getenv("HTTP_METRICS_RETENTION_DAYS")); err == nil && n >= 30 && n <= 3650 {
		return n
	}
	return httpMetricsRetentionDefaultDays
}

// purgeHTTPMetrics apaga as linhas com created_at anterior a cutoff, em lotes. Devolve quantas saíram.
// created_at é gravado como texto "2006-01-02 15:04:05" no relógio do processo (telemetryMiddleware),
// então o corte usa o mesmo formato e o mesmo relógio.
func purgeHTTPMetrics(db *sql.DB, cutoff time.Time, pause time.Duration) (int64, error) {
	limit := cutoff.Format("2006-01-02 15:04:05")
	var removed int64
	for {
		res, err := db.Exec(`DELETE FROM http_metrics WHERE id IN (
			SELECT id FROM http_metrics WHERE created_at < ? ORDER BY created_at LIMIT ?)`, limit, httpMetricsRetentionBatch)
		if err != nil {
			return removed, err
		}
		n, _ := res.RowsAffected()
		removed += n
		if n < httpMetricsRetentionBatch {
			return removed, nil
		}
		if pause > 0 {
			time.Sleep(pause) // deixa as gravações das requisições passarem entre os lotes
		}
	}
}

// startHTTPMetricsRetention roda a retenção 2 minutos depois da subida e depois a cada 6 horas.
func (s *Server) startHTTPMetricsRetention() {
	keep := httpMetricsRetentionDays()
	go func() {
		timer := time.NewTimer(2 * time.Minute)
		defer timer.Stop()
		for range timer.C {
			removed, err := purgeHTTPMetrics(s.db, time.Now().AddDate(0, 0, -keep), 50*time.Millisecond)
			if err != nil {
				log.Printf("métricas HTTP: retenção falhou depois de remover %d linhas: %v", removed, err)
			} else if removed > 0 {
				log.Printf("métricas HTTP: %d linhas com mais de %d dias removidas", removed, keep)
			}
			timer.Reset(6 * time.Hour)
		}
	}()
}

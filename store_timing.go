package main

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// phaseTimer mede etapas seguidas de um handler e vira o cabeçalho Server-Timing
// (PERF-LOJA, 24/11): cada mark fecha a etapa que começou no mark anterior.
type phaseTimer struct {
	start, last time.Time
	parts       []string
}

func newPhaseTimer() *phaseTimer {
	now := time.Now()
	return &phaseTimer{start: now, last: now}
}

func (p *phaseTimer) mark(name string) {
	now := time.Now()
	p.parts = append(p.parts, fmt.Sprintf("%s;dur=%.1f", name, float64(now.Sub(p.last).Microseconds())/1000))
	p.last = now
}

func (p *phaseTimer) total() time.Duration { return time.Since(p.start) }

func (p *phaseTimer) header() string {
	return strings.Join(append(append([]string{}, p.parts...), fmt.Sprintf("total;dur=%.1f", float64(p.total().Microseconds())/1000)), ", ")
}

// setupHTTPMetricsTotals mantém COUNT, SUM(duration_ms) e a contagem de 5xx de http_metrics numa
// linha só, atualizada por gatilho em cada INSERT/DELETE (PERF-LOJA, 24/11). A média de todo o
// período era um AVG sobre a tabela inteira, que só cresce: ~355 ms por leitura em produção.
// A semeadura e os gatilhos nascem na mesma transação, então nenhuma linha fica de fora nem conta duas vezes.
func setupHTTPMetricsTotals(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'http_metrics_totals'").Scan(&exists); err != nil {
		return err
	}
	if exists == 0 {
		if _, err := tx.Exec(`
		CREATE TABLE http_metrics_totals (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			total INTEGER NOT NULL,
			sum_ms REAL NOT NULL,
			count_5xx INTEGER NOT NULL
		);
		INSERT INTO http_metrics_totals (id, total, sum_ms, count_5xx)
			SELECT 1, COUNT(*), COALESCE(SUM(duration_ms), 0), COALESCE(SUM(CASE WHEN status_code >= 500 THEN 1 ELSE 0 END), 0) FROM http_metrics;`); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`
	CREATE TRIGGER IF NOT EXISTS http_metrics_totals_ins AFTER INSERT ON http_metrics BEGIN
		UPDATE http_metrics_totals SET total = total + 1, sum_ms = sum_ms + NEW.duration_ms,
			count_5xx = count_5xx + (CASE WHEN NEW.status_code >= 500 THEN 1 ELSE 0 END) WHERE id = 1;
	END;
	CREATE TRIGGER IF NOT EXISTS http_metrics_totals_del AFTER DELETE ON http_metrics BEGIN
		UPDATE http_metrics_totals SET total = total - 1, sum_ms = sum_ms - OLD.duration_ms,
			count_5xx = count_5xx - (CASE WHEN OLD.status_code >= 500 THEN 1 ELSE 0 END) WHERE id = 1;
	END;`); err != nil {
		return err
	}
	return tx.Commit()
}

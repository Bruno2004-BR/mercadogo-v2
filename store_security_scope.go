package main

import "time"

// securityEventCounts: eventos de segurança por tipo desde o início da janela (todos, sem janela).
// Erro de leitura devolve o mapa vazio, como antes da extração (PERF-SEC).
func (s *Server) securityEventCounts(hasStart bool, startTimeStr string) map[string]int {
	counts := make(map[string]int)
	query := "SELECT event_type, COUNT(*) FROM security_events"
	args := []any{}
	if hasStart {
		query += " WHERE created_at >= ?"
		args = append(args, startTimeStr)
	}
	rows, err := s.db.Query(query+" GROUP BY event_type", args...)
	if err != nil {
		return counts
	}
	defer rows.Close()
	for rows.Next() {
		var evType string
		var count int
		if err := rows.Scan(&evType, &count); err == nil {
			counts[evType] = count
		}
	}
	return counts
}

// securityIndicatorsSince: indicadores de segurança por ator em janela móvel (fatia 4); erro de leitura =>
// indisponível, nunca zero.
func (s *Server) securityIndicatorsSince(startTime time.Time, hasStart bool) map[string]SecurityIndicator {
	indicators := unavailableSecurityIndicators(time.Now())
	since := startTime
	if !hasStart {
		since = time.Time{}
	}
	if evs, discarded, ok := s.loadSecurityEvents(since); ok {
		indicators = buildSecurityIndicators(evs, time.Now())
		for k, ind := range indicators {
			ind.DiscardedCount = discarded
			indicators[k] = ind
		}
	}
	return indicators
}

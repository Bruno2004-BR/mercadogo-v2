package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sort"
	"time"
)

// Fatia 4 da estabilização: força bruta, abuso de cupom e acesso não autorizado por ator, em janela móvel,
// a partir de security_events da loja. Atores aparecem pseudonimizados; sem amostra ou erro, value é null.

const (
	bruteWindow   = 10 * time.Minute
	couponWindow  = time.Hour
	accessWindow  = time.Hour
	bruteLimit    = 3  // investigar ao atingir 3
	couponLimit   = 3  // investigar acima de 3
	accessLimit   = 10 // meta ≤10
	maxActorsList = 5
)

type secEvent struct {
	ID   int64
	Type string
	User string
	IP   string
	At   time.Time
}

type ActorCount struct {
	Actor string `json:"actor"` // pseudonimizado: conta:/ip: + hash curto
	Count int    `json:"count"`
}

type SecurityIndicator struct {
	Value       *float64     `json:"value"`
	Threshold   float64      `json:"threshold"`
	Comparator  string       `json:"comparator"` // gte: investigar ao atingir; gt: acima; lte: meta máxima
	Triggered   bool         `json:"triggered"`
	Window      string       `json:"window"`
	ActorCount  int          `json:"actor_count"` // atores que atingiram o limiar
	SampleCount int          `json:"sample_count"`
	Status      string       `json:"status"` // available|partial|no_data|unavailable
	Source      string       `json:"source"`
	Coverage    string       `json:"coverage,omitempty"`
	ObservedAt  string       `json:"observed_at"`
	TopActors   []ActorCount `json:"actors"`
	// Eventos com created_at ilegível ficam fora da janela, mas visíveis aqui.
	DiscardedCount int `json:"discarded_count"`
}

func pseudonym(kind, value string) string {
	sum := sha256.Sum256([]byte(os.Getenv("ACTOR_PSEUDONYM_SALT") + "|" + kind + "|" + value))
	return kind + ":" + hex.EncodeToString(sum[:4])
}

// peakByKey devolve, por chave, o maior número de eventos em qualquer janela móvel [t, t+window).
func peakByKey(events []secEvent, window time.Duration, keys func(secEvent) []string) (peaks map[string]int, peakAt map[string]time.Time) {
	byKey := map[string][]time.Time{}
	for _, e := range events {
		for _, k := range keys(e) {
			byKey[k] = append(byKey[k], e.At)
		}
	}
	peaks, peakAt = map[string]int{}, map[string]time.Time{}
	for k, ts := range byKey {
		sort.Slice(ts, func(i, j int) bool { return ts[i].Before(ts[j]) })
		lo := 0
		for hi := range ts {
			for ts[hi].Sub(ts[lo]) >= window {
				lo++
			}
			if n := hi - lo + 1; n > peaks[k] {
				peaks[k], peakAt[k] = n, ts[hi]
			}
		}
	}
	return
}

func accountAndIPKeys(e secEvent) []string {
	var out []string
	if e.User != "" {
		out = append(out, pseudonym("conta", e.User))
	}
	if e.IP != "" {
		out = append(out, pseudonym("ip", e.IP))
	}
	return out
}

func ipKey(e secEvent) []string {
	if e.IP == "" {
		return nil
	}
	return []string{pseudonym("origem", e.IP)}
}

func buildSecurityIndicator(events []secEvent, types map[string]bool, window time.Duration, windowLabel string, threshold float64,
	comparator string, keys func(secEvent) []string, now time.Time) SecurityIndicator {
	seen := map[int64]bool{} // um evento conta uma vez, mesmo que venha repetido
	var sel []secEvent
	for _, e := range events {
		if types[e.Type] && !seen[e.ID] {
			seen[e.ID] = true
			sel = append(sel, e)
		}
	}
	ind := SecurityIndicator{Threshold: threshold, Comparator: comparator, Window: windowLabel, Source: "store.security_events",
		SampleCount: len(sel), Status: "available", ObservedAt: now.UTC().Format(time.RFC3339), TopActors: []ActorCount{}}
	if len(sel) == 0 {
		ind.Status = "no_data"
		return ind
	}
	peaks, at := peakByKey(sel, window, keys)
	var maxN int
	var maxAt time.Time
	for k, n := range peaks {
		if n > maxN {
			maxN, maxAt = n, at[k]
		}
		hit := n >= int(threshold)
		if comparator != "gte" {
			hit = float64(n) > threshold
		}
		if hit {
			ind.ActorCount++
		}
		ind.TopActors = append(ind.TopActors, ActorCount{Actor: k, Count: n})
	}
	sort.Slice(ind.TopActors, func(i, j int) bool {
		if ind.TopActors[i].Count != ind.TopActors[j].Count {
			return ind.TopActors[i].Count > ind.TopActors[j].Count
		}
		return ind.TopActors[i].Actor < ind.TopActors[j].Actor
	})
	if len(ind.TopActors) > maxActorsList {
		ind.TopActors = ind.TopActors[:maxActorsList]
	}
	v := float64(maxN)
	ind.Value = &v
	ind.ObservedAt = maxAt.UTC().Format(time.RFC3339)
	ind.Triggered = ind.ActorCount > 0
	if comparator == "lte" {
		ind.Triggered = v > threshold
	}
	return ind
}

func buildSecurityIndicators(events []secEvent, now time.Time) map[string]SecurityIndicator {
	brute := buildSecurityIndicator(events, map[string]bool{"login_failed": true}, bruteWindow, "10m móvel", bruteLimit, "gte", accountAndIPKeys, now)
	coupon := buildSecurityIndicator(events, map[string]bool{"coupon_invalid": true}, couponWindow, "1h móvel", couponLimit, "gt", accountAndIPKeys, now)
	access := buildSecurityIndicator(events, map[string]bool{"login_failed": true, "unauthorized_access": true}, accessWindow, "1h móvel", accessLimit, "lte", ipKey, now)
	if access.Status == "available" {
		// 401 fora do /login e a telemetria de rotas não entram aqui: cobertura comprovada é só a da loja.
		access.Status = "partial"
		access.Coverage = "loja: login_failed (401) e unauthorized_access (403) em security_events; fora: 401/403 de outras rotas, auditoria SSO do dashboard e Prometheus"
	}
	return map[string]SecurityIndicator{"brute_force": brute, "coupon_abuse": coupon, "unauthorized_access": access}
}

func unavailableSecurityIndicators(now time.Time) map[string]SecurityIndicator {
	mk := func(th float64, cmp, w string) SecurityIndicator {
		return SecurityIndicator{Threshold: th, Comparator: cmp, Window: w, Status: "unavailable", Source: "store.security_events",
			ObservedAt: now.UTC().Format(time.RFC3339), TopActors: []ActorCount{}}
	}
	return map[string]SecurityIndicator{"brute_force": mk(bruteLimit, "gte", "10m móvel"), "coupon_abuse": mk(couponLimit, "gt", "1h móvel"),
		"unauthorized_access": mk(accessLimit, "lte", "1h móvel")}
}

// loadSecurityEvents lê os eventos desde 'since' (zero = tudo); ok=false em erro de leitura. discarded conta datas ilegíveis.
func (s *Server) loadSecurityEvents(since time.Time) (events []secEvent, discarded int, ok bool) {
	q := "SELECT id, event_type, user_id, ip_address, created_at FROM security_events WHERE event_type IN ('login_failed','unauthorized_access','coupon_invalid')"
	var args []any
	if !since.IsZero() {
		q += " AND created_at >= ?"
		args = append(args, since.UTC().Format("2006-01-02 15:04:05"))
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, 0, false
	}
	defer rows.Close()
	for rows.Next() {
		var e secEvent
		var created string
		if err := rows.Scan(&e.ID, &e.Type, &e.User, &e.IP, &created); err != nil {
			return nil, 0, false
		}
		if e.At = parseSQLiteTime(created); e.At.IsZero() {
			discarded++
			continue
		}
		events = append(events, e)
	}
	return events, discarded, rows.Err() == nil
}

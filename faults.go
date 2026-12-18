package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

// Injeção de falha controlada para o cenário de lentidão da demonstração.
//
// Só existe com LAB_FAULTS_ENABLED=true, exige o token interno, aceita um atraso limitado e
// expira sozinha. Ela afeta apenas as etapas de compra que o INF-01 mede; health, /metrics e
// rotas internas continuam rápidas, para o monitoramento nunca ficar cego durante o exercício.
const (
	maxFaultLatency  = 5 * time.Second
	minFaultLatency  = 50 * time.Millisecond
	maxFaultDuration = 15 * time.Minute
	minFaultDuration = 10 * time.Second
)

type faultInjection struct {
	mu      sync.RWMutex
	latency time.Duration
	until   time.Time
}

// FaultStatus é o estado público da falha injetada (sem nada sensível).
type FaultStatus struct {
	Active    bool   `json:"active"`
	LatencyMS int64  `json:"latency_ms"`
	Until     string `json:"until,omitempty"`
}

var labFaults = &faultInjection{}

func faultsEnabled() bool { return os.Getenv("LAB_FAULTS_ENABLED") == "true" }

func (f *faultInjection) current(now time.Time) (time.Duration, time.Time, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.latency <= 0 || !now.Before(f.until) {
		return 0, time.Time{}, false
	}
	return f.latency, f.until, true
}

func (f *faultInjection) set(latency time.Duration, until time.Time) {
	f.mu.Lock()
	f.latency, f.until = latency, until
	f.mu.Unlock()
}

func (f *faultInjection) status(now time.Time) FaultStatus {
	latency, until, active := f.current(now)
	if !active {
		return FaultStatus{}
	}
	return FaultStatus{Active: true, LatencyMS: latency.Milliseconds(), Until: until.UTC().Format(time.RFC3339)}
}

// faultTarget lista as etapas de compra do INF-01 (e o GET /cart que a jornada usa).
func faultTarget(method, path string) bool {
	switch metricMethod(method) + " " + metricRoute(path) {
	case "GET /products", "POST /login", "POST /cart", "GET /cart", "POST /coupons/apply",
		"POST /checkout", "GET /orders", "GET /profile":
		return true
	}
	return false
}

func (s *Server) faultMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if latency, _, active := labFaults.current(time.Now()); active && faultTarget(r.Method, r.URL.Path) {
			timer := time.NewTimer(latency)
			select {
			case <-timer.C:
			case <-r.Context().Done():
				timer.Stop()
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func validInternalToken(r *http.Request) bool {
	expected := getEnvOrDefault("INTERNAL_API_KEY", "")
	provided := r.Header.Get("X-Internal-Token")
	return expected != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

type faultRequest struct {
	LatencyMS   int64 `json:"latency_ms"`
	DurationSec int64 `json:"duration_seconds"`
}

// POST /api/v1/internal/faults liga a lentidão; DELETE desliga antes do prazo.
func (s *Server) handleInternalFaults(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if !validInternalToken(r) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Token de serviço interno inválido ou não fornecido"})
		return
	}
	if !faultsEnabled() {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Injeção de falha desabilitada (LAB_FAULTS_ENABLED)"})
		return
	}
	now := time.Now()
	if r.Method == http.MethodDelete {
		labFaults.set(0, time.Time{})
		s.logSecurityEvent("fault_injection", "system:internal_api", getClientIP(r), "Lentidão injetada encerrada manualmente", "INFO")
		_ = json.NewEncoder(w).Encode(labFaults.status(now))
		return
	}
	var req faultRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "JSON inválido"})
		return
	}
	latency := time.Duration(req.LatencyMS) * time.Millisecond
	duration := time.Duration(req.DurationSec) * time.Second
	if latency < minFaultLatency || latency > maxFaultLatency || duration < minFaultDuration || duration > maxFaultDuration {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": fmt.Sprintf(
			"latency_ms entre %d e %d e duration_seconds entre %d e %d",
			minFaultLatency.Milliseconds(), maxFaultLatency.Milliseconds(),
			int64(minFaultDuration.Seconds()), int64(maxFaultDuration.Seconds()))})
		return
	}
	until := now.Add(duration)
	labFaults.set(latency, until)
	s.logSecurityEvent("fault_injection", "system:internal_api", getClientIP(r), fmt.Sprintf(
		"Simulação: lentidão de %d ms injetada nas etapas de compra até %s", latency.Milliseconds(),
		until.UTC().Format(time.RFC3339)), "WARNING")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(labFaults.status(now))
}

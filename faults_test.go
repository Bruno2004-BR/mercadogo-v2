package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func faultRequestTo(method, body, token string) *http.Request {
	req := httptest.NewRequest(method, "/api/v1/internal/faults", strings.NewReader(body))
	if token != "" {
		req.Header.Set("X-Internal-Token", token)
	}
	return req
}

func TestFaultInjectionGuards(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	t.Cleanup(func() { labFaults.set(0, time.Time{}) })
	t.Setenv("INTERNAL_API_KEY", "chave-interna-teste")
	mux := server.BuildMux()
	valid := `{"latency_ms":800,"duration_seconds":60}`

	call := func(req *http.Request) int {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w.Code
	}

	t.Setenv("LAB_FAULTS_ENABLED", "true")
	if code := call(faultRequestTo("POST", valid, "")); code != http.StatusUnauthorized {
		t.Fatalf("sem token esperava 401, obteve %d", code)
	}
	if code := call(faultRequestTo("POST", valid, "errada")); code != http.StatusUnauthorized {
		t.Fatalf("token errado esperava 401, obteve %d", code)
	}

	t.Setenv("LAB_FAULTS_ENABLED", "")
	if code := call(faultRequestTo("POST", valid, "chave-interna-teste")); code != http.StatusForbidden {
		t.Fatalf("desabilitada por padrão: esperava 403, obteve %d", code)
	}
	if _, _, active := labFaults.current(time.Now()); active {
		t.Fatal("falha não pode ficar ativa quando desabilitada")
	}

	t.Setenv("LAB_FAULTS_ENABLED", "true")
	for _, body := range []string{
		`{"latency_ms":10,"duration_seconds":60}`,    // abaixo do mínimo
		`{"latency_ms":9000,"duration_seconds":60}`,  // acima de 5 s
		`{"latency_ms":800,"duration_seconds":3600}`, // acima de 15 min
		`{"latency_ms":800,"duration_seconds":1}`,    // abaixo de 10 s
		`not json`,
	} {
		if code := call(faultRequestTo("POST", body, "chave-interna-teste")); code != http.StatusBadRequest {
			t.Errorf("corpo %s: esperava 400, obteve %d", body, code)
		}
	}

	if code := call(faultRequestTo("POST", valid, "chave-interna-teste")); code != http.StatusCreated {
		t.Fatalf("pedido válido esperava 201, obteve %d", code)
	}
	if latency, _, active := labFaults.current(time.Now()); !active || latency != 800*time.Millisecond {
		t.Fatalf("falha deveria estar ativa com 800 ms, obteve %v ativa=%v", latency, active)
	}
	// logSecurityEvent grava em goroutine: espera o registro aparecer.
	var events int
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		_ = db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event_type = 'fault_injection'").Scan(&events)
		if events > 0 {
			break
		}
	}
	if events != 1 {
		t.Fatalf("injeção precisa ficar registrada em security_events; eventos = %d", events)
	}

	if code := call(faultRequestTo("DELETE", "", "chave-interna-teste")); code != http.StatusOK {
		t.Fatalf("DELETE esperava 200, obteve %d", code)
	}
	if _, _, active := labFaults.current(time.Now()); active {
		t.Fatal("DELETE deveria desligar a falha")
	}
}

func TestFaultInjectionDelaysOnlyPurchaseSteps(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	t.Cleanup(func() { labFaults.set(0, time.Time{}) })
	labFaults.set(120*time.Millisecond, time.Now().Add(time.Minute))
	handler := server.faultMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	elapsed := func(method, path string) time.Duration {
		start := time.Now()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, path, nil))
		return time.Since(start)
	}
	if d := elapsed("GET", "/products"); d < 120*time.Millisecond {
		t.Fatalf("GET /products deveria atrasar 120 ms, levou %s", d)
	}
	if d := elapsed("POST", "/checkout"); d < 120*time.Millisecond {
		t.Fatalf("POST /checkout deveria atrasar 120 ms, levou %s", d)
	}
	for _, path := range []string{"/health", "/metrics", "/api/v1/internal/metrics", "/api/v1/internal/faults"} {
		if d := elapsed("GET", path); d > 50*time.Millisecond {
			t.Errorf("%s não pode atrasar (monitoramento e controle da falha), levou %s", path, d)
		}
	}
}

func TestFaultInjectionExpiresAndIsReported(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	t.Cleanup(func() { labFaults.set(0, time.Time{}) })
	now := time.Now()
	labFaults.set(500*time.Millisecond, now.Add(30*time.Second))
	if st := labFaults.status(now); !st.Active || st.LatencyMS != 500 || st.Until == "" {
		t.Fatalf("status ativo incorreto: %+v", st)
	}
	if st := labFaults.status(now.Add(31 * time.Second)); st.Active {
		t.Fatalf("falha deveria expirar sozinha: %+v", st)
	}

	w := httptest.NewRecorder()
	server.handlePrometheusMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	if !strings.Contains(w.Body.String(), "mercadogo_fault_injection_active 1") {
		t.Fatal("/metrics deveria expor a falha ativa")
	}
}

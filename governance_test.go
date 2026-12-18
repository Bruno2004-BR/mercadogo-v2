package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestGovernanceRegisterAndIncidentMetrics(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	if err := setupGovernance(db); err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second)
	detected := start.Add(time.Minute)
	_, err := db.Exec(`INSERT INTO governance_incidents
		(category,severity,status,started_at,detected_at,source,evidence)
		VALUES (?,?,?,?,?,?,?)`, "teste", "HIGH", "aberto",
		start.Format(time.RFC3339), detected.Format(time.RFC3339), "teste HTTP", "respostas 401")
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/admin/governance", nil)
	response := httptest.NewRecorder()
	server.handleGovernance(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("governance HTTP %d: %s", response.Code, response.Body.String())
	}
	var result governanceResponse
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if len(result.Assets) != 5 || len(result.Risks) != 5 || len(result.Actions) != 4 {
		t.Fatalf("seed duplicado ou incompleto: ativos=%d riscos=%d ações=%d", len(result.Assets), len(result.Risks), len(result.Actions))
	}
	if result.Summary.CriticalRisks != 3 || result.Summary.OpenIncidents != 1 || result.Summary.OverdueActions != 2 {
		t.Fatalf("resumo inesperado: %+v", result.Summary)
	}
	if result.Summary.MTTDSeconds == nil || *result.Summary.MTTDSeconds != 60 || result.Summary.MTTRSeconds != nil {
		t.Fatalf("MTTD/MTTR sem evidência correta: %+v", result.Summary)
	}
	if result.Risks[0].Source == "" || result.Risks[0].Evidence == "" {
		t.Fatal("risco sem proveniência")
	}
}

func TestSimulationRegistersIncidentOnlyAfterObservedFailures(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	loginStatus := http.StatusUnauthorized
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.WriteHeader(loginStatus)
		case "/coupons/apply":
			w.WriteHeader(http.StatusNotFound)
		case "/products":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":1,"name":"Item","price":10,"category":"X","stock":0}]`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mock.Close()
	t.Setenv("LAB_BASE_URL", mock.URL)
	request := httptest.NewRequest(http.MethodPost, "/api/admin/simulate", nil)
	request.Header.Set("X-User-ID", "admin")
	response := httptest.NewRecorder()
	server.handleSimulateTraffic(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("simulation HTTP %d: %s", response.Code, response.Body.String())
	}
	var result simulationResult
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.LoginFailures != 6 {
		t.Fatalf("falhas observadas=%d", result.LoginFailures)
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM governance_incidents WHERE source='simulação por requisições HTTP' AND status='aberto'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("incidentes observados=%d", count)
	}
	loginStatus = http.StatusInternalServerError
	response = httptest.NewRecorder()
	server.handleSimulateTraffic(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("segunda simulação HTTP %d", response.Code)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM governance_incidents WHERE source='simulação por requisições HTTP'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("sem 401 observados, incidente adicional indevido: %d", count)
	}
}

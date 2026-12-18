package main

// Testes de ataque permanentes da fatia 4 — força bruta, abuso de cupom e acesso não autorizado por ator.
// Contrato: docs/contratos/estab-04-seguranca-por-ator.md (autor: Bigorna). QA: Caos. Cobre AC1–AC4.
//
// Superfície: funções reais de security_indicators.go (buildSecurityIndicators, loadSecurityEvents,
// unavailableSecurityIndicators) e o handler GET /api/admin/metrics. Janela móvel testada com instantes
// fixos, sem relógio global. Limiares: 3 tentativas por conta/IP em 10 min (gte), cupom acima de 3 em 1 h (gt),
// acesso 401+403 por origem em 1 h com meta ≤10 (lte: 11 excede).

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var est04T0 = time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC)

func est04Ev(id int64, typ, user, ip string, at time.Time) secEvent {
	return secEvent{ID: id, Type: typ, User: user, IP: ip, At: at}
}

func est04Ind(evs []secEvent, name string) SecurityIndicator {
	return buildSecurityIndicators(evs, est04T0.Add(2*time.Hour))[name]
}

// ---- AC1: força bruta — três em 10 min disparam; dispersos ou fora da janela não ----

func TestEstab04AC1ThreeFailuresSameAccountTrigger(t *testing.T) {
	evs := []secEvent{
		est04Ev(1, "login_failed", "alvo", "", est04T0),
		est04Ev(2, "login_failed", "alvo", "", est04T0.Add(3*time.Minute)),
		est04Ev(3, "login_failed", "alvo", "", est04T0.Add(9*time.Minute)),
	}
	ind := est04Ind(evs, "brute_force")
	if ind.Value == nil || *ind.Value != 3 || !ind.Triggered {
		t.Fatalf("três 401 da mesma conta em 10 min devem disparar; value=%v triggered=%v", ind.Value, ind.Triggered)
	}
	if ind.ActorCount != 1 {
		t.Fatalf("actor_count = %d, esperado 1", ind.ActorCount)
	}
}

func TestEstab04AC1TwoOrDispersedDoNotTrigger(t *testing.T) {
	dispersed := []secEvent{
		est04Ev(1, "login_failed", "a", "", est04T0),
		est04Ev(2, "login_failed", "b", "", est04T0.Add(2*time.Minute)),
		est04Ev(3, "login_failed", "c", "", est04T0.Add(4*time.Minute)),
	}
	if ind := est04Ind(dispersed, "brute_force"); ind.Triggered {
		t.Fatalf("três atores diferentes não são força bruta por ator; value=%v", ind.Value)
	}
	two := dispersed[:2]
	if ind := est04Ind(two, "brute_force"); ind.Triggered {
		t.Fatal("duas tentativas não podem disparar força bruta")
	}
}

func TestEstab04AC1SlidingWindowRejectsSpreadAttempts(t *testing.T) {
	// Três da mesma conta em 11 min: nenhuma janela de 10 min contém as três.
	spread := []secEvent{
		est04Ev(1, "login_failed", "alvo", "", est04T0),
		est04Ev(2, "login_failed", "alvo", "", est04T0.Add(5*time.Minute)),
		est04Ev(3, "login_failed", "alvo", "", est04T0.Add(11*time.Minute)),
	}
	if ind := est04Ind(spread, "brute_force"); ind.Triggered || *ind.Value != 2 {
		t.Fatalf("janela móvel de 10 min: pico deve ser 2 e sem disparo; value=%v triggered=%v", *ind.Value, ind.Triggered)
	}
	// Exatamente 10 min entre t0 e t0+10: não cabem na mesma janela [t, t+10 min).
	edge := []secEvent{
		est04Ev(1, "login_failed", "alvo", "", est04T0),
		est04Ev(2, "login_failed", "alvo", "", est04T0.Add(10*time.Minute)),
	}
	if ind := est04Ind(edge, "brute_force"); *ind.Value != 1 {
		t.Fatalf("eventos a 10 min não podem somar na mesma janela; pico=%v", *ind.Value)
	}
}

func TestEstab04AC1IPDimensionTriggers(t *testing.T) {
	// Três contas diferentes do mesmo IP em 10 min disparam pela dimensão IP.
	evs := []secEvent{
		est04Ev(1, "login_failed", "x1", "198.51.100.9", est04T0),
		est04Ev(2, "login_failed", "x2", "198.51.100.9", est04T0.Add(time.Minute)),
		est04Ev(3, "login_failed", "x3", "198.51.100.9", est04T0.Add(2*time.Minute)),
	}
	if ind := est04Ind(evs, "brute_force"); !ind.Triggered {
		t.Fatal("três tentativas do mesmo IP em 10 min devem disparar pela dimensão IP")
	}
}

// ---- AC2: cupom inválido — quatro da mesma conta/IP em 1 h disparam; três não ----

func TestEstab04AC2FourCouponsTriggerThreeDoNot(t *testing.T) {
	four := []secEvent{
		est04Ev(1, "coupon_invalid", "cli", "", est04T0),
		est04Ev(2, "coupon_invalid", "cli", "", est04T0.Add(10*time.Minute)),
		est04Ev(3, "coupon_invalid", "cli", "", est04T0.Add(20*time.Minute)),
		est04Ev(4, "coupon_invalid", "cli", "", est04T0.Add(30*time.Minute)),
	}
	if ind := est04Ind(four, "coupon_abuse"); !ind.Triggered || *ind.Value != 4 {
		t.Fatalf("quatro cupons inválidos em 1 h devem disparar; value=%v triggered=%v", ind.Value, ind.Triggered)
	}
	if ind := est04Ind(four[:3], "coupon_abuse"); ind.Triggered {
		t.Fatal("três cupons inválidos não podem disparar (investigar acima de 3)")
	}
}

func TestEstab04AC2CouponWindowIsOneHourSliding(t *testing.T) {
	// Quatro em 65 min: nenhuma janela de 1 h contém as quatro.
	spread := []secEvent{
		est04Ev(1, "coupon_invalid", "cli", "", est04T0),
		est04Ev(2, "coupon_invalid", "cli", "", est04T0.Add(20*time.Minute)),
		est04Ev(3, "coupon_invalid", "cli", "", est04T0.Add(40*time.Minute)),
		est04Ev(4, "coupon_invalid", "cli", "", est04T0.Add(65*time.Minute)),
	}
	if ind := est04Ind(spread, "coupon_abuse"); ind.Triggered || *ind.Value != 3 {
		t.Fatalf("janela móvel de 1 h: pico deve ser 3 e sem disparo; value=%v triggered=%v", *ind.Value, ind.Triggered)
	}
}

// ---- AC3: 401+403 por origem em 1 h; meta ≤10 (11 excede); um evento conta uma vez ----

func est04Access(n int, ip string, start time.Time, step time.Duration) []secEvent {
	var out []secEvent
	for i := 0; i < n; i++ {
		typ := "login_failed"
		if i%2 == 1 {
			typ = "unauthorized_access"
		}
		out = append(out, est04Ev(int64(i+1), typ, "", ip, start.Add(time.Duration(i)*step)))
	}
	return out
}

func TestEstab04AC3TenDoesNotExceedElevenExceeds(t *testing.T) {
	ten := est04Access(10, "203.0.113.20", est04T0, time.Minute)
	if ind := est04Ind(ten, "unauthorized_access"); ind.Triggered || *ind.Value != 10 {
		t.Fatalf("10 eventos 401+403 na mesma origem não excedem a meta; value=%v triggered=%v", *ind.Value, ind.Triggered)
	}
	eleven := est04Access(11, "203.0.113.20", est04T0, time.Minute)
	if ind := est04Ind(eleven, "unauthorized_access"); !ind.Triggered || *ind.Value != 11 {
		t.Fatalf("11 eventos 401+403 na mesma origem devem exceder a meta; value=%v triggered=%v", *ind.Value, ind.Triggered)
	}
}

func TestEstab04AC3MixedStatusesCountTogether(t *testing.T) {
	// 6 login_failed (401) + 5 unauthorized_access (403) da mesma origem em 1 h = 11.
	evs := est04Access(11, "203.0.113.21", est04T0, time.Minute)
	if ind := est04Ind(evs, "unauthorized_access"); *ind.Value != 11 {
		t.Fatalf("401 e 403 da mesma origem devem somar; value=%v", *ind.Value)
	}
}

func TestEstab04AC3SameEventCountsOnce(t *testing.T) {
	evs := est04Access(10, "203.0.113.22", est04T0, time.Minute)
	// Mesmo evento repetido (mesmo ID) numa segunda fonte não pode virar o 11º.
	evs = append(evs, evs[0])
	if ind := est04Ind(evs, "unauthorized_access"); ind.Triggered || *ind.Value != 10 {
		t.Fatalf("evento repetido foi contado duas vezes; value=%v triggered=%v", *ind.Value, ind.Triggered)
	}
}

func TestEstab04AC3AccessWindowIsOneHourSliding(t *testing.T) {
	// 11 eventos espaçados de 15 min (2 h 30): nenhuma janela de 1 h contém mais de 4.
	spread := est04Access(11, "203.0.113.23", est04T0, 15*time.Minute)
	if ind := est04Ind(spread, "unauthorized_access"); ind.Triggered || *ind.Value != 4 {
		t.Fatalf("janela móvel de 1 h: pico deve ser 4; value=%v triggered=%v", *ind.Value, ind.Triggered)
	}
}

// ---- AC4: sem fonte ou sem amostra não vira zero de segurança; cobertura parcial é nomeada ----

func TestEstab04AC4NoSampleIsNullNotZero(t *testing.T) {
	ind := est04Ind(nil, "brute_force")
	if ind.Status != "no_data" || ind.Value != nil {
		t.Fatalf("sem eventos: status=%s value=%v; esperado no_data e null", ind.Status, ind.Value)
	}
}

func TestEstab04AC4AccessIsPartialWithNamedCoverage(t *testing.T) {
	evs := est04Access(3, "203.0.113.24", est04T0, time.Minute)
	ind := est04Ind(evs, "unauthorized_access")
	if ind.Status != "partial" {
		t.Fatalf("acesso 401+403 só da loja deve ser partial, veio %s", ind.Status)
	}
	if !strings.Contains(ind.Coverage, "loja") || !strings.Contains(ind.Coverage, "Prometheus") {
		t.Fatalf("cobertura parcial deve nomear o que fica de fora: %q", ind.Coverage)
	}
}

func TestEstab04AC4UnavailableIsNullForEveryIndicator(t *testing.T) {
	for name, ind := range unavailableSecurityIndicators(est04T0) {
		if ind.Status != "unavailable" || ind.Value != nil {
			t.Fatalf("%s indisponível deve ter value null e status unavailable; veio status=%s value=%v", name, ind.Status, ind.Value)
		}
	}
}

func TestEstab04AC4ReadErrorIsUnavailableNotZero(t *testing.T) {
	db, server := setupTestDB(t)
	db.Close()
	evs, _, ok := server.loadSecurityEvents(time.Time{})
	if ok || len(evs) != 0 {
		t.Fatalf("erro de leitura de security_events deve dar ok=false; ok=%v eventos=%d", ok, len(evs))
	}
}

func TestEstab04AC4UnreadableDateIsCountedNotSilentlyDropped(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM security_events`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES ('login_failed','alvo','203.0.113.30','x','WARNING','data-ilegivel')`); err != nil {
		t.Fatal(err)
	}
	evs, discarded, ok := server.loadSecurityEvents(time.Time{})
	if !ok || len(evs) != 0 || discarded != 1 {
		t.Fatalf("data ilegível deve sair da janela e ser contada; ok=%v eventos=%d descartados=%d", ok, len(evs), discarded)
	}
}

// ---- Privacidade e RBAC de dados: pseudônimo, sem conta nem IP em claro; rotas de segurança somente leitura ----

func TestEstab04ActorsArePseudonymisedNoRawAccountOrIP(t *testing.T) {
	evs := []secEvent{
		est04Ev(1, "login_failed", "cliente.secreto", "203.0.113.77", est04T0),
		est04Ev(2, "login_failed", "cliente.secreto", "203.0.113.77", est04T0.Add(time.Minute)),
		est04Ev(3, "login_failed", "cliente.secreto", "203.0.113.77", est04T0.Add(2*time.Minute)),
	}
	all := buildSecurityIndicators(evs, est04T0.Add(time.Hour))
	raw, _ := json.Marshal(all)
	for _, leak := range []string{"cliente.secreto", "203.0.113.77"} {
		if strings.Contains(string(raw), leak) {
			t.Fatalf("indicadores expuseram %q em claro", leak)
		}
	}
}

func TestEstab04PseudonymUsesSalt(t *testing.T) {
	t.Setenv("ACTOR_PSEUDONYM_SALT", "sal-a")
	a := pseudonym("ip", "203.0.113.77")
	t.Setenv("ACTOR_PSEUDONYM_SALT", "sal-b")
	b := pseudonym("ip", "203.0.113.77")
	if a == b {
		t.Fatal("mudar o salt não muda o pseudônimo: o salt não está sendo aplicado")
	}
}

func TestEstab04SecurityRoutesAreReadOnly(t *testing.T) {
	_, server := setupTestDB(t)
	for _, r := range server.Routes() {
		if strings.Contains(r.Path, "security") && r.Method != "GET" {
			t.Fatalf("rota de segurança não pode mutar: %s %s", r.Method, r.Path)
		}
	}
}

// ---- Handler real: /api/admin/metrics expõe security_indicators com a mesma regra ----

func TestEstab04AdminMetricsExposesIndicators(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	if _, err := db.Exec(`DELETE FROM security_events`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, err := db.Exec(`INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES ('login_failed','alvo-qa','203.0.113.40','x','WARNING', datetime('now'))`); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest("GET", "/api/admin/metrics?period=all", nil)
	req.Header.Set("X-User-ID", "admin")
	w := httptest.NewRecorder()
	server.handleGetAdminMetrics(w, req)
	if w.Code != 200 {
		t.Fatalf("métricas: %d %s", w.Code, w.Body.String())
	}
	var body struct {
		SecurityIndicators map[string]struct {
			Value     *float64 `json:"value"`
			Triggered bool     `json:"triggered"`
		} `json:"security_indicators"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	bf, ok := body.SecurityIndicators["brute_force"]
	if !ok || bf.Value == nil || *bf.Value != 3 || !bf.Triggered {
		t.Fatalf("handler deve expor brute_force com value 3 e triggered; veio %+v", bf)
	}
	// Só o bloco de indicadores desta fatia: kri.recent_events (pré-existente, autorização atual) fica de fora.
	ind, _ := json.Marshal(body.SecurityIndicators)
	if strings.Contains(string(ind), "alvo-qa") || strings.Contains(string(ind), "203.0.113.40") {
		t.Fatal("bloco security_indicators expôs conta ou IP em claro")
	}
}

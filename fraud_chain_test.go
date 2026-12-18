package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// v3 feature 2: cadeia "conta invadida → pedido". Controle positivo e negativos da regra.

func ev(t *testing.T, s *Server, typ, user, ip string, at time.Time) {
	t.Helper()
	if _, err := s.db.Exec("INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES (?, ?, ?, '', 'INFO', ?)",
		typ, user, ip, at.UTC()); err != nil {
		t.Fatal(err)
	}
}

// O banco de teste em memória é compartilhado entre testes do pacote: cada teste começa do zero.
func resetChainTables(t *testing.T, s *Server) {
	t.Helper()
	for _, q := range []string{"DELETE FROM security_events", "DELETE FROM fraud_chains", "DELETE FROM order_items", "DELETE FROM orders"} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func testClientIP() string { return getClientIP(httptest.NewRequest("GET", "/", nil)) }

func buyAs(t *testing.T, s *Server, user string) {
	t.Helper()
	res, err := s.db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Notebook', 4200.0, 'Teste', 5)")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	original := approvePayment
	t.Cleanup(func() { approvePayment = original })
	approvePayment = func(float64) bool { return true }
	s.userCarts[user] = []Product{{ID: int(id), Name: "Notebook", Price: 4200}}
	if code := checkoutAs(s, user); code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("checkout: %d", code)
	}
}

func chains(t *testing.T, s *Server) []FraudChain {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/v1/internal/fraud-chains?after=0", nil)
	req.Header.Set("X-Internal-Token", "tok-interno-cadeia")
	w := httptest.NewRecorder()
	s.handleInternalFraudChains(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("rota interna: %d", w.Code)
	}
	var out struct{ Chains []FraudChain }
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.Chains
}

func TestCadeia_FalhasEntradaNovaEPedido(t *testing.T) {
	db, s := setupTestDB(t)
	defer db.Close()
	resetChainTables(t, s)
	t.Setenv("INTERNAL_API_KEY", "tok-interno-cadeia")
	now := time.Now().UTC()
	ip := testClientIP()
	ev(t, s, "login_success", "cliente", "198.51.100.10", now.Add(-10*24*time.Hour)) // endereço de sempre
	for i := 0; i < 4; i++ {
		ev(t, s, "login_failed", "cliente", "203.0.113.50", now.Add(-20*time.Minute+time.Duration(i)*time.Second))
	}
	ev(t, s, "login_success", "cliente", ip, now.Add(-15*time.Minute))
	buyAs(t, s, "cliente")

	got := chains(t, s)
	if len(got) != 1 {
		t.Fatalf("esperava 1 cadeia, veio %d", len(got))
	}
	c := got[0]
	if c.Severity != "CRITICAL" || c.OrderStatus != "completed" || c.OrderTotal != 4200 || c.UserID != "cliente" {
		t.Fatalf("cadeia: %+v", c)
	}
	if strings.Join(c.Signals, ",") != "falhas_login" {
		t.Fatalf("sinais: %v", c.Signals)
	}
	var kinds []string
	for _, st := range c.Steps {
		kinds = append(kinds, st.Kind)
	}
	if strings.Join(kinds, ">") != "falhas_login>entrada_ip_novo>pedido" || c.Steps[0].Count != 4 ||
		!strings.Contains(c.Steps[1].Detail, "(1 entrada anterior em 30 dias") || !strings.HasSuffix(c.Steps[2].Detail, "· aprovado") {
		t.Fatalf("passos fora de ordem: %v %+v", kinds, c.Steps[0])
	}
}

func TestCadeia_TrocaDeEnderecoContaComoSinal(t *testing.T) {
	db, s := setupTestDB(t)
	defer db.Close()
	resetChainTables(t, s)
	t.Setenv("INTERNAL_API_KEY", "tok-interno-cadeia")
	now := time.Now().UTC()
	ip := testClientIP()
	ev(t, s, "login_success", "cliente", "198.51.100.10", now.Add(-3*24*time.Hour))
	ev(t, s, "login_success", "cliente", ip, now.Add(-5*time.Minute))

	put := func(body string) {
		req := httptest.NewRequest("PUT", "/profile", strings.NewReader(body))
		req.Header.Set("X-User-ID", "cliente")
		w := httptest.NewRecorder()
		s.handleUpdateProfile(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("perfil: %d", w.Code)
		}
	}
	put(`{"name":"Cliente Teste","email":"cliente@test.com","address_street":"Rua Nova","address_city":"Recife"}`)
	put(`{"name":"Cliente Teste","email":"cliente@test.com","address_street":"Rua Nova","address_city":"Recife"}`) // sem mudança
	var n int
	var details string
	_ = db.QueryRow("SELECT COUNT(*), MAX(details) FROM security_events WHERE event_type='profile_changed'").Scan(&n, &details)
	if n != 1 || details != "Dados trocados: endereço" {
		t.Fatalf("troca de dados: n=%d %q", n, details)
	}
	buyAs(t, s, "cliente")
	got := chains(t, s)
	if len(got) != 1 || strings.Join(got[0].Signals, ",") != "dados_trocados" || got[0].Steps[1].Kind != "dados_trocados" {
		t.Fatalf("cadeia por troca de endereço: %+v", got)
	}
}

func TestCadeia_SemSinalDeAtaqueNaoAbre(t *testing.T) {
	cases := map[string]func(t *testing.T, s *Server, now time.Time, ip string){
		// Mesmo endereço de sempre, mesmo com falhas: é o próprio cliente errando a senha.
		"ip conhecido": func(t *testing.T, s *Server, now time.Time, ip string) {
			ev(t, s, "login_success", "cliente", ip, now.Add(-5*24*time.Hour))
			for i := 0; i < 5; i++ {
				ev(t, s, "login_failed", "cliente", ip, now.Add(-10*time.Minute))
			}
			ev(t, s, "login_success", "cliente", ip, now.Add(-5*time.Minute))
		},
		// Endereço novo, mas nenhum sinal de ataque (viagem, celular novo).
		"ip novo sem sinal": func(t *testing.T, s *Server, now time.Time, ip string) {
			ev(t, s, "login_success", "cliente", "198.51.100.10", now.Add(-5*24*time.Hour))
			ev(t, s, "login_failed", "cliente", ip, now.Add(-10*time.Minute))
			ev(t, s, "login_success", "cliente", ip, now.Add(-5*time.Minute))
		},
		// Primeira entrada da conta: cliente novo, não tomada de conta.
		"primeira entrada": func(t *testing.T, s *Server, now time.Time, ip string) {
			for i := 0; i < 5; i++ {
				ev(t, s, "login_failed", "cliente", ip, now.Add(-10*time.Minute))
			}
			ev(t, s, "login_success", "cliente", ip, now.Add(-5*time.Minute))
		},
		// Entrada nova fora da janela de 60 min.
		"fora da janela": func(t *testing.T, s *Server, now time.Time, ip string) {
			ev(t, s, "login_success", "cliente", "198.51.100.10", now.Add(-5*24*time.Hour))
			for i := 0; i < 5; i++ {
				ev(t, s, "login_failed", "cliente", "203.0.113.5", now.Add(-3*time.Hour))
			}
			ev(t, s, "login_success", "cliente", ip, now.Add(-2*time.Hour))
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			db, s := setupTestDB(t)
			defer db.Close()
			resetChainTables(t, s)
			t.Setenv("INTERNAL_API_KEY", "tok-interno-cadeia")
			setup(t, s, time.Now().UTC(), testClientIP())
			buyAs(t, s, "cliente")
			if got := chains(t, s); len(got) != 0 {
				t.Fatalf("não devia abrir cadeia: %+v", got)
			}
		})
	}
}

func TestCadeia_RotaInternaExigeToken(t *testing.T) {
	db, s := setupTestDB(t)
	defer db.Close()
	resetChainTables(t, s)
	t.Setenv("INTERNAL_API_KEY", "tok-interno-cadeia")
	req := httptest.NewRequest("GET", "/api/v1/internal/fraud-chains", nil)
	w := httptest.NewRecorder()
	s.handleInternalFraudChains(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("sem token: %d", w.Code)
	}
}

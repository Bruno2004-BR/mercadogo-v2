package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type simulationResult struct {
	Message        string `json:"message"`
	Status         string `json:"status"`
	Orders         int    `json:"orders"`
	LoginFailures  int    `json:"login_failures"`
	CouponFailures int    `json:"coupon_failures"`
}

func (s *Server) handleSimulateTraffic(w http.ResponseWriter, r *http.Request) {
	base := os.Getenv("LAB_BASE_URL")
	if base == "" {
		base = os.Getenv("STORE_URL")
	}
	if base == "" {
		base = os.Getenv("PUBLIC_SHOP_URL")
	}
	if base == "" {
		base = "http://127.0.0.1:8080"
	}
	base = strings.TrimRight(base, "/")
	client := &http.Client{Timeout: 5 * time.Second}
	// A simulação compra como um cliente de laboratório com sessão própria: contas admin exigem JWT
	// do SSO, que esta rotina não repassa (F1-BUG-07).
	const simUser = "lab-simulacao"
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO users (id, password, name, email, role) VALUES (?, '$2a$disabled-no-direct-login', 'Cliente de simulação', 'lab-simulacao@mercadogo.lab', 'customer')`, simUser); err != nil {
		http.Error(w, "Não foi possível preparar o cliente de simulação", http.StatusInternalServerError)
		return
	}
	simToken := storeSessions.issue(simUser)
	defer storeSessions.revoke(simToken)
	result := simulationResult{Status: "ok"}

	request := func(method, path string, payload any, user string) (int, []byte, error) {
		var body io.Reader
		if payload != nil {
			encoded, err := json.Marshal(payload)
			if err != nil {
				return 0, nil, err
			}
			body = bytes.NewReader(encoded)
		}
		call, err := http.NewRequestWithContext(r.Context(), method, base+path, body)
		if err != nil {
			return 0, nil, err
		}
		call.Header.Set("Content-Type", "application/json")
		call.Header.Set("X-Lab-Simulation", "1")
		if user != "" {
			call.AddCookie(&http.Cookie{Name: "session_user", Value: simToken})
		}
		response, err := client.Do(call)
		if err != nil {
			return 0, nil, err
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		return response.StatusCode, data, err
	}

	loginStart := time.Now().UTC()
	for i := 0; i < 6; i++ {
		status, _, err := request(http.MethodPost, "/login",
			map[string]string{"username": "admin", "password": "senha-incorreta-lab"}, "")
		if err != nil {
			http.Error(w, "Falha ao gerar requisições de login: "+err.Error(), http.StatusBadGateway)
			return
		}
		if status == http.StatusUnauthorized {
			result.LoginFailures++
		}
	}
	if result.LoginFailures >= 6 {
		// An incident is an explicit lab classification of the completed HTTP
		// sequence. The request timestamps are measured; no resolution is assumed.
		_, err := s.db.ExecContext(r.Context(), `INSERT INTO governance_incidents
			(category,severity,status,started_at,detected_at,source,evidence)
			VALUES (?,?,?,?,?,?,?)`, "tentativas de autenticação", "HIGH", "aberto",
			loginStart.Format(time.RFC3339Nano), time.Now().UTC().Format(time.RFC3339Nano),
			"simulação por requisições HTTP", "6 respostas POST /login = 401; security_events.login_failed; mercadogo_http_requests_total")
		if err != nil {
			http.Error(w, "Falha ao registrar incidente simulado: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	status, _, err := request(http.MethodPost, "/coupons/apply",
		map[string]string{"code": "CUPOM-LAB-INVALIDO"}, simUser)
	if err == nil && status == http.StatusNotFound {
		result.CouponFailures++
	}

	status, body, err := request(http.MethodGet, "/products", nil, simUser)
	if err != nil || status != http.StatusOK {
		http.Error(w, "Não foi possível consultar o catálogo para a simulação", http.StatusBadGateway)
		return
	}
	var products []Product
	if err := json.Unmarshal(body, &products); err != nil {
		http.Error(w, "Catálogo inválido", http.StatusBadGateway)
		return
	}
	var chosen Product
	for _, product := range products {
		if product.Stock > chosen.Stock {
			chosen = product
		}
	}
	for i := 0; i < 6 && i < chosen.Stock; i++ {
		// A failed payment keeps the customer's cart. Resetting this temporary
		// lab cart lets each HTTP checkout represent one separate attempt.
		s.mu.Lock()
		delete(s.userCarts, simUser)
		s.mu.Unlock()
		status, _, err := request(http.MethodPost, "/cart",
			map[string]int{"product_id": chosen.ID}, simUser)
		if err != nil || status != http.StatusCreated {
			break
		}
		status, _, err = request(http.MethodPost, "/checkout",
			map[string]string{"coupon_code": "GO10"}, simUser)
		if err != nil {
			break
		}
		if status == http.StatusCreated || status == http.StatusPaymentRequired {
			result.Orders++
		}
	}
	result.Message = fmt.Sprintf(
		"Requisições reais processadas: %d tentativas de checkout, %d falhas de login e %d cupom inválido. Pedidos marcados como simulação.",
		result.Orders, result.LoginFailures, result.CouponFailures,
	)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func checkoutAs(server *Server, user string) int {
	req := httptest.NewRequest("POST", "/checkout", strings.NewReader(`{}`))
	req.Header.Set("X-User-ID", user)
	w := httptest.NewRecorder()
	server.handleCheckout(w, req)
	return w.Code
}

// A última unidade some entre a checagem de estoque e o débito (outra compra concluída nesse intervalo):
// o pedido não pode ser aprovado nem o estoque ficar negativo.
func TestCheckoutRefusesOversellWhenStockTakenMidway(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	res, err := db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Última unidade', 100.0, 'Teste', 1)")
	if err != nil {
		t.Fatal(err)
	}
	id64, _ := res.LastInsertId()
	id := int(id64)

	original := approvePayment
	defer func() { approvePayment = original }()
	approvePayment = func(float64) bool {
		_, _ = db.Exec("UPDATE products SET stock = 0 WHERE id = ?", id)
		return true
	}
	server.userCarts["cliente"] = []Product{{ID: id, Name: "Última unidade", Price: 100}}

	if code := checkoutAs(server, "cliente"); code != http.StatusConflict {
		t.Fatalf("esperava 409 por estoque insuficiente no débito, obteve %d", code)
	}
	var orders, stock int
	_ = db.QueryRow("SELECT COUNT(*) FROM orders").Scan(&orders)
	_ = db.QueryRow("SELECT stock FROM products WHERE id = ?", id).Scan(&stock)
	if orders != 0 || stock != 0 {
		t.Fatalf("pedido deveria ser desfeito: pedidos=%d estoque=%d", orders, stock)
	}
	stockConflicts.mu.Lock()
	got := stockConflicts.byID[id]
	stockConflicts.mu.Unlock()
	if got == 0 {
		t.Fatal("conflito de estoque deveria ser contabilizado em mercadogo_stock_conflict_events_total")
	}
}

func TestConcurrentCheckoutsNeverOversell(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	const initialStock, buyers = 3, 12
	res, err := db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Disputado', 50.0, 'Teste', ?)", initialStock)
	if err != nil {
		t.Fatal(err)
	}
	id64, _ := res.LastInsertId()
	id := int(id64)

	original := approvePayment
	defer func() { approvePayment = original }()
	approvePayment = func(float64) bool { return true }

	users := make([]string, buyers)
	for i := range users {
		users[i] = "comprador" + string(rune('a'+i))
		server.userCarts[users[i]] = []Product{{ID: id, Name: "Disputado", Price: 50}}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	approved := 0
	for _, user := range users {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			if checkoutAs(server, u) == http.StatusCreated {
				mu.Lock()
				approved++
				mu.Unlock()
			}
		}(user)
	}
	wg.Wait()

	var stock, completed int
	_ = db.QueryRow("SELECT stock FROM products WHERE id = ?", id).Scan(&stock)
	_ = db.QueryRow("SELECT COUNT(*) FROM orders WHERE status = 'completed'").Scan(&completed)
	if approved != initialStock || completed != initialStock || stock != 0 {
		t.Fatalf("esperava exatamente %d aprovações e estoque 0; aprovadas=%d concluídas=%d estoque=%d", initialStock, approved, completed, stock)
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// F1-BUG-02: vários checkouts simultâneos do mesmo usuário consomem o carrinho uma vez só.
func TestSameUserParallelCheckoutUsesCartOnce(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	res, err := db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Dup', 10.0, 'Teste', 10)")
	if err != nil {
		t.Fatal(err)
	}
	id64, _ := res.LastInsertId()
	id := int(id64)
	original := approvePayment
	defer func() { approvePayment = original }()
	approvePayment = func(float64) bool { return true }
	server.userCarts["cliente"] = []Product{{ID: id, Name: "Dup", Price: 10}, {ID: id, Name: "Dup", Price: 10}}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); checkoutAs(server, "cliente") }()
	}
	wg.Wait()
	var completed, stock int
	_ = db.QueryRow("SELECT COUNT(*) FROM orders WHERE status = 'completed'").Scan(&completed)
	_ = db.QueryRow("SELECT stock FROM products WHERE id = ?", id).Scan(&stock)
	if completed != 1 || stock != 8 {
		t.Fatalf("esperava 1 pedido e estoque 8; pedidos=%d estoque=%d", completed, stock)
	}
}

// F1-BUG-04: estoque e produto inválidos são recusados.
func TestStockAndProductValidation(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	_, _ = db.Exec("INSERT INTO products (id, name, price, category, stock) VALUES (900, 'Valido', 10.0, 'Teste', 5)")
	cases := []string{`{"stock":-5}`, `{"stock":4611686018427387904}`, `{}`, `{"stock":null}`}
	for _, body := range cases {
		req := httptest.NewRequest("PATCH", "/products/900/stock", strings.NewReader(body))
		req.SetPathValue("id", "900")
		w := httptest.NewRecorder()
		server.handleUpdateStock(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("PATCH stock %s deveria dar 400, deu %d", body, w.Code)
		}
	}
	var stock int
	_ = db.QueryRow("SELECT stock FROM products WHERE id = 900").Scan(&stock)
	if stock != 5 {
		t.Fatalf("estoque não pode mudar com entrada inválida, ficou %d", stock)
	}
	for _, body := range []string{`{"name":"","price":10}`, `{"name":"X","price":0}`, `{"name":"X","price":-10,"stock":1}`, `{"name":"X","price":5,"stock":-3}`} {
		req := httptest.NewRequest("POST", "/products", strings.NewReader(body))
		w := httptest.NewRecorder()
		server.handleCreateProduct(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("POST /products %s deveria dar 400, deu %d", body, w.Code)
		}
	}
}

// F1-BUG-03: método HTTP inventado não cria série nova.
func TestMetricMethodIsBounded(t *testing.T) {
	for _, m := range []string{"X0ZZ", strings.Repeat("A", 3000), "get"} {
		if got := metricMethod(m); got != "OTHER" {
			t.Errorf("metricMethod(%q) = %q, esperava OTHER", m[:min(len(m), 10)], got)
		}
	}
	if metricMethod("POST") != "POST" {
		t.Error("métodos conhecidos devem ser preservados")
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCheckoutRejectionsAreInformationalAndCounted(t *testing.T) {
	db, server := setupIsolatedStoreDB(t)
	defer db.Close()
	res, err := db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Sem estoque', 20, 'Teste', 0)")
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	before := []int64{checkoutRejections.stockLimit.Load(), checkoutRejections.invalidPayment.Load(), checkoutRejections.emptyCart.Load(), checkoutRejections.stockUnavailable.Load()}

	addReq := httptest.NewRequest(http.MethodPost, "/cart", strings.NewReader(`{"product_id":`+strconv.FormatInt(id, 10)+`}`))
	addReq.Header.Set("X-User-ID", "cliente")
	add := httptest.NewRecorder()
	server.handleAddToCart(add, addReq)
	if add.Code != http.StatusBadRequest {
		t.Fatalf("limite de estoque: %d", add.Code)
	}

	invalidReq := httptest.NewRequest(http.MethodPost, "/checkout", strings.NewReader(`{"payment":{"method":"invalid"}}`))
	invalidReq.Header.Set("X-User-ID", "cliente")
	invalid := httptest.NewRecorder()
	server.handleCheckout(invalid, invalidReq)
	if invalid.Code != http.StatusBadRequest {
		t.Fatalf("pagamento inválido: %d", invalid.Code)
	}
	if code := checkoutAs(server, "cliente"); code != http.StatusBadRequest {
		t.Fatalf("carrinho vazio: %d", code)
	}
	server.userCarts["cliente"] = []Product{{ID: int(id), Name: "Sem estoque", Price: 20}}
	if code := checkoutAs(server, "cliente"); code != http.StatusConflict {
		t.Fatalf("estoque insuficiente: %d", code)
	}
	for i, got := range []int64{checkoutRejections.stockLimit.Load(), checkoutRejections.invalidPayment.Load(), checkoutRejections.emptyCart.Load(), checkoutRejections.stockUnavailable.Load()} {
		if got != before[i]+1 {
			t.Fatalf("contador %d: antes=%d depois=%d", i, before[i], got)
		}
	}
	metrics := httptest.NewRecorder()
	server.handlePrometheusMetrics(metrics, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, label := range []string{"stock_limit", "invalid_payment", "empty_cart", "stock_unavailable"} {
		if !strings.Contains(metrics.Body.String(), `mercadogo_checkout_rejections_total{reason="`+label+`"}`) {
			t.Fatalf("contador Prometheus sem razão %s", label)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM security_events WHERE
			(event_type = 'stock_limit' AND details = 'reason=stock_limit' OR
			event_type = 'checkout_rejected' AND details IN ('reason=invalid_payment','reason=empty_cart','reason=stock_unavailable'))
			AND severity = 'INFO' AND user_id = '' AND ip_address = ''`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("eventos informativos seguros: %d/4", count)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

package main

import (
	"math"
	"testing"
	"time"
)

// IMP-0: 7days e 30days usam o mesmo início dos indicadores (dia civil BRT: hoje−6 e hoje−29 às 00:00 BRT).
// daily, top_categories e os totais não podem trazer o dia parcial anterior à janela.
func testMetricsWindow(t *testing.T, period string, cutDays int) {
	db, server := setupTestDB(t)
	defer db.Close()
	if _, err := db.Exec("DELETE FROM orders"); err != nil {
		t.Fatal(err)
	}
	res, err := db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Item janela', 10, 'CatJanela', 5)")
	if err != nil {
		t.Fatal(err)
	}
	productID, _ := res.LastInsertId()

	addOrder := func(total float64, at time.Time) {
		insertTestOrder(t, server, "completed", "live", total, 0, at)
		var id int64
		if err := db.QueryRow("SELECT MAX(id) FROM orders").Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("INSERT INTO order_items (order_id, product_id, product_name, unit_price) VALUES (?, ?, 'Item janela', ?)", id, productID, total); err != nil {
			t.Fatal(err)
		}
	}

	loc := brtLocation()
	today := brtDayStart(time.Now(), loc)
	cutoff := today.AddDate(0, 0, -cutDays)
	before := today.AddDate(0, 0, -(cutDays + 1)).Add(23 * time.Hour) // 23:00 BRT, uma hora antes do corte: fora
	edge := cutoff.Add(30 * time.Minute)                              // 00:30 BRT do primeiro dia da janela: dentro
	now := today.Add(time.Second)                                     // hoje: dentro
	addOrder(1000, before)
	addOrder(100, edge)
	addOrder(10, now)

	// Pedido simulado pago no período, com categoria e produto próprios: não entra em categorias nem em mais vendidos.
	simProd, err := db.Exec("INSERT INTO products (name, price, category, stock) VALUES ('Item simulado', 77, 'CatSimulada', 5)")
	if err != nil {
		t.Fatal(err)
	}
	simID, _ := simProd.LastInsertId()
	insertTestOrder(t, server, "completed", "simulation", 77, 0, now)
	var simOrder int64
	if err := db.QueryRow("SELECT MAX(id) FROM orders").Scan(&simOrder); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO order_items (order_id, product_id, product_name, unit_price) VALUES (?, ?, 'Item simulado', 77)", simOrder, simID); err != nil {
		t.Fatal(err)
	}

	resp, _ := fetchMetricsPeriod(t, server, period)

	cutDate := cutoff.In(loc).Format("2006-01-02")
	var dailySum float64
	for _, d := range resp.Daily {
		if d.Date < cutDate {
			t.Errorf("%s: daily traz %s, anterior ao corte %s", period, d.Date, cutDate)
		}
		dailySum += d.RealGMV
	}
	gmv := resp.Indicators["gmv"].Value
	if gmv == nil {
		t.Fatalf("%s: indicators.gmv sem valor", period)
	}
	if math.Abs(*gmv-110) > 0.001 {
		t.Errorf("%s: indicators.gmv = %v, esperado 110 (o pedido de 1000 fica fora)", period, *gmv)
	}
	if math.Abs(dailySum-*gmv) > 0.001 {
		t.Errorf("%s: soma de daily.real_gmv = %v, indicators.gmv = %v: precisam fechar", period, dailySum, *gmv)
	}
	if math.Abs(resp.KPI.GMV-*gmv) > 0.001 {
		t.Errorf("%s: kpi.gmv = %v, indicators.gmv = %v", period, resp.KPI.GMV, *gmv)
	}
	var cat *CategorySales
	for i := range resp.KPI.TopCategories {
		if resp.KPI.TopCategories[i].Category == "CatJanela" {
			cat = &resp.KPI.TopCategories[i]
		}
	}
	if cat == nil {
		t.Fatalf("%s: top_categories sem CatJanela: %+v", period, resp.KPI.TopCategories)
	}
	if math.Abs(cat.Total-110) > 0.001 || cat.Count != 2 {
		t.Errorf("%s: top_categories CatJanela = %+v, esperado total 110 e 2 itens (corte em %s)", period, *cat, cutDate)
	}
	var catSum float64
	for _, c := range resp.KPI.TopCategories {
		catSum += c.Total
		if c.Category == "CatSimulada" {
			t.Errorf("%s: categoria do pedido simulado apareceu em top_categories: %+v", period, c)
		}
	}
	if math.Abs(catSum-*gmv) > 0.001 {
		t.Errorf("%s: soma de top_categories = %v, indicators.gmv = %v: precisam fechar", period, catSum, *gmv)
	}
	for _, p := range resp.KPI.TopProducts {
		if p.Name == "Item simulado" && (p.SoldQty != 0 || p.Revenue != 0) {
			t.Errorf("%s: produto simulado com venda em top_products: %+v", period, p)
		}
	}
	var prod *ProductStat
	for i := range resp.KPI.TopProducts {
		if resp.KPI.TopProducts[i].Name == "Item janela" {
			prod = &resp.KPI.TopProducts[i]
		}
	}
	if prod == nil || prod.SoldQty != 2 || math.Abs(prod.Revenue-110) > 0.001 {
		t.Errorf("%s: top_products Item janela = %+v, esperado 2 vendidos e 110", period, prod)
	}
}

func TestMetricsWindow7daysCivilBRT(t *testing.T)  { testMetricsWindow(t, "7days", 6) }
func TestMetricsWindow30daysCivilBRT(t *testing.T) { testMetricsWindow(t, "30days", 29) }

// IMP-0b: "today" compara o início em UTC. Com o fuso local do host fora de UTC (este Mac é -03),
// 00:30 BRT de hoje (03:30 UTC) entra e 23:30 BRT de ontem (02:30 UTC de hoje) fica fora.
func TestMetricsWindowTodayBordaBRT(t *testing.T) {
	db, server := setupTestDB(t)
	defer db.Close()
	if _, err := db.Exec("DELETE FROM orders"); err != nil {
		t.Fatal(err)
	}
	today := brtDayStart(time.Now(), brtLocation())
	insertTestOrder(t, server, "completed", "live", 1000, 0, today.Add(-30*time.Minute)) // 23:30 BRT de ontem
	insertTestOrder(t, server, "completed", "live", 10, 0, today.Add(30*time.Minute))    // 00:30 BRT de hoje
	resp, _ := fetchMetricsPeriod(t, server, "today")
	if resp.KPI.CompletedOrders != 1 || math.Abs(resp.KPI.GMV-10) > 0.001 {
		t.Errorf("today: kpi completed=%d gmv=%v, esperado 1 pedido e 10 (o de 23:30 BRT de ontem fica fora)", resp.KPI.CompletedOrders, resp.KPI.GMV)
	}
}

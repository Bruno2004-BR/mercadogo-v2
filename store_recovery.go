package main

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

const recoveryWindow = 30 * time.Minute

type recoveryOrder struct {
	userID   string
	status   string
	at       time.Time
	products []int64
}

type recoveryKey struct {
	userID   string
	products string
}

func recoveryProductsKey(ids []int64) string {
	if len(ids) == 0 {
		return ""
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	var b strings.Builder
	for _, id := range ids {
		b.WriteString(strconv.FormatInt(id, 10))
		b.WriteByte(',')
	}
	return b.String()
}

// countRecoveredFailedOrders considera cada falha live recuperada quando há
// compra live posterior do mesmo usuário e carrinho em até 30 minutos.
// Uma compra pode recuperar mais de uma tentativa falha do mesmo carrinho.
func (s *Server) countRecoveredFailedOrders(start time.Time, hasStart bool) (failed, recovered int, err error) {
	rows, err := s.db.Query(`
		SELECT o.id, o.user_id, o.status, o.created_at, oi.product_id
		FROM orders o LEFT JOIN order_items oi ON oi.order_id = o.id
		WHERE o.source = 'live' AND o.status IN ('failed', 'completed')
		ORDER BY o.id, oi.id`)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	orders := make(map[int64]*recoveryOrder)
	for rows.Next() {
		var id int64
		var userID, status, rawAt string
		var productID *int64
		if err := rows.Scan(&id, &userID, &status, &rawAt, &productID); err != nil {
			return 0, 0, err
		}
		order := orders[id]
		if order == nil {
			order = &recoveryOrder{userID: userID, status: status, at: parseSQLiteTime(rawAt)}
			orders[id] = order
		}
		if productID != nil {
			order.products = append(order.products, *productID)
		}
	}
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}

	completed := make(map[recoveryKey][]time.Time)
	for _, order := range orders {
		if order.status != "completed" || order.at.IsZero() || strings.TrimSpace(order.userID) == "" {
			continue
		}
		if products := recoveryProductsKey(order.products); products != "" {
			key := recoveryKey{userID: order.userID, products: products}
			completed[key] = append(completed[key], order.at)
		}
	}
	for key := range completed {
		sort.Slice(completed[key], func(i, j int) bool { return completed[key][i].Before(completed[key][j]) })
	}
	for _, order := range orders {
		if order.status != "failed" || (hasStart && order.at.Before(start)) {
			continue
		}
		failed++
		if order.at.IsZero() || strings.TrimSpace(order.userID) == "" {
			continue
		}
		products := recoveryProductsKey(order.products)
		if products == "" {
			continue
		}
		times := completed[recoveryKey{userID: order.userID, products: products}]
		idx := sort.Search(len(times), func(i int) bool { return times[i].After(order.at) })
		if idx < len(times) && times[idx].Sub(order.at) <= recoveryWindow {
			recovered++
		}
	}
	return failed, recovered, nil
}

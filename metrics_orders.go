package main

import (
	"database/sql"
	"encoding/json"
	"math"
	"time"
)

// Fatia 3 da estabilização: indicadores de checkout derivados só dos pedidos existentes.
// Pedidos reais (source "live") julgam metas; simulados aparecem separados e nunca somam no valor real.
// Fatia KPI-VENDAS: suporte a comparação com período anterior (previous e delta_pct) para today, 7days, 30days.

const (
	minSampleForGoal  = 20
	approvalGoalPct   = 95.0
	failureGoalPct    = 5.0
	statusAvailable   = "available"
	statusNoData      = "no_data"
	statusUnavailable = "unavailable"
)

// brtLocation devolve o fuso de São Paulo; sem tzdata cai para UTC-3 (sem horário de verão desde 2019).
func brtLocation() *time.Location {
	if loc, err := time.LoadLocation("America/Sao_Paulo"); err == nil {
		return loc
	}
	return time.FixedZone("BRT", -3*3600)
}

type orderSample struct {
	Status   string
	Total    float64
	Discount float64
	Real     bool
	At       time.Time
}

type SimulatedBreakdown struct {
	Count          int     `json:"count"`
	CompletedCount int     `json:"completed_count"`
	CompletedTotal float64 `json:"completed_total"`
	FailedCount    int     `json:"failed_count"`
	FailedTotal    float64 `json:"failed_total"`
}

type BaselineInfo struct {
	From        string   `json:"from"`
	To          string   `json:"to"`
	SampleCount int      `json:"sample_count"`
	Value       *float64 `json:"value"`
	Eligible    bool     `json:"eligible"`
}

type PreviousMetric struct {
	Value       *float64 `json:"value"`
	Status      string   `json:"status"`
	WindowStart string   `json:"window_start"`
	WindowEnd   string   `json:"window_end"`
}

type MetricIndicator struct {
	Value          *float64            `json:"value"`
	Numerator      float64             `json:"numerator"`
	Denominator    float64             `json:"denominator"`
	SampleCount    int                 `json:"sample_count"`
	Status         string              `json:"status"`
	Origin         string              `json:"origin"`
	Window         string              `json:"window"`
	CollectedAt    string              `json:"collected_at"`
	Goal           string              `json:"goal_status,omitempty"` // met|not_met|insufficient_sample|no_reference|no_data|unavailable
	Baseline       *BaselineInfo       `json:"baseline,omitempty"`
	Simulated      *SimulatedBreakdown `json:"simulated,omitempty"`
	DiscardedCount int                 `json:"discarded_count"`
	Previous       *PreviousMetric     `json:"previous,omitempty"`
	DeltaPct       *float64            `json:"delta_pct,omitempty"`
}

// MarshalJSON garante que, quando Previous existir (today|7days|30days), delta_pct apareça no JSON como número ou null.
// Quando Previous for nil (como em period=all), tanto previous quanto delta_pct são omitidos.
func (m MetricIndicator) MarshalJSON() ([]byte, error) {
	type Alias MetricIndicator
	if m.Previous == nil {
		return json.Marshal(&struct {
			Alias
		}{
			Alias: Alias(m),
		})
	}
	return json.Marshal(&struct {
		Alias
		DeltaPct *float64 `json:"delta_pct"`
	}{
		Alias:    Alias(m),
		DeltaPct: m.DeltaPct,
	})
}

type DailyPoint struct {
	Date                string             `json:"date"` // dia civil BRT
	RealTotal           int                `json:"real_total"`
	RealCompleted       int                `json:"real_completed"`
	RealFailed          int                `json:"real_failed"`
	RealGMV             float64            `json:"real_gmv"`
	RealRevenueAtRisk   float64            `json:"real_revenue_at_risk"`
	ApprovalRate        *float64           `json:"approval_rate"`
	CheckoutFailureRate *float64           `json:"checkout_failure_rate"`
	Ticket              *float64           `json:"ticket"`
	Simulated           SimulatedBreakdown `json:"simulated"`
}

func ptrF(v float64) *float64 { return &v }

func brtDayStart(t time.Time, loc *time.Location) time.Time {
	l := t.In(loc)
	return time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, loc)
}

func simulatedOf(samples []orderSample) *SimulatedBreakdown {
	var sb SimulatedBreakdown
	for _, o := range samples {
		if o.Real {
			continue
		}
		sb.Count++
		switch o.Status {
		case "completed":
			sb.CompletedCount++
			sb.CompletedTotal += o.Total
		case "failed":
			sb.FailedCount++
			sb.FailedTotal += o.Total
		}
	}
	return &sb
}

func inRange(samples []orderSample, from, to time.Time) []orderSample {
	var out []orderSample
	for _, o := range samples {
		if !from.IsZero() && o.At.Before(from) {
			continue
		}
		if !to.IsZero() && !o.At.Before(to) {
			continue
		}
		out = append(out, o)
	}
	return out
}

func indicatorOrigin(sim *SimulatedBreakdown, realN int) string {
	switch {
	case sim.Count > 0 && realN > 0:
		return "mixed"
	case sim.Count > 0:
		return "simulated"
	}
	return "real"
}

func realStats(samples []orderSample) (total, completed, failed int, gmv, atRisk, discounts float64) {
	for _, o := range samples {
		if !o.Real {
			continue
		}
		total++
		switch o.Status {
		case "completed":
			completed++
			gmv += o.Total
			discounts += o.Discount
		case "failed":
			failed++
			atRisk += o.Total
		}
	}
	return
}

func rateIndicator(samples []orderSample, window string, now time.Time, failure bool) MetricIndicator {
	total, completed, failed, _, _, _ := realStats(samples)
	sim := simulatedOf(samples)
	ind := MetricIndicator{Denominator: float64(total), SampleCount: total, Window: window,
		CollectedAt: now.UTC().Format(time.RFC3339), Origin: indicatorOrigin(sim, total), Simulated: sim}
	ind.Numerator = float64(completed)
	if failure {
		ind.Numerator = float64(failed)
	}
	if total == 0 {
		ind.Status, ind.Goal = statusNoData, statusNoData
		return ind
	}
	ind.Status = statusAvailable
	v := ind.Numerator / float64(total) * 100.0
	ind.Value = &v
	switch {
	case total < minSampleForGoal:
		ind.Goal = "insufficient_sample"
	case failure && v < failureGoalPct, !failure && v >= approvalGoalPct:
		ind.Goal = "met"
	default:
		ind.Goal = "not_met"
	}
	return ind
}

func baselineOf(samples []orderSample, from, to time.Time, ticket bool) *BaselineInfo {
	_, completed, _, gmv, _, _ := realStats(samples)
	b := &BaselineInfo{From: from.Format("2006-01-02"), To: to.AddDate(0, 0, -1).Format("2006-01-02"), SampleCount: completed}
	if completed >= minSampleForGoal {
		b.Eligible = true
		v := gmv
		if ticket {
			v = gmv / float64(completed)
		}
		b.Value = ptrF(v)
	}
	return b
}

func valueIndicator(cur, prev []orderSample, window string, now time.Time, prevStart, prevEnd time.Time, ticket bool) MetricIndicator {
	_, completed, _, gmv, _, _ := realStats(cur)
	sim := simulatedOf(cur)
	realN, _, _, _, _, _ := realStats(cur)
	ind := MetricIndicator{Numerator: gmv, Denominator: 1, SampleCount: completed, Window: window,
		CollectedAt: now.UTC().Format(time.RFC3339), Origin: indicatorOrigin(sim, realN), Simulated: sim}
	if !prevStart.IsZero() && !prevEnd.IsZero() {
		ind.Baseline = baselineOf(prev, prevStart, prevEnd, ticket)
	}
	if ticket {
		ind.Denominator = float64(completed)
	}
	if completed == 0 {
		ind.Status, ind.Goal = statusNoData, statusNoData
		return ind
	}
	ind.Status = statusAvailable
	v := gmv
	if ticket {
		v = gmv / float64(completed)
	}
	ind.Value = &v
	switch {
	case ind.Baseline == nil || !ind.Baseline.Eligible:
		ind.Goal = "no_reference"
	case v >= *ind.Baseline.Value:
		ind.Goal = "met"
	default:
		ind.Goal = "not_met"
	}
	return ind
}

func riskIndicator(samples []orderSample, window string, now time.Time) MetricIndicator {
	realN, _, failed, _, atRisk, _ := realStats(samples)
	sim := simulatedOf(samples)
	ind := MetricIndicator{Numerator: atRisk, Denominator: float64(failed), SampleCount: failed, Window: window,
		CollectedAt: now.UTC().Format(time.RFC3339), Origin: indicatorOrigin(sim, realN), Simulated: sim}
	if realN == 0 {
		ind.Status, ind.Goal = statusNoData, statusNoData
		return ind
	}
	ind.Status = statusAvailable
	ind.Value = ptrF(atRisk) // estimativa de receita potencialmente impactada, não perda contábil
	if atRisk == 0 {
		ind.Goal = "met"
	} else {
		ind.Goal = "not_met"
	}
	return ind
}

func discountsIndicator(samples []orderSample, window string, now time.Time) MetricIndicator {
	realN, completed, _, _, _, discounts := realStats(samples)
	sim := simulatedOf(samples)
	ind := MetricIndicator{Numerator: discounts, Denominator: float64(completed), SampleCount: completed, Window: window,
		CollectedAt: now.UTC().Format(time.RFC3339), Origin: indicatorOrigin(sim, realN), Simulated: sim}
	if completed == 0 {
		ind.Status, ind.Goal = statusNoData, statusNoData
		return ind
	}
	ind.Status = statusAvailable
	ind.Value = ptrF(discounts)
	ind.Goal = "met"
	return ind
}

// calcDeltaPct calcula a variação percentual ((cur - prev) / prev) * 100.
// Retorna nil quando previous for nulo ou 0, ou quando qualquer lado estiver sem amostra.
func calcDeltaPct(curVal, prevVal *float64, curStatus, prevStatus string) *float64 {
	if curStatus != statusAvailable || prevStatus != statusAvailable || curVal == nil || prevVal == nil {
		return nil
	}
	if *prevVal == 0 {
		return nil
	}
	diff := *curVal - *prevVal
	delta := math.Round((diff / *prevVal) * 10000.0) / 100.0
	return &delta
}

func attachPrevious(ind *MetricIndicator, prevVal *float64, prevStatus string, startStr, endStr string) {
	ind.Previous = &PreviousMetric{
		Value:       prevVal,
		Status:      prevStatus,
		WindowStart: startStr,
		WindowEnd:   endStr,
	}
	ind.DeltaPct = calcDeltaPct(ind.Value, prevVal, ind.Status, prevStatus)
}

func unavailableIndicators(now time.Time, opts ...any) map[string]MetricIndicator {
	period := "7days"
	loc := brtLocation()
	for _, opt := range opts {
		switch v := opt.(type) {
		case string:
			period = v
		case *time.Location:
			loc = v
		}
	}

	today := brtDayStart(now, loc)
	var prevStart, prevEnd time.Time
	hasPrevious := true
	w := "7d"
	switch period {
	case "today":
		w = "today"
		prevStart = today.AddDate(0, 0, -1)
		prevEnd = today
	case "30days":
		w = "30d"
		curStart := today.AddDate(0, 0, -29)
		prevStart = curStart.AddDate(0, 0, -30)
		prevEnd = curStart
	case "all":
		w = "all"
		hasPrevious = false
	default:
		w = "7d"
		curStart := today.AddDate(0, 0, -6)
		prevStart = curStart.AddDate(0, 0, -7)
		prevEnd = curStart
	}

	out := map[string]MetricIndicator{}
	keys := []string{"order_approval", "checkout_failure", "ticket", "gmv", "revenue_at_risk", "total_discounts"}
	for _, k := range keys {
		ind := MetricIndicator{
			Status:      statusUnavailable,
			Goal:        statusUnavailable,
			Origin:      "real",
			Window:      w,
			CollectedAt: now.UTC().Format(time.RFC3339),
		}
		if hasPrevious {
			ind.Previous = &PreviousMetric{
				Value:       nil,
				Status:      statusUnavailable,
				WindowStart: prevStart.UTC().Format(time.RFC3339),
				WindowEnd:   prevEnd.UTC().Format(time.RFC3339),
			}
		}
		out[k] = ind
	}
	return out
}

// buildCheckoutIndicators calcula os indicadores para o período solicitado (today|7days|30days|all).
// Para today, 7days e 30days, calcula também a janela anterior de mesma duração e o delta percentual.
// Documentação: Para period=today, a janela anterior é o dia civil BRT de ontem inteiro (00:00:00 a 23:59:59 BRT).
func buildCheckoutIndicators(samples []orderSample, now time.Time, loc *time.Location, periods ...string) map[string]MetricIndicator {
	period := "7days"
	if len(periods) > 0 && periods[0] != "" {
		period = periods[0]
	}

	today := brtDayStart(now, loc)
	tomorrow := today.AddDate(0, 0, 1)

	var cur, prev []orderSample
	var curStart, curEnd, prevStart, prevEnd time.Time
	var windowName string
	hasPrevious := true

	switch period {
	case "today":
		windowName = "today"
		curStart = today
		curEnd = tomorrow
		prevStart = today.AddDate(0, 0, -1)
		prevEnd = today
		cur = inRange(samples, curStart, curEnd)
		prev = inRange(samples, prevStart, prevEnd)
	case "30days":
		windowName = "30d"
		curStart = today.AddDate(0, 0, -29)
		curEnd = tomorrow
		prevStart = curStart.AddDate(0, 0, -30)
		prevEnd = curStart
		cur = inRange(samples, curStart, curEnd)
		prev = inRange(samples, prevStart, prevEnd)
	case "all":
		windowName = "all"
		curStart = time.Time{}
		curEnd = tomorrow
		hasPrevious = false
		cur = inRange(samples, curStart, curEnd)
	default:
		period = "7days"
		windowName = "7d"
		curStart = today.AddDate(0, 0, -6)
		curEnd = tomorrow
		prevStart = curStart.AddDate(0, 0, -7)
		prevEnd = curStart
		cur = inRange(samples, curStart, curEnd)
		prev = inRange(samples, prevStart, prevEnd)
	}

	orderApproval := rateIndicator(cur, windowName, now, false)
	checkoutFailure := rateIndicator(cur, windowName, now, true)
	ticket := valueIndicator(cur, prev, windowName, now, prevStart, prevEnd, true)
	gmv := valueIndicator(cur, prev, windowName, now, prevStart, prevEnd, false)
	revenueAtRisk := riskIndicator(cur, windowName, now)
	totalDiscounts := discountsIndicator(cur, windowName, now)

	if hasPrevious {
		prevStartRFC := prevStart.UTC().Format(time.RFC3339)
		prevEndRFC := prevEnd.UTC().Format(time.RFC3339)

		totalP, completedP, failedP, gmvP, atRiskP, discP := realStats(prev)

		// 1. Approval
		var appVal *float64
		appStatus := statusNoData
		if totalP > 0 {
			appStatus = statusAvailable
			v := (float64(completedP) / float64(totalP)) * 100.0
			appVal = &v
		}
		attachPrevious(&orderApproval, appVal, appStatus, prevStartRFC, prevEndRFC)

		// 2. Checkout Failure
		var failVal *float64
		failStatus := statusNoData
		if totalP > 0 {
			failStatus = statusAvailable
			v := (float64(failedP) / float64(totalP)) * 100.0
			failVal = &v
		}
		attachPrevious(&checkoutFailure, failVal, failStatus, prevStartRFC, prevEndRFC)

		// 3. Ticket
		var ticketVal *float64
		ticketStatus := statusNoData
		if completedP > 0 {
			ticketStatus = statusAvailable
			v := gmvP / float64(completedP)
			ticketVal = &v
		}
		attachPrevious(&ticket, ticketVal, ticketStatus, prevStartRFC, prevEndRFC)

		// 4. GMV
		var gmvVal *float64
		gmvStatus := statusNoData
		if completedP > 0 {
			gmvStatus = statusAvailable
			v := gmvP
			gmvVal = &v
		}
		attachPrevious(&gmv, gmvVal, gmvStatus, prevStartRFC, prevEndRFC)

		// 5. Revenue At Risk
		var riskVal *float64
		riskStatus := statusNoData
		if totalP > 0 {
			riskStatus = statusAvailable
			riskVal = ptrF(atRiskP)
		}
		attachPrevious(&revenueAtRisk, riskVal, riskStatus, prevStartRFC, prevEndRFC)

		// 6. Total Discounts
		var discVal *float64
		discStatus := statusNoData
		if completedP > 0 {
			discStatus = statusAvailable
			discVal = ptrF(discP)
		}
		attachPrevious(&totalDiscounts, discVal, discStatus, prevStartRFC, prevEndRFC)
	}

	return map[string]MetricIndicator{
		"order_approval":   orderApproval,
		"checkout_failure": checkoutFailure,
		"ticket":           ticket,
		"gmv":              gmv,
		"revenue_at_risk":  revenueAtRisk,
		"total_discounts":  totalDiscounts,
	}
}

// buildDaily agrupa por dia civil BRT com a mesma fórmula dos agregados; sem dias fabricados.
func buildDaily(samples []orderSample, loc *time.Location) []DailyPoint {
	byDay := map[string][]orderSample{}
	var order []string
	for _, o := range samples {
		d := o.At.In(loc).Format("2006-01-02")
		if _, ok := byDay[d]; !ok {
			order = append(order, d)
		}
		byDay[d] = append(byDay[d], o)
	}
	sortStrings(order)
	out := make([]DailyPoint, 0, len(order))
	for _, d := range order {
		g := byDay[d]
		total, completed, failed, gmv, atRisk, _ := realStats(g)
		p := DailyPoint{Date: d, RealTotal: total, RealCompleted: completed, RealFailed: failed,
			RealGMV: gmv, RealRevenueAtRisk: atRisk, Simulated: *simulatedOf(g)}
		if total > 0 {
			p.ApprovalRate = ptrF(float64(completed) / float64(total) * 100.0)
			p.CheckoutFailureRate = ptrF(float64(failed) / float64(total) * 100.0)
		}
		if completed > 0 {
			p.Ticket = ptrF(gmv / float64(completed))
		}
		out = append(out, p)
	}
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// loadOrderSamples lê os pedidos desde 'since'; se since for zero, lê todo o histórico; ok=false em qualquer erro de leitura.
func (s *Server) loadOrderSamples(since time.Time) ([]orderSample, int, bool) {
	query := "SELECT status, total, discount, source, created_at FROM orders"
	var rows *sql.Rows
	var err error
	if !since.IsZero() {
		query += " WHERE created_at >= ?"
		rows, err = s.db.Query(query, since.Format("2006-01-02 15:04:05"))
	} else {
		rows, err = s.db.Query(query)
	}
	if err != nil {
		return nil, 0, false
	}
	defer rows.Close()
	var out []orderSample
	discarded := 0
	for rows.Next() {
		var status, source, created string
		var total, discount float64
		if err := rows.Scan(&status, &total, &discount, &source, &created); err != nil {
			return nil, 0, false
		}
		if at := parseSQLiteTime(created); !at.IsZero() {
			out = append(out, orderSample{Status: status, Total: total, Discount: discount, Real: source == "live", At: at.UTC()})
		} else {
			discarded++
		}
	}
	return out, discarded, rows.Err() == nil
}

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

var durationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// These counters expose requests made to the application itself. The SQLite
// http_metrics table remains the audit trail; Prometheus supplies time series.
type requestKey struct {
	route  string
	method string
	status int
	origin string
}

// Origem do tráfego: "simulation" quando a requisição traz X-Lab-Simulation: 1, "real" no resto.
// O cabeçalho é declarado pelo cliente e pode ser forjado, por isso a origem só rotula as séries:
// nenhuma detecção de segurança pode descartar tráfego por ela.
const (
	originReal       = "real"
	originSimulation = "simulation"
)

func trafficOrigin(r *http.Request) string {
	if r.Header.Get("X-Lab-Simulation") == "1" {
		return originSimulation
	}
	return originReal
}

type deviceKey struct {
	device string
	origin string
}

type requestStat struct {
	count        int64
	sumMS        float64
	sumSeconds   float64
	bucketCounts map[float64]int64
}

type appTelemetry struct {
	mu           sync.RWMutex
	stats        map[requestKey]requestStat
	deviceCounts map[deviceKey]int64
}

var processStartedAt = time.Now().UTC()

// stockConflicts conta débitos de estoque recusados no checkout (overselling evitado), por produto.
var stockConflicts = struct {
	mu   sync.Mutex
	byID map[int]uint64
}{byID: map[int]uint64{}}

// checkoutInflight marca usuários com checkout em processamento.
var checkoutInflight sync.Map

// checkoutOutOfStock conta recusas por falta de estoque na checagem prévia (produto esgotado).
// É diferente de stockConflicts, que só conta a corrida evitada no débito (STK-01).
var checkoutOutOfStock atomic.Int64

// Rótulos fixos evitam cardinalidade por usuário, produto ou texto de pagamento.
var checkoutRejections = struct {
	stockLimit       atomic.Int64
	invalidPayment   atomic.Int64
	emptyCart        atomic.Int64
	stockUnavailable atomic.Int64
}{}

func (s *Server) recordCheckoutRejection(eventType, reason string) {
	switch reason {
	case "stock_limit":
		checkoutRejections.stockLimit.Add(1)
	case "invalid_payment":
		checkoutRejections.invalidPayment.Add(1)
	case "empty_cart":
		checkoutRejections.emptyCart.Add(1)
	case "stock_unavailable":
		checkoutRejections.stockUnavailable.Add(1)
	default:
		return
	}
	// Evento informativo sem cartão, nome, IP ou identificador do comprador.
	s.logSecurityEvent(eventType, "", "", "reason="+reason, "INFO")
}

func recordStockConflict(productID int) {
	stockConflicts.mu.Lock()
	stockConflicts.byID[productID]++
	stockConflicts.mu.Unlock()
}

func productNameFor(items []Product, productID int) string {
	for _, item := range items {
		if item.ID == productID {
			return item.Name
		}
	}
	return fmt.Sprintf("produto #%d", productID)
}

func classifyDevice(ua string) string {
	lower := strings.ToLower(strings.TrimSpace(ua))
	if lower == "" {
		return "unknown"
	}
	if strings.Contains(lower, "bot") || strings.Contains(lower, "crawler") ||
		strings.Contains(lower, "spider") || strings.Contains(lower, "curl") ||
		strings.Contains(lower, "wget") || strings.Contains(lower, "http-client") ||
		strings.Contains(lower, "python") || strings.Contains(lower, "postman") ||
		strings.Contains(lower, "prometheus") {
		return "bot"
	}
	if strings.Contains(lower, "mobile") || strings.Contains(lower, "android") ||
		strings.Contains(lower, "iphone") || strings.Contains(lower, "ipad") ||
		strings.Contains(lower, "ipod") || strings.Contains(lower, "webos") ||
		strings.Contains(lower, "iemobile") {
		return "mobile"
	}
	if strings.Contains(lower, "mozilla") || strings.Contains(lower, "chrome") ||
		strings.Contains(lower, "safari") || strings.Contains(lower, "windows") ||
		strings.Contains(lower, "macintosh") || strings.Contains(lower, "linux") {
		return "desktop"
	}
	return "unknown"
}

// alertedSeries são as combinações que os alertas do Prometheus consultam com increase().
// Elas nascem em 0: uma série que surge já com valor (por exemplo, dez 401 entre duas coletas
// logo após um reinício) tem increase() = 0, e a primeira rajada de força bruta passaria
// despercebida.
var alertedSeries = []requestKey{
	{route: "POST /login", method: "POST", status: http.StatusUnauthorized},
	{route: "POST /login", method: "POST", status: http.StatusTooManyRequests},
	{route: "POST /checkout", method: "POST", status: http.StatusPaymentRequired},
}

func newAppTelemetry() *appTelemetry {
	t := &appTelemetry{
		stats:        make(map[requestKey]requestStat),
		deviceCounts: make(map[deviceKey]int64),
	}
	for _, key := range alertedSeries {
		for _, origin := range []string{originReal, originSimulation} {
			key.origin = origin
			t.stats[key] = requestStat{bucketCounts: make(map[float64]int64)}
		}
	}
	return t
}

func metricRoute(path string) string {
	if strings.HasPrefix(path, "/products/") && strings.HasSuffix(path, "/stock") {
		return "/products/{id}/stock"
	}
	if strings.HasPrefix(path, "/coupons/") && strings.HasSuffix(path, "/toggle") {
		return "/coupons/{id}/toggle"
	}
	switch path {
	case "/", "/index.html", "/login.html", "/profile.html", "/admin.html",
		"/dashboard.html", "/login", "/register", "/logout", "/auth/me",
		"/products", "/cart", "/coupons", "/coupons/apply", "/checkout",
		"/orders", "/admin/orders", "/profile", "/api/admin/metrics",
		"/api/admin/observability", "/api/admin/governance", "/api/admin/simulate",
		"/api/v1/internal/metrics", "/api/v1/internal/restock", "/api/v1/internal/routes",
		"/api/v1/internal/faults":
		return path
	default:
		return "/other"
	}
}

// metricMethod limita os métodos a um conjunto fixo: métodos inventados virariam séries novas
// sem limite em /metrics (F1-BUG-03).
func metricMethod(method string) string {
	switch method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return method
	}
	return "OTHER"
}

func (t *appTelemetry) observe(method, path string, status int, duration time.Duration, userAgents ...string) {
	ua := ""
	if len(userAgents) > 0 {
		ua = userAgents[0]
	}
	t.observeOrigin(method, path, status, duration, ua, originReal)
}

func (t *appTelemetry) observeOrigin(method, path string, status int, duration time.Duration, ua, origin string) {
	if origin != originSimulation {
		origin = originReal
	}
	method = metricMethod(method)
	normRoute := metricRoute(path)
	fullRoute := method + " " + normRoute
	key := requestKey{route: fullRoute, method: method, status: status, origin: origin}
	ms := float64(duration.Microseconds()) / 1000.0
	sec := duration.Seconds()

	dev := classifyDevice(ua)

	t.mu.Lock()
	stat, ok := t.stats[key]
	if !ok {
		stat.bucketCounts = make(map[float64]int64)
	}
	stat.count++
	stat.sumMS += ms
	stat.sumSeconds += sec
	for _, b := range durationBuckets {
		if sec <= b {
			stat.bucketCounts[b]++
		}
	}
	t.stats[key] = stat
	t.deviceCounts[deviceKey{device: dev, origin: origin}]++
	t.mu.Unlock()
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var productCount int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM products").Scan(&productCount); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "dependency": "sqlite"})
}

func (s *Server) handlePrometheusMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	fmt.Fprintln(w, "# HELP mercadogo_process_start_time_seconds Start time of this application process.")
	fmt.Fprintln(w, "# TYPE mercadogo_process_start_time_seconds gauge")
	fmt.Fprintf(w, "mercadogo_process_start_time_seconds %.6f\n", float64(processStartedAt.UnixNano())/1e9)
	fmt.Fprintln(w, "# HELP mercadogo_checkout_out_of_stock_refusals_total Checkouts refused because the product was already out of stock.")
	fmt.Fprintln(w, "# TYPE mercadogo_checkout_out_of_stock_refusals_total counter")
	fmt.Fprintf(w, "mercadogo_checkout_out_of_stock_refusals_total %d\n", checkoutOutOfStock.Load())
	fmt.Fprintln(w, "# HELP mercadogo_checkout_rejections_total Cart and checkout requests rejected before a successful order.")
	fmt.Fprintln(w, "# TYPE mercadogo_checkout_rejections_total counter")
	fmt.Fprintf(w, "mercadogo_checkout_rejections_total{reason=\"stock_limit\"} %d\n", checkoutRejections.stockLimit.Load())
	fmt.Fprintf(w, "mercadogo_checkout_rejections_total{reason=\"invalid_payment\"} %d\n", checkoutRejections.invalidPayment.Load())
	fmt.Fprintf(w, "mercadogo_checkout_rejections_total{reason=\"empty_cart\"} %d\n", checkoutRejections.emptyCart.Load())
	fmt.Fprintf(w, "mercadogo_checkout_rejections_total{reason=\"stock_unavailable\"} %d\n", checkoutRejections.stockUnavailable.Load())
	fmt.Fprintln(w, "# HELP mercadogo_stock_conflict_events_total Checkout stock debits refused to prevent overselling.")
	fmt.Fprintln(w, "# TYPE mercadogo_stock_conflict_events_total counter")
	stockConflicts.mu.Lock()
	conflictIDs := make([]int, 0, len(stockConflicts.byID))
	for id := range stockConflicts.byID {
		conflictIDs = append(conflictIDs, id)
	}
	sort.Ints(conflictIDs)
	for _, id := range conflictIDs {
		fmt.Fprintf(w, "mercadogo_stock_conflict_events_total{product_id=\"%d\",reason=\"insufficient_stock\"} %d\n", id, stockConflicts.byID[id])
	}
	stockConflicts.mu.Unlock()

	// Métricas de Estoque
	if s.db != nil {
		var outOfStockCount int
		_ = s.db.QueryRow("SELECT COUNT(*) FROM products WHERE stock = 0").Scan(&outOfStockCount)
		fmt.Fprintln(w, "# HELP mercadogo_inventory_out_of_stock_products Number of products currently out of stock.")
		fmt.Fprintln(w, "# TYPE mercadogo_inventory_out_of_stock_products gauge")
		fmt.Fprintf(w, "mercadogo_inventory_out_of_stock_products %d\n", outOfStockCount)

		rows, err := s.db.Query("SELECT id, category, stock FROM products")
		if err == nil {
			fmt.Fprintln(w, "# HELP mercadogo_product_stock_units Current stock level per product.")
			fmt.Fprintln(w, "# TYPE mercadogo_product_stock_units gauge")
			for rows.Next() {
				var pID, pStock int
				var pCat string
				if err := rows.Scan(&pID, &pCat, &pStock); err == nil {
					fmt.Fprintf(w, "mercadogo_product_stock_units{product_id=\"%d\",category=\"%s\"} %d\n", pID, pCat, pStock)
				}
			}
			rows.Close()
		}
	}

	fault := labFaults.status(time.Now())
	active := 0
	if fault.Active {
		active = 1
	}
	writePaymentMetrics(w)
	fmt.Fprintln(w, "# HELP mercadogo_fault_injection_active 1 while the lab latency fault is injected.")
	fmt.Fprintln(w, "# TYPE mercadogo_fault_injection_active gauge")
	fmt.Fprintf(w, "mercadogo_fault_injection_active %d\n", active)
	fmt.Fprintln(w, "# HELP mercadogo_fault_injection_latency_seconds Latency added to purchase steps by the lab fault.")
	fmt.Fprintln(w, "# TYPE mercadogo_fault_injection_latency_seconds gauge")
	fmt.Fprintf(w, "mercadogo_fault_injection_latency_seconds %.3f\n", float64(fault.LatencyMS)/1000)

	// Abandono de Carrinho
	fmt.Fprintln(w, "# HELP mercadogo_cart_abandonment_ratio Percentage of started carts not checked out.")
	fmt.Fprintln(w, "# TYPE mercadogo_cart_abandonment_ratio gauge")
	ratio, abandoned := s.getCartAbandonmentStats()
	fmt.Fprintf(w, "mercadogo_cart_abandonment_ratio %.2f\n", ratio)
	fmt.Fprintln(w, "# HELP mercadogo_abandoned_carts_total Total number of abandoned shopping carts.")
	fmt.Fprintln(w, "# TYPE mercadogo_abandoned_carts_total gauge")
	fmt.Fprintf(w, "mercadogo_abandoned_carts_total %d\n", abandoned)

	fmt.Fprintln(w, "# HELP mercadogo_http_requests_total HTTP requests handled by MercadoGO.")
	fmt.Fprintln(w, "# TYPE mercadogo_http_requests_total counter")
	fmt.Fprintln(w, "# HELP mercadogo_http_duration_ms HTTP request duration in milliseconds.")
	fmt.Fprintln(w, "# TYPE mercadogo_http_duration_ms summary")
	fmt.Fprintln(w, "# HELP mercadogo_http_request_duration_seconds HTTP request duration in seconds histogram.")
	fmt.Fprintln(w, "# TYPE mercadogo_http_request_duration_seconds histogram")

	s.telemetry.mu.RLock()
	keys := make([]requestKey, 0, len(s.telemetry.stats))
	for key := range s.telemetry.stats {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].route == keys[j].route {
			if keys[i].status == keys[j].status {
				return keys[i].origin < keys[j].origin
			}
			return keys[i].status < keys[j].status
		}
		return keys[i].route < keys[j].route
	})
	for _, key := range keys {
		stat := s.telemetry.stats[key]
		origin := strconv.Quote(key.origin)
		labels := fmt.Sprintf("route=%s,status=%s,origin=%s", strconv.Quote(key.route), strconv.Quote(strconv.Itoa(key.status)), origin)
		fmt.Fprintf(w, "mercadogo_http_requests_total{%s} %d\n", labels, stat.count)
		fmt.Fprintf(w, "mercadogo_http_duration_ms_sum{%s} %.6f\n", labels, stat.sumMS)
		fmt.Fprintf(w, "mercadogo_http_duration_ms_count{%s} %d\n", labels, stat.count)

		for _, b := range durationBuckets {
			histLabels := fmt.Sprintf("route=%s,method=%s,status=%s,origin=%s,le=\"%g\"",
				strconv.Quote(key.route), strconv.Quote(key.method), strconv.Quote(strconv.Itoa(key.status)), origin, b)
			fmt.Fprintf(w, "mercadogo_http_request_duration_seconds_bucket{%s} %d\n", histLabels, stat.bucketCounts[b])
		}
		infLabels := fmt.Sprintf("route=%s,method=%s,status=%s,origin=%s,le=\"+Inf\"",
			strconv.Quote(key.route), strconv.Quote(key.method), strconv.Quote(strconv.Itoa(key.status)), origin)
		fmt.Fprintf(w, "mercadogo_http_request_duration_seconds_bucket{%s} %d\n", infLabels, stat.count)
		sumLabels := fmt.Sprintf("route=%s,method=%s,status=%s,origin=%s",
			strconv.Quote(key.route), strconv.Quote(key.method), strconv.Quote(strconv.Itoa(key.status)), origin)
		fmt.Fprintf(w, "mercadogo_http_request_duration_seconds_sum{%s} %.6f\n", sumLabels, stat.sumSeconds)
		fmt.Fprintf(w, "mercadogo_http_request_duration_seconds_count{%s} %d\n", sumLabels, stat.count)
	}

	fmt.Fprintln(w, "# HELP mercadogo_http_requests_by_device_total HTTP requests categorized by client device type.")
	fmt.Fprintln(w, "# TYPE mercadogo_http_requests_by_device_total counter")
	deviceTypes := []string{"bot", "desktop", "mobile", "unknown"}
	for _, dt := range deviceTypes {
		for _, origin := range []string{originReal, originSimulation} {
			fmt.Fprintf(w, "mercadogo_http_requests_by_device_total{device_type=\"%s\",origin=\"%s\"} %d\n", dt, origin, s.telemetry.deviceCounts[deviceKey{device: dt, origin: origin}])
		}
	}
	s.telemetry.mu.RUnlock()

	if cpuSeconds, ok := containerCPUSeconds(); ok {
		fmt.Fprintln(w, "# HELP mercadogo_container_cpu_usage_seconds_total CPU time used by the application container.")
		fmt.Fprintln(w, "# TYPE mercadogo_container_cpu_usage_seconds_total counter")
		fmt.Fprintf(w, "mercadogo_container_cpu_usage_seconds_total %.6f\n", cpuSeconds)
	}
	if used, limit, ok := containerMemoryBytes(); ok {
		fmt.Fprintln(w, "# HELP mercadogo_container_memory_usage_bytes Memory used by the application container.")
		fmt.Fprintln(w, "# TYPE mercadogo_container_memory_usage_bytes gauge")
		fmt.Fprintf(w, "mercadogo_container_memory_usage_bytes %d\n", used)
		fmt.Fprintln(w, "# HELP mercadogo_container_memory_limit_bytes Configured container memory limit.")
		fmt.Fprintln(w, "# TYPE mercadogo_container_memory_limit_bytes gauge")
		fmt.Fprintf(w, "mercadogo_container_memory_limit_bytes %d\n", limit)
	}

	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "ecommerce.db"
	}
	var fs syscall.Statfs_t
	if err := syscall.Statfs(filepath.Dir(dbPath), &fs); err == nil {
		fmt.Fprintln(w, "# HELP mercadogo_storage_used_bytes Used bytes on the application's database filesystem.")
		fmt.Fprintln(w, "# TYPE mercadogo_storage_used_bytes gauge")
		fmt.Fprintf(w, "mercadogo_storage_used_bytes %d\n", (fs.Blocks-fs.Bfree)*uint64(fs.Bsize))
		fmt.Fprintln(w, "# HELP mercadogo_storage_capacity_bytes Total bytes on the application's database filesystem.")
		fmt.Fprintln(w, "# TYPE mercadogo_storage_capacity_bytes gauge")
		fmt.Fprintf(w, "mercadogo_storage_capacity_bytes %d\n", fs.Blocks*uint64(fs.Bsize))
	}
}

func containerCPUSeconds() (float64, bool) {
	data, err := os.ReadFile("/sys/fs/cgroup/cpu.stat")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "usage_usec" {
				micros, err := strconv.ParseFloat(fields[1], 64)
				if err == nil {
					return micros / 1e6, true
				}
			}
		}
	}
	var usage syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) == nil {
		seconds := float64(usage.Utime.Sec+usage.Stime.Sec) +
			float64(usage.Utime.Usec+usage.Stime.Usec)/1e6
		return seconds, true
	}
	return 0, false
}

func containerMemoryBytes() (uint64, uint64, bool) {
	readNumber := func(path string) (uint64, bool) {
		data, err := os.ReadFile(path)
		if err != nil {
			return 0, false
		}
		number, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
		return number, err == nil
	}
	used, usedOK := readNumber("/sys/fs/cgroup/memory.current")
	limit, limitOK := readNumber("/sys/fs/cgroup/memory.max")
	return used, limit, usedOK && limitOK && limit > 0
}

type metricReading struct {
	Name      string   `json:"name"`
	Value     *float64 `json:"value"`
	Unit      string   `json:"unit"`
	Source    string   `json:"source"`
	Query     string   `json:"query"`
	SampledAt string   `json:"sampled_at"`
	Target    string   `json:"target"`
	Window    string   `json:"window"`
	Nature    string   `json:"nature"`
	Action    string   `json:"action"`
}

type serviceReading struct {
	Name         string   `json:"name"`
	Value        *float64 `json:"value"`
	Availability *float64 `json:"availability_1h"`
	Source       string   `json:"source"`
	SampledAt    string   `json:"sampled_at"`
}

type trendPoint struct {
	At    string  `json:"at"`
	Value float64 `json:"value"`
}

type alertReading struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Active   string `json:"active_at"`
	Severity string `json:"severity"`
}

type observabilityResponse struct {
	CollectedAt string                   `json:"collected_at"`
	Services    []serviceReading         `json:"services"`
	Metrics     map[string]metricReading `json:"metrics"`
	Trend       []trendPoint             `json:"trend"`
	Alerts      []alertReading           `json:"alerts"`
}

type prometheusResponse struct {
	Status string `json:"status"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Value  []json.RawMessage   `json:"value"`
			Values [][]json.RawMessage `json:"values"`
		} `json:"result"`
		Alerts []struct {
			Labels   map[string]string `json:"labels"`
			State    string            `json:"state"`
			ActiveAt string            `json:"activeAt"`
		} `json:"alerts"`
	} `json:"data"`
}

func prometheusBaseURL() string {
	base := os.Getenv("PROMETHEUS_URL")
	if base == "" {
		base = "http://localhost:9090"
	}
	return strings.TrimRight(base, "/")
}

func prometheusGET(client *http.Client, path string, params url.Values) (prometheusResponse, error) {
	var response prometheusResponse
	target := prometheusBaseURL() + path
	if len(params) > 0 {
		target += "?" + params.Encode()
	}
	res, err := client.Get(target)
	if err != nil {
		return response, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return response, fmt.Errorf("Prometheus returned HTTP %d", res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(&response); err != nil {
		return response, err
	}
	if response.Status != "success" {
		return response, fmt.Errorf("Prometheus query failed")
	}
	return response, nil
}

func parsePrometheusValue(raw []json.RawMessage) (*float64, string) {
	if len(raw) != 2 {
		return nil, ""
	}
	var timestamp float64
	var valueText string
	if json.Unmarshal(raw[0], &timestamp) != nil || json.Unmarshal(raw[1], &valueText) != nil {
		return nil, ""
	}
	value, err := strconv.ParseFloat(valueText, 64)
	if err != nil || value != value || value > 1e308 || value < -1e308 {
		return nil, ""
	}
	return &value, time.Unix(int64(timestamp), 0).UTC().Format(time.RFC3339)
}

func (s *Server) handleObservability(w http.ResponseWriter, r *http.Request) {
	client := &http.Client{Timeout: 4 * time.Second}
	now := time.Now().UTC()
	queries := []struct {
		key, name, unit, source, target, window, expr string
	}{
		{"availability", "Disponibilidade da loja", "%", "Blackbox Exporter → Prometheus", "≥ 99%", "última hora", `avg_over_time(probe_success{job="blackbox",instance="http://app:8080/health"}[1h])*100`},
		{"cpu", "CPU do contêiner da loja", "% de 1 CPU", "cgroup do contêiner → MercadoGO /metrics → Prometheus", "< 75%", "últimos 5 min", `rate(mercadogo_container_cpu_usage_seconds_total[5m])*100`},
		{"memory", "Memória do contêiner da loja", "% do limite", "cgroup do contêiner → MercadoGO /metrics → Prometheus", "< 80%", "amostra atual", `mercadogo_container_memory_usage_bytes / mercadogo_container_memory_limit_bytes*100`},
		{"storage", "Uso do armazenamento da aplicação", "%", "MercadoGO /metrics → Prometheus", "< 85%", "amostra atual", `mercadogo_storage_used_bytes / mercadogo_storage_capacity_bytes*100`},
		{"latency", "Latência média HTTP", "ms", "MercadoGO /metrics → Prometheus", "< 400 ms", "últimos 5 min", `sum(rate(mercadogo_http_duration_ms_sum{route!~"GET /api/admin/.*"}[5m])) / sum(rate(mercadogo_http_duration_ms_count{route!~"GET /api/admin/.*"}[5m]))`},
		{"requests", "Requisições HTTP", "req", "MercadoGO /metrics → Prometheus", "acompanhar tendência", "últimos 5 min", `sum(increase(mercadogo_http_requests_total[5m]))`},
		{"errors", "Erros HTTP 5xx", "%", "MercadoGO /metrics → Prometheus", "< 5%", "últimos 5 min", `(sum(increase(mercadogo_http_requests_total{status=~"5.."}[5m])) or vector(0)) / sum(increase(mercadogo_http_requests_total[5m]))*100`},
		{"restarts", "Reinícios do processo da loja", "reinícios", "MercadoGO /metrics → Prometheus", "0", "última hora", `changes(mercadogo_process_start_time_seconds[1h])`},
	}
	actions := map[string]string{
		"availability": "Investigar serviços DOWN e abrir incidente se a disponibilidade ficar abaixo da meta.",
		"cpu":          "Analisar processos e capacidade do contêiner se o uso ultrapassar a meta.",
		"memory":       "Investigar consumo crescente e ajustar o limite de memória quando necessário.",
		"storage":      "Liberar espaço ou ampliar o volume antes que o limite seja atingido.",
		"latency":      "Inspecionar rotas lentas e dependências quando a latência ultrapassar a meta.",
		"requests":     "Comparar com a tendência e investigar variações de volume inesperadas.",
		"errors":       "Investigar respostas 5xx e correlacionar com logs e incidentes.",
		"restarts":     "Revisar os logs do processo e registrar a causa de cada reinício.",
	}
	result := observabilityResponse{
		CollectedAt: now.Format(time.RFC3339),
		Services:    []serviceReading{},
		Metrics:     make(map[string]metricReading),
		Trend:       []trendPoint{},
		Alerts:      []alertReading{},
	}
	for _, item := range queries {
		data, err := prometheusGET(client, "/api/v1/query", url.Values{"query": {item.expr}})
		if err != nil {
			http.Error(w, "Falha ao consultar Prometheus: "+err.Error(), http.StatusBadGateway)
			return
		}
		var value *float64
		var sampledAt string
		if len(data.Data.Result) > 0 {
			value, sampledAt = parsePrometheusValue(data.Data.Result[0].Value)
		}
		result.Metrics[item.key] = metricReading{
			Name: item.name, Value: value, Unit: item.unit, Source: item.source,
			Query: item.expr, SampledAt: sampledAt, Target: item.target, Window: item.window,
			Nature: "real", Action: actions[item.key],
		}
	}
	services := []struct{ name, endpoint string }{
		{"Loja + SQLite", "http://app:8080/health"},
		{"Prometheus", "http://prometheus:9090/-/healthy"},
		{"Grafana", "http://grafana:3000/api/health"},
	}
	for _, item := range services {
		expr := fmt.Sprintf(`probe_success{job="blackbox",instance=%q}`, item.endpoint)
		data, err := prometheusGET(client, "/api/v1/query", url.Values{"query": {expr}})
		if err != nil {
			http.Error(w, "Falha ao consultar Prometheus: "+err.Error(), http.StatusBadGateway)
			return
		}
		var value *float64
		var sampledAt string
		if len(data.Data.Result) > 0 {
			value, sampledAt = parsePrometheusValue(data.Data.Result[0].Value)
		}
		result.Services = append(result.Services, serviceReading{
			Name: item.name, Value: value, Source: "Blackbox Exporter → Prometheus",
			SampledAt: sampledAt,
		})
		availabilityExpr := fmt.Sprintf(`avg_over_time(probe_success{job="blackbox",instance=%q}[1h])*100`, item.endpoint)
		availability, err := prometheusGET(client, "/api/v1/query", url.Values{"query": {availabilityExpr}})
		if err == nil && len(availability.Data.Result) > 0 {
			result.Services[len(result.Services)-1].Availability, _ = parsePrometheusValue(availability.Data.Result[0].Value)
		}
	}
	trendQuery := `avg_over_time(probe_success{job="blackbox",instance="http://app:8080/health"}[5m])*100`
	trend, err := prometheusGET(client, "/api/v1/query_range", url.Values{
		"query": {trendQuery},
		"start": {strconv.FormatInt(now.Add(-time.Hour).Unix(), 10)},
		"end":   {strconv.FormatInt(now.Unix(), 10)},
		"step":  {"60"},
	})
	if err != nil {
		http.Error(w, "Falha ao consultar tendência: "+err.Error(), http.StatusBadGateway)
		return
	}
	if len(trend.Data.Result) > 0 {
		for _, point := range trend.Data.Result[0].Values {
			value, at := parsePrometheusValue(point)
			if value != nil {
				result.Trend = append(result.Trend, trendPoint{At: at, Value: *value})
			}
		}
	}
	alerts, err := prometheusGET(client, "/api/v1/alerts", nil)
	if err == nil {
		for _, alert := range alerts.Data.Alerts {
			result.Alerts = append(result.Alerts, alertReading{
				Name: alert.Labels["alertname"], State: alert.State, Active: alert.ActiveAt, Severity: alert.Labels["severity"],
			})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
